"""Repeat only the two blocked source-identity checks with the original test executable."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

from plug_current import CORE, rust, now, record_policy, existing, inputs, candidate_host

CASES=["dtls::record_policy::dtls_record_policy_"+cipher+"_wrong_key_refusal_and_fresh_recovery"
       for cipher in ("gcm","ordinary")]
ARGS=["--test-threads=1","--show-output","--exact",*CASES]


def executable(log,tree,rec):
    rust.check(rust.digest(log)==rec["jobs"]["app"]["log_sha256"],"different prior job")
    units=[json.loads(raw) for raw in log.read_bytes().splitlines() if raw.startswith(b'{"reason":"compiler-artifact"')]
    entry,=(r for r in units if r["target"]["name"]=="coaptic_plugtest" and r["profile"]["test"])
    path=Path(entry["executable"]).resolve(strict=True)
    receipt,=(r for r in rec["rebuild"]["app"] if r["target"]=="coaptic_plugtest" and r["profile"]["test"])
    root=Path(os.environ["CARGO_TARGET_DIR"]).resolve(strict=True)/"debug/deps"
    rust.check(path.parent.samefile(root) and path.name.startswith("coaptic_plugtest-") and path.suffix==".exe"
               and not entry["fresh"] and Path(entry["manifest_path"]).samefile(tree/"crates/coaptic-plugtest/Cargo.toml")
               and rust.digest(path)==receipt["executable"],"wrong test binary")
    return path


def run(tree,report,host,out):
    rec=json.loads((host/"plug-current.json").read_bytes())
    rust.check(rec["core"]==CORE and rec["suite"]==rust.BASE and inputs(tree,report)==rec["inputs"],
               "different checkout")
    rust.check(sorted(rec["jobs"]["app"]["failed"])==CASES and rec["jobs"]["app"]["exit"]==101,
               "unexpected preceding outcomes")
    exe=executable(host/"app.log",tree,rec)
    helper=Path(shutil.which("python3")).resolve(strict=True)
    env={k:v for k,v in os.environ.items() if not k.startswith(("COAPTIC_","RUST_TEST_")) and k!="PYTHONPATH"}
    env.update(existing.run_existing.SETTINGS)
    env.update(COAPTIC_PREPARED_CAPTURE_REPORT=str(report),COAPTIC_PREPARED_CAPTURE_CORE=CORE,
               COAPTIC_PREPARED_CAPTURE_SUITE=rust.BASE,COAPTIC_OBSERVE_CAPTURE_DIR=str(out/"captures"))
    subprocess.run([helper,"-B","tools/verify_prepared_capture.py","--expected-core",CORE,
                    "--expected-suite",rust.BASE,"--prepared-report",report],cwd=tree,
                   stdout=subprocess.DEVNULL,timeout=120,env=env,check=True)
    out.mkdir()
    event=dict(schema="plug-dtls-recheck/1",core=CORE,suite=rust.BASE,started=now(),args=ARGS,
               inputs=rec["inputs"],prior=rec["jobs"]["app"]["log_sha256"],image=rust.digest(exe),
               helper=rust.digest(helper),version=subprocess.check_output([helper,"-V"],text=True).strip())
    log=out/"focused.log"
    with log.open("xb") as stream:
        start=time.perf_counter_ns()
        code=subprocess.run([exe,*ARGS],env=env,cwd=tree/"crates/coaptic-plugtest",stdout=stream,
                            stderr=subprocess.STDOUT,timeout=360).returncode
        elapsed=time.perf_counter_ns()-start
    event.update(exit=code,finished=now(),elapsed_ns=elapsed,log=rust.digest(log))
    text=log.read_text(encoding="utf8")
    event.update(existing.test_lists(text,False),units=candidate_host.rust_units(text))
    rust.check(inputs(tree,report)==rec["inputs"] and rust.digest(exe)==event["image"] and
               rust.digest(helper)==event["helper"],"source, test executable or verifier changed")
    if code==0:
        rust.check(event["passed"]==CASES and not event["failed"] and not event["skipped"],"wrong tests")
        event["record_policy"]=record_policy(out,rec)
    existing.run_existing.save(out/"plug-dtls-recheck.json",event)
    print(event["passed"],event["failed"],event["elapsed_ns"])
    return code


if __name__=="__main__":
    sys.exit(run(*(Path(p).resolve() for p in sys.argv[1:])))
