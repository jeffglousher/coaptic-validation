"""Rerun the two existing CoAP#4 jobs with a pinned core and prepared suite lock."""
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import time

import candidate_host
import existing
import plgd_rust as rust

CORE = "dc685f9fc20fe25f3bfd3fce3a3eeda2cd738bc5"
CORE_PATHS = ["src","crates","tests","examples","Cargo.toml","Cargo.lock","README.md"]
INTEROP = ["tools/interop/coap_dtls.rs","tools/interop/psk_cipher_tests.rs"]
BASE_PATHS = ["Cargo.toml","crates/coaptic-plugtest","vendor/webrtc-dtls","tests/plugtest",
              *INTEROP]
FLAGS = ["--offline","--message-format=json-render-diagnostics","--config",
         "profile.dev.package.coaptic.codegen-units=23","--config",
         "profile.dev.package.coaptic-plugtest.codegen-units=23"]


def now():
    return datetime.now(timezone.utc).isoformat()


def inputs(tree, report):
    source = existing.run_existing.check(tree,report,CORE,rust.BASE)
    rust.check(rust.digest(tree/"Cargo.lock")==rust.LOCK,"wrong prepared lock")
    fixtures = existing.prepared_fixtures(json.loads(report.read_bytes())["fixtures"])
    for folder in [tree,tree/"coaptic"]:
        found = {p.name:sha256(p.read_bytes().replace(b"\r\n",b"\n")).hexdigest()
                 for p in (folder/"tests/plugtest/td-coap4").glob("*.yml")}
        rust.check(fixtures==found==existing.fixture_hashes(),"different fixture contents")
    return dict(suite=rust.match(tree,tree,rust.BASE,BASE_PATHS),
                core=rust.match(tree/"coaptic",tree/"coaptic",CORE,CORE_PATHS),
                core_lock=rust.digest(tree/"coaptic/Cargo.lock"),lock=rust.LOCK,
                fixtures=fixtures,report=source["suite"]["prepared_checkpoint"]["report_sha256"])


def record_policy(out,rec):
    """Keep local capture hashes and the synthetic case outcomes, without endpoint names."""
    result = {}
    for name in ("dtls-record-policy","dtls-record-policy-gcm"):
        folder=out/"captures"/name
        report=folder/"report.json"
        item=json.loads(report.read_bytes())
        src=item["provenance"]
        rust.check(src["core"]==dict(dirty=False,revision=CORE)
                   and src["suite"]["revision"]==rust.BASE
                   and src["suite"]["prepared_checkpoint"]["report_sha256"]==rec["inputs"]["report"]
                   and src["compiler"]==rec["rustc"],"unexpected record policy build")
        cases=[{k:c[k] for k in ("case","authenticated","failed_handshake","application_packets",
                                 "wrong_key","cleaned","completed","elapsed_ms")} for c in item["cases"]]
        result[name]=dict(complete=item["complete"],mutations=item["mutation_refusals"],
                          cipher=src["cipher_suite"],backend=src["backend_git_tree"],literal=src["literal_dtls02"],
                          cases=cases,report=rust.digest(report),
                          captures=[rust.digest(folder/f"case-{i}.pcap") for i in range(3)])
    return result


def jobs():
    for name,cwd,command in existing.run_existing.plan(existing.SUITE):
        if name in ("engine","app"):
            yield name,cwd,["cargo","+stable","test",*FLAGS,*command[2:]]


def verify_units(key,units):
    from collections import Counter
    import re
    names=(["coaptic","block_sweep","plugtest"] if key=="engine" else
           ["coaptic","coaptic_plugtest","coaptic_plugtest","dogfood",
            "cloud_admission_progress","interop","observe_reset"])
    rust.check(Counter(u["target"] for u in units)==Counter(names),"wrong targets")
    seen=set()
    binaries=set()
    for u in units:
        name=u["target"]
        test=u["profile"]["test"]
        lib=name in ("coaptic","coaptic_plugtest")
        package="coaptic" if key=="engine" or name=="coaptic" else "crates/coaptic-plugtest"
        features=(["default","oscore"] if key=="engine" else
                  ["oscore","std"] if package=="coaptic" else ["default","dtls","oscore"])
        kind="lib" if lib else "bin" if name=="dogfood" else "test"
        rust.check((name,test) not in seen and u["fresh"] is False and u["kind"]==[kind]
                   and u["package"]==package and u["features"]==features
                   and type(test) is bool and ((not test) if name=="coaptic" else (lib or test))
                   and expected_profile(u["profile"],test),"build settings or identity")
        seen.add((name,test))
        if test:
            rust.check(re.fullmatch("[a-f0-9]{64}",u["executable"]) and u["executable"] not in binaries,
                       "missing or repeated executable")
            binaries.add(u["executable"])
        else:
            rust.check(u["executable"] is None,"unexpected test executable")


def expected_profile(profile,test):
    return json.dumps(profile,sort_keys=True)==json.dumps(dict(opt_level="0",debuginfo=0,debug_assertions=True,
                                                  overflow_checks=True,test=test),sort_keys=True)


def built(log,tree,key):
    records = [json.loads(line) for line in log.splitlines() if line.startswith(b'{"reason":')]
    rust.check(records and records[-1]==dict(reason="build-finished",success=True),"incomplete compilation")
    out = []
    for item in records:
        if item["reason"]!="compiler-artifact":
            continue
        manifest = Path(item["manifest_path"])
        if manifest.parent.name not in ("coaptic","coaptic-plugtest"):
            continue
        target = item["target"]
        if target["kind"]==["bin"] and not item["profile"]["test"]:
            continue
        rel = "coaptic" if manifest.parent.name=="coaptic" else "crates/coaptic-plugtest"
        rust.check(not item["fresh"] and manifest.samefile(tree/rel/"Cargo.toml"), "stale or foreign binary")
        out.append(dict(package=rel,target=target["name"],kind=target["kind"],features=item["features"],
                        profile=item["profile"],fresh=item["fresh"],
                        executable=rust.digest(Path(item["executable"])) if item["executable"] else None))
    rust.check({b["package"] for b in out}==({"coaptic","crates/coaptic-plugtest"} if key=="app" else {"coaptic"}),
               "missing rebuilt package")
    verify_units(key,out)
    return out


def collect(tree,report,out):
    rust.check(not any(k.startswith("CARGO_PROFILE_") or k in ("RUSTFLAGS","CARGO_ENCODED_RUSTFLAGS",
                   "CARGO_BUILD_TARGET","RUSTUP_TOOLCHAIN") for k in os.environ),"inherited flags")
    env = {k:v for k,v in os.environ.items() if not k.startswith(("COAPTIC_","RUST_TEST_")) and k!="PYTHONPATH"}
    env.update(existing.run_existing.SETTINGS)
    proof = inputs(tree,report)
    out.mkdir()
    rec = dict(schema="plug-current/2",started=now(),core=CORE,suite=rust.BASE,
               inputs=proof,settings=existing.run_existing.SETTINGS,jobs={},rebuild={},
               rustc=subprocess.check_output(["rustc","+stable","-Vv"],text=True).strip(),
               cargo=subprocess.check_output(["cargo","+stable","-V"],text=True).strip(),
               system=platform.platform(),machine=platform.machine(),
               collector=sha256(Path(__file__).read_bytes().replace(b"\r\n",b"\n")).hexdigest())
    for name,cwd,command in jobs():
        print(now(),name,flush=True)
        local=env.copy()
        if name=="app":
            local.update(COAPTIC_PREPARED_CAPTURE_REPORT=str(report),COAPTIC_PREPARED_CAPTURE_CORE=CORE,
                         COAPTIC_PREPARED_CAPTURE_SUITE=rust.BASE,COAPTIC_OBSERVE_CAPTURE_DIR=str(out/"captures"))
        path = out/(name+".log")
        with path.open("xb") as stream:
            start = time.perf_counter_ns()
            try:
                code = subprocess.run(command,cwd=tree/cwd,env=local,timeout=1800,
                                      stdout=stream,stderr=subprocess.STDOUT).returncode
            except subprocess.TimeoutExpired:
                code = 124
            elapsed = time.perf_counter_ns()-start
        raw = path.read_bytes()
        job=dict(command=command,cwd=cwd,exit=code,elapsed_ns=elapsed,log_sha256=sha256(raw).hexdigest())
        rec["jobs"][name]=job
        try:
            rec["rebuild"][name] = built(raw,tree,name)
            job.update(existing.parse_log(name,raw,code),
                       units=candidate_host.rust_units(raw.decode("utf8").replace("\r\n","\n")))
            validate_job(name,job,cwd,command)
        except (ValueError,KeyError,IndexError,RuntimeError,AssertionError,OSError) as exc:
            job={k:job[k] for k in ("command","cwd","exit","elapsed_ns","log_sha256")}
            job["blocked"]="Job timed out" if code==124 else "Could not verify compilation or full test output"
            rec["jobs"][name]=job
            print(name,job["blocked"],type(exc).__name__,str(exc)[:160],flush=True)
        print(name,code,len(job.get("passed",[])),job.get("failed",[]),flush=True)
        existing.run_existing.save(out/(name+".json"),job)
    rust.check(proof==inputs(tree,report),"input drift")
    rec["finished"] = now()
    if not rec["jobs"]["app"].get("blocked") and rec["jobs"]["app"]["exit"]==0:
        rec["record_policy"]=record_policy(out,rec)
    existing.run_existing.save(out/"plug-current.json",rec)
    if any(j.get("blocked") for j in rec["jobs"].values()):
        return 2
    print(len(existing.td_matrix(rec)),"TD rows")
    return int(any(job["exit"] or job["failed"] for job in rec["jobs"].values()))


def validate_job(name,job,cwd,command):
    from collections import Counter
    existing.validate_job(name,job,cwd,command)
    ref = Path(__file__).parent/"evidence/windows-20261211/extended/candidate-host-1.json"
    original = json.loads(ref.read_bytes())["receipt"]["jobs"][name]
    def roster(j):
        return Counter(j["passed"]+j["failed"]+j["skipped"])
    rust.check(roster(job)==roster(original) and sorted(job["skipped"])==sorted(original["skipped"]),
               "job roster or skipped tests changed")
    def sizes(j):
        return [sum(u.values()) for u in j["units"]]
    rust.check(sizes(job)==sizes(original) and job["exit"]==(101 if job["failed"] else 0),
               "wrong executable totals or exit code")
    for state in ("passed","failed","skipped"):
        rust.check(all(set(u)=={"passed","failed","skipped"} and type(u[state]) is int
                       and u[state]>=0 for u in job["units"])
                   and sum(u[state] for u in job["units"])==len(job[state]),"wrong per-unit totals")


if __name__=="__main__":
    sys.exit(collect(*(Path(p).resolve() for p in sys.argv[1:])))
