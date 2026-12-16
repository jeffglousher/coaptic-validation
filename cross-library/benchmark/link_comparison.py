"""Replay historical LINK, typed LINK and plain size controls on one offline build."""
import argparse
import os
from pathlib import Path
import platform
import subprocess
import tempfile
import time

from link_capture import ARGS, CASES, CONTROLS, RULE, build, name

PROFILES = {"historical":CASES,"typed":CASES,"plain":[k for k in CASES if k[0] in CONTROLS]}
POLICY = dict(RULE,wire=RULE["wire"]+" Only the plain profile omits the initial Block2 for all five size controls.",
              rotation="Fixed sequence historical, typed, plain. Same executable, fresh processes. No performance inference.",
              decision="Score complete workflow separately from strict typed syntax. Preserve failed runs. "
                       "4.00 with repeated Content-Format fails even if a client accepts it. "
                       "For empty matches expect 2.05, zero bytes and Content-Format absent or 40.")


def schedule():
    return {profile:[name(k) for k in roster] for profile,roster in PROFILES.items()}


def capture(core,out):
    need,prep = build.need,build.prep
    lane = Path(os.environ["CARGO_TARGET_DIR"]).resolve(strict=True)
    need(not out.exists() and all(not out.is_relative_to(r) for r in (lane,build.SUITE,core)),"new private destination")
    suite = prep.head(build.SUITE,None)
    prep.head(core,build.CORE)
    env = build.environment("stable")
    env["CARGO_BUILD_JOBS"] = "2"
    plan = dict(schema="coap4-link/2",suite=suite,core=build.CORE,cases=schedule(),policy=POLICY,
                driver=build.source_hash(__file__),builder=build.source_hash(build.__file__),
                build=build.command(),args=ARGS,system=platform.platform(),machine=platform.machine(),
                rustc=subprocess.check_output(["rustc","+stable","-Vv"],env=env,text=True).strip(),
                cargo=subprocess.check_output(["cargo","+stable","-V"],env=env,text=True).strip())
    out.mkdir()
    build.save(out/"plan.json",plan)
    jobs = {}
    with tempfile.TemporaryDirectory(dir=out,prefix="src-") as tmp:
        root = Path(tmp)/"v"
        prepared = prep.prepare(build.SUITE,core,root,suite,build.CORE)
        prepared["catalog"] = prep.export(build.SUITE,suite,root,build.TD)
        build.save(out/"inputs.json",prepared)
        need(build.size(out)<build.LIMIT-1024**2,"source budget")
        with (out/"cargo.log").open("xb") as log:
            proc = subprocess.run(plan["build"],cwd=root,env=env,stdout=log,stderr=subprocess.STDOUT,timeout=300)
        need(proc.returncode==0,"build failed, see cargo.log")
        tree,runner,units = build.artifacts((out/"cargo.log").read_bytes())
        exe = Path(runner)
        need(Path(tree).samefile(root) and exe.resolve(strict=True).parent.samefile(lane/"debug/deps"),"foreign executable")
        binary = build.digest(exe)
        for profile in PROFILES:
            folder = out/profile
            folder.mkdir()
            opts = dict(env,COAPTIC_LINK_CAPTURE_DIR=str(folder))
            if profile!="historical":
                opts["COAPTIC_LINK_PROFILE"] = profile
            start = time.time_ns()
            with (out/(profile+".log")).open("xb") as log:
                proc = subprocess.run([str(exe),*ARGS],cwd=root/"crates/coaptic-plugtest",env=opts,
                                      stdout=log,stderr=subprocess.STDOUT,timeout=90)
            jobs[profile] = dict(start_ns=start,end_ns=time.time_ns(),exit=proc.returncode)
            need(build.digest(exe)==binary and build.digest(root/"Cargo.lock")==prep.SELECTED and
                 build.source_hash(__file__)==plan["driver"] and build.source_hash(build.__file__)==plan["builder"]
                 and build.size(out)<build.LIMIT,"changed collector, binary, lock or budget")
            print(profile,proc.returncode,len(list(folder.iterdir())),flush=True)
    prep.head(build.SUITE,suite)
    prep.head(core,build.CORE)
    build.save(out/"record.json",dict(plan=plan,inputs=prepared,units=units,executable=binary,
                                      jobs=jobs,files=build.files(out)))
    print(build.digest(out/"record.json"),build.size(out),flush=True)
    return max(job["exit"] for job in jobs.values())


if __name__=="__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("core",type=Path)
    cli.add_argument("out",type=Path)
    cli.add_argument("--leased",required=True,action="store_true")
    opt = cli.parse_args()
    raise SystemExit(capture(opt.core.resolve(strict=True),opt.out.resolve()))
