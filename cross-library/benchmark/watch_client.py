"""Use the same explicit unprotected client oracle as Go with Coaptic App."""
from argparse import ArgumentParser
from datetime import datetime, timezone
import json
from pathlib import Path
import platform
import sys

import benchmark as b
import observe_native as native
from observe_peer import digest
from replay import require

ROOT = b.SUITE.parent
CORE = "e07fcaddd5ba6526990d974eeef7570d9b73759a"
EXE = "b6bc7ab848575a3a19bbb4e5c49a9658159139f9dc10ee3669aa382a2ef265c5"
LOG = "9ac9fd801b6b5fe3b316e4609ffaac681e79154e02a024a3401cc4183afebcb0"
POLICY = dict(case="P-OBSERVE", role="client", actor="coaptic", topology="Unprotected UDP IPv4 loopback",
              profile="Constrained, deterministic, blockwise disabled, App client with deregister_call",
              compiler="rustc 1.99.0 b940084d7 x86_64-pc-windows-msvc, cargo 1.99.0 5f94df478",
              flags="--release --offline --locked -p coaptic-udp --example coaptic-watch "
                    "--config profile.release.package.coaptic.codegen-units=11",
              **native.POLICY["client"])
PROFILE = dict(opt_level="3", debuginfo=0, debug_assertions=False, overflow_checks=False, test=False)
ARTIFACTS = {
    "coaptic": dict(package="coaptic@0.0.10", fresh=False, features=["oscore","std"], profile=PROFILE),
    "coaptic-watch": dict(package="0.1.0", fresh=False, features=[], profile=PROFILE, sha256=EXE),
}


def sources():
    files = ["cross-library/benchmark/watch_client.py",
             "cross-library/peers/coaptic-udp/examples/coaptic-watch.rs"]
    return {**native.sources(), **{k: digest(ROOT/k) for k in files}}


def artifacts(log, exe):
    raw = [json.loads(line) for line in log.read_text(encoding="utf-8-sig").splitlines()
           if line.startswith("{")]
    require(raw[-1] == dict(reason="build-finished", success=True), "unfinished build")
    out = {}
    for entry in raw:
        if entry["reason"] != "compiler-artifact":
            continue
        name = entry["target"]["name"]
        if name not in ARTIFACTS:
            continue
        require(name not in out,"repeated target")
        out[name] = dict(package=entry["package_id"].rsplit("#",1)[-1],
                         **{k:entry[k] for k in ("fresh","profile","features")})
        if entry["executable"]:
            require(Path(entry["executable"]).name == exe.name, "unknown staged target")
            out[name]["sha256"] = b.digest(exe)
    require(out == ARTIFACTS and b.digest(log) == LOG, "unmatched build")
    return out


def capture(directory):
    exe = directory/"coaptic-watch.exe"
    core = ROOT/"coaptic-benchmark-source"
    def identity():
        files = sources()
        suite = b.git(ROOT,"rev-parse","HEAD")
        require(b.git(core,"rev-parse","HEAD") == CORE and b.git(core,"status","--porcelain") == ""
                and b.git(ROOT,"status","--porcelain","--",*files) == "", "wrong source")
        require(b.capture([exe,"version"]) == "0.0.10","unexpected version")
        return dict(suite=suite,core=CORE,log=LOG,sources=files,artifacts=artifacts(directory/"build.log",exe))
    info = identity()
    row = native.capture_client([exe])
    require(identity()==info,"changed capture inputs")
    return dict(**info, policy=POLICY, row=row, python=sys.version, system=platform.platform(),
                finished=datetime.now(timezone.utc).isoformat())


def verify(doc, suite):
    require(doc["suite"] == suite and doc["core"] == CORE and doc["policy"] == POLICY and
            doc["log"] == LOG and doc["sources"] == sources() and doc["artifacts"] == ARTIFACTS,
            "changed client profile")
    result = native.client_result(doc["row"])
    require(result == doc["row"]["verdict"], "different client receipt")
    return result


if __name__=="__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("record",type=Path)
    parser.add_argument("--capture",type=Path)
    args = parser.parse_args()
    if args.capture:
        require(not args.record.exists(),"choose a new file")
        doc = capture(args.capture)
        verify(doc, b.git(ROOT,"rev-parse","HEAD"))
        with args.record.open("x",encoding="utf8",newline="\n") as writer:
            json.dump(doc,writer,indent=2)
            writer.write("\n")
    doc = json.loads(args.record.read_bytes())
    print(verify(doc,doc["suite"]))
