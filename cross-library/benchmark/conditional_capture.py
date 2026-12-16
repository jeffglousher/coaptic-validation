"""Offline CoAP#4 conditional workflow capture. Use the registered Cargo lease."""
import argparse
from hashlib import sha256
from itertools import product
import json
import os
from pathlib import Path
import platform
import subprocess
import tempfile
import time

from current_plug import SUITE, commands, digest, environment, need, prepare_current as prep, save
from plug_current import expected_profile
from plug_integrity import match_artifact, peer_libraries

CORE = "80d08de0f3d9f64d9e2566e06165135d431de912"
TD = ("tests/plugtest/td-coap4",)
TEST = "conditional_literal_workflows_refuse_incomplete_or_unowned_evidence"
PEERS = ("coaptic","coap-rs")
CASES = tuple(product(("20","21","22","23"),PEERS,PEERS))
LIMIT = 24*1024**2
RULE = dict(
    topology="Loopback IPv4 UDP. New ephemeral client socket per operation. One server per workflow.",
    scope="Fixture exchanges with shared application code and test state. No endpoint qualification or ranking.",
    expected={"20":"GET text then XML, matching Accept, format and representation.",
              "21":"GET then match with 2.03 and one unchanged tag. PUT then repeat old GET and verify new tag and body.",
              "22":"Read, conditional PUT, read, overwrite, stale PUT rejected with 4.12, read back concurrent value.",
              "23":"Create with If-None-Match, reject repeat with 4.12, read back original value."},
    wire="One CON/ACK per step. Check code, options, bytes, addresses, token, MID, order and state. "
         "All server taps, plus client taps for Coaptic. A different request on the same endpoints "
         "requires a distinct MID. Report the stricter YAML identities separately.",
    limits="One run per cell. No retransmission, race, cache implementation, human display, timing or storage claim. "
           "No automatic retry or exclusion. A missing log cannot pass. No substitution for fixed-port testing.",
    seed="No suite randomness. OS ports and library identifiers are recorded in the private capture.")


def name(case):
    return "TD_COAP_CORE_"+"-".join(case)+".pcap"


def command():
    app = list(commands("stable"))[1][2]
    return app[:app.index("--")]+["--test","interop","--no-run","-j","2"]


def artifacts(raw):
    """Require newly built product, fixture and test from the same clean tree."""
    events = [json.loads(line) for line in raw.splitlines() if line.startswith(b'{"reason":')]
    need(events and events[-1]=={"reason":"build-finished","success":True}
         and sum(e["reason"]=="build-finished" for e in events)==1,"incomplete build")
    libs = [e for e in events if e["reason"]=="compiler-artifact"]
    peer_libraries(libs)
    units = {}
    roots = set()
    runner = None
    for item in libs:
        target = item["target"]["name"]
        if target not in ("coaptic","coaptic_plugtest","interop"):
            continue
        test = target=="interop"
        core = target=="coaptic"
        features = ["oscore","std"] if core else ["default","dtls","oscore"]
        need(target not in units and expected_profile(item["profile"],test),"wrong profile or repeated target")
        unit = dict(package="coaptic" if core else "crates/coaptic-plugtest",target=target,
                    kind=["test" if test else "lib"],features=features,profile=item["profile"],fresh=False)
        tree,exe = match_artifact(item,unit)
        units[target] = unit
        roots.add(tree)
        if test:
            runner = exe[1]
    need(len(roots)==1 and len(units)==3 and runner,"missing test or source rebuild")
    return roots.pop(),runner,units


def source_hash(path):
    return sha256(Path(path).read_bytes().replace(b"\r\n",b"\n")).hexdigest()


def files(out):
    return {p.relative_to(out).as_posix():digest(p) for p in sorted(out.rglob("*"))
            if p.is_file() and p!=out/"record.json"}


def size(out):
    return sum(p.stat().st_size for p in out.rglob("*") if p.is_file())


def capture(core,out):
    lane = Path(os.environ["CARGO_TARGET_DIR"]).resolve(strict=True)
    need(not out.exists() and all(not out.is_relative_to(r) for r in (lane,SUITE,core)),"new private destination")
    suite = prep.head(SUITE,None)
    prep.head(core,CORE)
    env = environment("stable")
    env["CARGO_BUILD_JOBS"] = "2"
    args = ["--test-threads=1","--show-output","--exact",TEST]
    plan = dict(schema="coap4-conditionals/1",suite=suite,core=CORE,
                cases=[name(case) for case in CASES],policy=RULE,driver=source_hash(__file__),
                build=command(),args=args,system=platform.platform(),machine=platform.machine(),
                rustc=subprocess.check_output(["rustc","+stable","-Vv"],env=env,text=True).strip(),
                cargo=subprocess.check_output(["cargo","+stable","-V"],env=env,text=True).strip())
    out.mkdir()
    save(out/"plan.json",plan)
    (out/"captures").mkdir()
    with tempfile.TemporaryDirectory(dir=out,prefix="src-") as tmp:
        root = Path(tmp)/"v"
        prepared = prep.prepare(SUITE,core,root,suite,CORE)
        prepared["catalog"] = prep.export(SUITE,suite,root,TD)
        save(out/"inputs.json",prepared)
        need(size(out)<LIMIT-1024**2,"source budget")
        with (out/"cargo.log").open("xb") as log:
            build = subprocess.run(plan["build"],cwd=root,env=env,stdout=log,stderr=subprocess.STDOUT,timeout=300)
        need(build.returncode==0,"build failed, see cargo.log")
        tree,runner,units = artifacts((out/"cargo.log").read_bytes())
        exe = Path(runner)
        need(Path(tree).samefile(root) and exe.resolve(strict=True).parent.samefile(lane/"debug/deps"),"foreign executable")
        env["COAPTIC_CONDITIONAL_CAPTURE_DIR"] = str(out/"captures")
        binary = digest(exe)
        start = time.time_ns()
        with (out/"test.log").open("xb") as log:
            proc = subprocess.run([str(exe),*args],cwd=root/"crates/coaptic-plugtest",
                                  stdout=log,stderr=subprocess.STDOUT,env=env,timeout=90)
        end = time.time_ns()
        need(digest(exe)==binary and digest(root/"Cargo.lock")==prep.SELECTED and
             source_hash(__file__)==plan["driver"] and size(out)<LIMIT,"changed collector, binary, lock or budget")
    prep.head(SUITE,suite)
    prep.head(core,CORE)
    save(out/"record.json",dict(plan=plan,inputs=prepared,units=units,executable=binary,
         start_ns=start,end_ns=end,exit=proc.returncode,files=files(out)))
    print(digest(out/"record.json"),proc.returncode,len(list((out/"captures").iterdir())),size(out),flush=True)
    return proc.returncode


if __name__=="__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("core",type=Path)
    cli.add_argument("out",type=Path)
    cli.add_argument("--leased",required=True,action="store_true")
    opt = cli.parse_args()
    raise SystemExit(capture(opt.core.resolve(strict=True),opt.out.resolve()))
