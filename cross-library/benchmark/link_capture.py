"""Capture the existing CoAP#4 LINK tests and supplemental size queries offline."""
import argparse
import os
from pathlib import Path
import platform
import subprocess
import tempfile
import time

import conditional_capture as build

TEST = "td_coap_link"
PAIRS = [("coap-rs","coaptic"),("coaptic","coap-rs"),("coaptic","coaptic"),("coap-rs","coap-rs")]
IDS = [f"TD_COAP_LINK_{n:02}" for n in range(1,10)]
CONTROLS = dict(SIZE_SHORT="sz=12",SIZE_PREFIX="sz=12*",SIZE_EXACT="sz=123",
                SIZE_1024="sz=1024",SIZE_2000="sz=2000")
CASES = [(case,*pair) for case in IDS+list(CONTROLS) for pair in PAIRS]
ARGS = ["--test-threads=1","--show-output","--exact",TEST]
RULE = dict(
    topology="Unprotected IPv4 UDP loopback, ephemeral ports. One server per workflow.",
    scope="Shared application directory and query filter. No independent endpoint or default port credit.",
    queries=CONTROLS,
    directory="Members test, link1, link2, link3, path, large. With 0-based indices expect all, 02, 0123, "
              "01, 01, 05, 1, 123, all. LINK09 also follows path to sub1.",
    sizes="Exact matches only unless a trailing wildcard is given. 12 matches nothing. 12* and 123 select test. "
          "Only the advertised size matches large. 1024 historical, 2000 corrected.",
    profiles="Historical Type1/Type2/If* and empty rt. Corrected type1/type2/if* and other. "
             "Require nonempty typed relation values for a strict fixture result. Retain literal conflicts.",
    wire="Request 64-byte blocks for the directory. Check every request, response, offset, association, "
         "content format, complete members and exact bytes. Compare all available taps.",
    limits="One serial attempt per cell, no retry or exclusion. Do not infer UI display, live extraction "
           "of query types, general parser support, independent application code or performance.",
    seed="No suite randomness. Capture library identifiers and ephemeral ports privately.")


def name(case):
    return "-".join(case)+".pcap"


def capture(core,out):
    need = build.need
    prep = build.prep
    lane = Path(os.environ["CARGO_TARGET_DIR"]).resolve(strict=True)
    need(not out.exists() and all(not out.is_relative_to(r) for r in (lane,build.SUITE,core)),"new private destination")
    suite = prep.head(build.SUITE,None)
    prep.head(core,build.CORE)
    env = build.environment("stable")
    env["CARGO_BUILD_JOBS"] = "2"
    plan = dict(schema="coap4-link/1",suite=suite,core=build.CORE,
                cases=[name(case) for case in CASES],policy=RULE,driver=build.source_hash(__file__),
                builder=build.source_hash(build.__file__),build=build.command(),args=ARGS,
                system=platform.platform(),machine=platform.machine(),
                rustc=subprocess.check_output(["rustc","+stable","-Vv"],env=env,text=True).strip(),
                cargo=subprocess.check_output(["cargo","+stable","-V"],env=env,text=True).strip())
    out.mkdir()
    build.save(out/"plan.json",plan)
    (out/"captures").mkdir()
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
        env["COAPTIC_LINK_CAPTURE_DIR"] = str(out/"captures")
        binary = build.digest(exe)
        start = time.time_ns()
        with (out/"test.log").open("xb") as log:
            proc = subprocess.run([str(exe),*ARGS],cwd=root/"crates/coaptic-plugtest",
                                  stdout=log,stderr=subprocess.STDOUT,env=env,timeout=90)
        end = time.time_ns()
        need(build.digest(exe)==binary and build.digest(root/"Cargo.lock")==prep.SELECTED and
             build.source_hash(__file__)==plan["driver"] and build.source_hash(build.__file__)==plan["builder"]
             and build.size(out)<build.LIMIT,"changed collector, binary, lock or budget")
    prep.head(build.SUITE,suite)
    prep.head(core,build.CORE)
    build.save(out/"record.json",dict(plan=plan,inputs=prepared,units=units,executable=binary,
               start_ns=start,end_ns=end,exit=proc.returncode,files=build.files(out)))
    print(build.digest(out/"record.json"),proc.returncode,len(list((out/"captures").iterdir())),build.size(out),flush=True)
    return proc.returncode


if __name__=="__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("core",type=Path)
    cli.add_argument("out",type=Path)
    cli.add_argument("--leased",required=True,action="store_true")
    opt = cli.parse_args()
    raise SystemExit(capture(opt.core.resolve(strict=True),opt.out.resolve()))
