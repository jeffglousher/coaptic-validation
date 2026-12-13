"""Build the current Windows UDP arm on the existing registered Cargo lane."""
from pathlib import Path
import json
import os
import subprocess
import sys

import long_blocks as old
from long_blocks import b,five,require
import udp_replay

CORE="dc685f9fc20fe25f3bfd3fce3a3eeda2cd738bc5"
CHECKOUT="6b539f1e973ce1141f57dea1e4b5731778fffbca"
ARGS=["cargo","+1.99.0","build","--offline","--locked","--release","--message-format=json-render-diagnostics",
      "-p","coaptic-udp","-p","coap-rs-peer"]


def identity():
    core=b.SUITE.parent/"coaptic-benchmark-source"
    ref=old.load_archive()["udp_features"]
    require(all(not b.git(p,"status","--porcelain") for p in (b.SUITE,core))
            and b.git(core,"rev-parse","HEAD")==CHECKOUT and
            b.git(core,"diff","--name-only",CORE,CHECKOUT)=="PLAN.md","dirty or different candidate")
    require(not any(k.startswith("CARGO_PROFILE_") or k in ("RUSTFLAGS","CARGO_ENCODED_RUSTFLAGS",
                "RUSTUP_TOOLCHAIN","CARGO_BUILD_TARGET") for k in os.environ)
            and os.environ.get("CARGO_INCREMENTAL")=="0" and os.environ.get("CARGO_BUILD_JOBS")=="2",
            "unrecorded build flags")
    lock=b.digest(b.SUITE/"Cargo.lock")
    rust=b.capture(["rustc","+1.99.0","-vV"])
    cargo=b.capture(["cargo","+1.99.0","-V"])
    require((rust,cargo,lock)==(ref["rust"],ref["cargo"],ref["lock"]),"tool or dependency change")
    return dict(core=CORE,checkout=CHECKOUT,suite=b.git(b.SUITE,"rev-parse","HEAD"),
                rust=rust,cargo=cargo,lock=lock,args=ARGS,jobs=2,incremental=False,
                source=old.observe_peer.digest(Path(__file__)),
                fixture=old.observe_peer.digest(b.PEERS/"coaptic-udp/src/main.rs"),
                udp_wait=old.observe_peer.digest(core/"examples/support/udp_wait.rs"))


def build(folder):
    before=identity()
    folder.mkdir()
    log=folder/"build.log"
    with log.open("xb") as f:
        subprocess.run(ARGS,cwd=b.SUITE,stdout=f,timeout=300,check=True)
    events=[json.loads(line) for line in log.read_bytes().splitlines()]
    ref=old.load_archive()["udp_features"]
    graph=udp_replay.graph(events)
    require(graph==ref["graph"],"changed dependency graph")
    candidate=folder/"coaptic-udp.exe"
    file,=(e["executable"] for e in events if e["reason"]=="compiler-artifact"
           and e["target"]["name"]=="coaptic-udp")
    with candidate.open("xb") as f:
        f.write(Path(file).read_bytes())
    units=five.artifact_receipt(log,("coaptic-udp","coaptic"),candidate)
    require(identity()==before,"changed checkout")
    old.save(folder/"build.json",dict(**before,graph=graph,build=units,log=b.digest(log)))
    print("Fresh rebuild",b.digest(candidate),graph)


if __name__=="__main__":
    build(Path(sys.argv[1]))
