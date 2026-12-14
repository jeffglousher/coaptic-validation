"""Build the current Coaptic UDP bootstrap example in the registered debug lane."""
import json
import os
from pathlib import Path
import subprocess
import sys

import edhoc_current
import rs_handshake as rs
from rs_handshake import b, p, require

CORE="f90a27c73662af90f433e4fc392d88cdd753e452"
ARGS=["cargo","+1.99.0","build","--offline","--locked","--features","std,edhoc",
      "--example","edhoc_udp_peer","--message-format=json-render-diagnostics",
      "--config","profile.dev.package.coaptic.codegen-units=18"]


def identity(root):
    require(b.git(root,"rev-parse","HEAD")==CORE and not b.git(root,"status","--porcelain")
            and not b.git(b.SUITE,"status","--porcelain")
            and b.digest(root/"Cargo.lock")==edhoc_current.LOCK,"changed checkout")
    require(not any(k.startswith("CARGO_PROFILE_") or k in ("RUSTFLAGS","CARGO_ENCODED_RUSTFLAGS",
                "RUSTUP_TOOLCHAIN","CARGO_BUILD_TARGET") for k in os.environ)
            and os.environ.get("CARGO_INCREMENTAL")=="0" and os.environ.get("CARGO_BUILD_JOBS")=="2",
            "unexpected flags")
    return dict(core=CORE,suite=b.git(b.SUITE,"rev-parse","HEAD"),args=ARGS,
                lock=edhoc_current.LOCK,builder=p.source_hash(Path(__file__)),
                example=p.source_hash(root/"examples/edhoc_udp_peer.rs"),jobs=2,incremental=False,
                rust=b.capture(["rustc","+1.99.0","-vV"]),cargo=b.capture(["cargo","+1.99.0","-V"]))


def build(root,out):
    before=identity(root)
    require(not out.exists() and not out.resolve().is_relative_to(b.SUITE.parent),"new stage")
    out.mkdir()
    log=out/"build.log"
    with log.open("xb") as stream:
        subprocess.run(ARGS,cwd=root,stdout=stream,check=True,timeout=300)
    rows=[json.loads(line) for line in log.read_bytes().splitlines()]
    require(rows[-1]==dict(reason="build-finished",success=True),"build stopped")
    units={}
    for name,src in (("coaptic","src/lib.rs"),("edhoc_udp_peer","examples/edhoc_udp_peer.rs")):
        item,=(r for r in rows if r["reason"]=="compiler-artifact" and r["target"]["name"]==name)
        require(not item["fresh"] and Path(item["target"]["src_path"]).samefile(root/src)
                and item["features"]==edhoc_current.FEATURES,"stale example or core")
        units[name]=dict(fresh=False,features=item["features"],profile=item["profile"],
                          files=[b.digest(Path(k)) for k in item["filenames"]])
    require(identity(root)==before,"source change during build")
    exe=out/"edhoc_udp_peer.exe"
    with exe.open("xb") as f:
        f.write(Path(item["executable"]).read_bytes())
    receipt=dict(**before,units=units,log=b.digest(log),image=b.digest(exe))
    require(receipt["image"] in units["edhoc_udp_peer"]["files"],"changed example")
    file=out/"build.json"
    with file.open("xb") as f:
        f.write(rs.encode(receipt))
    print(b.digest(file),receipt["image"])


if __name__=="__main__":
    build(Path(sys.argv[1]),Path(sys.argv[2]))
