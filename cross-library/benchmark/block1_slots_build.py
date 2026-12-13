"""Build the two fixed-capacity treatments under the registered Cargo lane."""
from pathlib import Path
import json
import os
import subprocess
import sys
import blocks_build as original
from long_blocks import b, require, save, load_archive, observe_peer

CORE="801e306e0c4ba5284e9d20ea8aabd92db6838a23"
NAME="coaptic-upload-slots"
SOURCE=b.PEERS/"coaptic-udp"/"examples"/(NAME+".rs")
ARGS=["cargo","+1.99.0","build","--offline","--locked","--release","--message-format=json-render-diagnostics",
      "--config","profile.release.package.coaptic.codegen-units=8","-p","coaptic-udp","--example",NAME]


def identity():
    core=b.SUITE.parent/"coaptic-benchmark-source"
    require(not any(b.git(p,"status","--porcelain") for p in (b.SUITE,core)) and
            b.git(core,"rev-parse","HEAD")==CORE and
            b.git(core,"diff","--name-only",original.CORE,CORE)=="PLAN.md","unverified source")
    require(not any(k.startswith("CARGO_PROFILE_") or k in ("RUSTFLAGS","CARGO_ENCODED_RUSTFLAGS",
                "RUSTUP_TOOLCHAIN","CARGO_BUILD_TARGET") for k in os.environ)
            and os.environ.get("CARGO_INCREMENTAL")=="0" and os.environ.get("CARGO_BUILD_JOBS")=="2",
            "unrecorded flags")
    ref=load_archive()["udp_features"]
    rust,cargo,lock=b.capture(["rustc","+1.99.0","-vV"]),b.capture(["cargo","+1.99.0","-V"]),b.digest(b.SUITE/"Cargo.lock")
    require((rust,cargo,lock)==(ref["rust"],ref["cargo"],ref["lock"]),"toolchain changed")
    return dict(core=CORE,suite=b.git(b.SUITE,"rev-parse","HEAD"),rust=rust,cargo=cargo,lock=lock,args=ARGS,
                jobs=2,incremental=False,source=observe_peer.digest(SOURCE),builder=observe_peer.digest(Path(__file__)))


def build(out):
    info=identity()
    out.mkdir()
    log=out/"build.log"
    with log.open("xb") as file:
        subprocess.run(ARGS,cwd=b.SUITE,stdout=file,check=True,timeout=300)
    events=[json.loads(line) for line in log.read_bytes().splitlines()]
    require(events[-1]==dict(reason="build-finished",success=True),"incomplete build")
    evidence={}
    for name,path,features in (("coaptic",b.SUITE.parent/"coaptic-benchmark-source/src/lib.rs",["oscore","std"]),
                                (NAME,SOURCE,[])):
        unit,=(r for r in events if r["reason"]=="compiler-artifact" and r["target"]["name"]==name)
        require(Path(unit["target"]["src_path"]).samefile(path) and unit["fresh"] is False and
                unit["profile"]["opt_level"]=="3" and not unit["profile"]["debug_assertions"]
                and not unit["profile"]["test"] and unit["features"]==features,"wrong or cached "+name)
        evidence[name]=dict(fresh=False,profile=unit["profile"],features=features,
                            files=[b.digest(Path(p)) for p in unit["filenames"]])
    exe=out/(NAME+".exe")
    with exe.open("xb") as file:
        file.write(Path(unit["executable"]).read_bytes())
    sizes={mode:int(b.capture([exe,mode,"size"])) for mode in ("one","two")}
    require(b.digest(exe) in evidence[NAME]["files"] and info==identity(),"source drift")
    save(out/"build.json",dict(**info,binary=b.digest(exe),log=b.digest(log),units=evidence,sizes=sizes))
    print(b.digest(out/"build.json"),b.digest(exe),sizes,flush=True)


if __name__=="__main__":
    build(Path(sys.argv[1]))
