"""Fresh release build for the Block1 storage refusal comparison."""
import json
import os
from pathlib import Path
import subprocess
import sys

import block1_wait as wait
from block1_slots import b,build,clock,require,x


def identity(before):
    core=b.SUITE.parent/"coaptic-benchmark-source"
    require(not b.git(core,"status","--porcelain") and not b.git(b.SUITE,"status","--porcelain"),
            "use clean checkouts")
    revision=b.git(core,"rev-parse","HEAD")
    changed=b.git(core,"diff","--name-only",before["core"],revision).splitlines()
    require(set(changed)-{"PLAN.md"}=={"src/app/mod.rs","src/app/tests.rs","src/app/notification_scratch_tests.rs","src/storage/engine.rs"},"unexpected core changes")
    require(b.digest(b.SUITE/"Cargo.lock")==before["lock"] and before["source"]==x.c.observe.digest(build.SOURCE)
            and before["args"]==build.ARGS and b.capture(["cargo","+1.99.0","-V"])==before["cargo"] and
            b.capture(["rustc","+1.99.0","-vV"])==before["rust"] and
            x.c.observe.digest(wait.WAIT)==before["udp_wait"],"changed compiler, dependencies or fixture")
    env=os.environ
    require(env.get("CARGO_INCREMENTAL")=="0" and env.get("CARGO_BUILD_JOBS")=="2" and
            not any(k.startswith("CARGO_PROFILE_") or k in ("RUSTFLAGS","CARGO_ENCODED_RUSTFLAGS",
                    "RUSTUP_TOOLCHAIN","CARGO_BUILD_TARGET") for k in env),"uncontrolled flags")
    return dict(core=revision,suite=b.git(b.SUITE,"rev-parse","HEAD"),control=wait.BUILD,
                changed={name:x.c.observe.digest(core/name) for name in changed},
                compiler_driver=x.c.observe.digest(Path(__file__)))


def build_candidate(stage,out):
    ref=stage/"upload-wait-1/build.json"
    require(b.digest(ref)==wait.BUILD,"wrong reference")
    old=json.loads(ref.read_bytes())
    info=identity(old)
    out.mkdir()
    log=out/"build.log"
    with log.open("xb") as file:
        subprocess.run(build.ARGS,cwd=b.SUITE,stdout=file,check=True,timeout=300)
    events=[json.loads(line) for line in log.read_bytes().splitlines()]
    require(events[-1]==dict(reason="build-finished",success=True),"incomplete build")
    units={}
    for name,source in (("coaptic",b.SUITE.parent/"coaptic-benchmark-source/src/lib.rs"),(build.NAME,build.SOURCE)):
        unit,=(r for r in events if r["reason"]=="compiler-artifact" and r["target"]["name"]==name)
        previous=old["units"][name]
        files=[b.digest(Path(p)) for p in unit["filenames"]]
        require(Path(unit["target"]["src_path"]).samefile(source) and unit["features"]==previous["features"]
                and unit["profile"]==previous["profile"] and not unit["fresh"] and files!=previous["files"],
                "cached or different build")
        units[name]=dict(fresh=False,profile=unit["profile"],features=unit["features"],files=files)
    binary=out/(build.NAME+".exe")
    with binary.open("xb") as new:
        new.write(Path(unit["executable"]).read_bytes())
    sizes={mode:int(b.capture([binary,mode,"size"])) for mode in ("one","two","ready")}
    require(b.digest(binary)==files[0] and identity(old)==info and sizes==old["sizes"],"binary or size drift")
    clock.save(out/"build.json",dict(**info,log=b.digest(log),binary=b.digest(binary),units=units,sizes=sizes))
    print(b.digest(out/"build.json"),b.digest(binary),sizes)


if __name__=="__main__":
    build_candidate(Path(sys.argv[1]),Path(sys.argv[2]))
