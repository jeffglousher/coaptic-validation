"""Build the same-size two-slot sleep and readiness controls in one executable."""
import json
from pathlib import Path
import subprocess
import sys

from block1_slots import BUILD,build,require,b,clock,x

WAIT=b.SUITE.parent/"coaptic-benchmark-source/examples/support/udp_wait.rs"


def compile_pair(stage,folder):
    prior=stage/"upload-slots-1/build.json"
    require(b.digest(prior)==BUILD,"different prior build")
    old=json.loads(prior.read_bytes())
    before=build.identity()
    require(before["core"]==old["core"] and before["args"]==old["args"],"different core or compiler options")
    folder.mkdir()
    log=folder/"build.log"
    with log.open("xb") as out:
        subprocess.run(build.ARGS,cwd=b.SUITE,stdout=out,check=True,timeout=300)
    events=[json.loads(line) for line in log.read_bytes().splitlines()]
    require(events[-1]==dict(reason="build-finished",success=True),"incomplete build")
    units={}
    for name,source in (("coaptic",b.SUITE.parent/"coaptic-benchmark-source/src/lib.rs"),(build.NAME,build.SOURCE)):
        unit,=(r for r in events if r["reason"]=="compiler-artifact" and r["target"]["name"]==name)
        previous=old["units"][name]
        files=[b.digest(Path(p)) for p in unit["filenames"]]
        require(Path(unit["target"]["src_path"]).samefile(source) and unit["features"]==previous["features"]
                and unit["profile"]==previous["profile"],"wrong Rust variant")
        if name=="coaptic":
            require(files==previous["files"],"Coaptic output differs from the verified rebuild")
        else:
            require(unit["fresh"] is False,"cached fixture")
        units[name]=dict(fresh=unit["fresh"],profile=unit["profile"],features=unit["features"],files=files)
    binary=folder/(build.NAME+".exe")
    with binary.open("xb") as new:
        new.write(Path(unit["executable"]).read_bytes())
    sizes={mode:int(b.capture([binary,mode,"size"])) for mode in ("one","two","ready")}
    require(b.digest(binary) in files and build.identity()==before and
            sizes==dict(old["sizes"],ready=old["sizes"]["two"]),"changed binary or footprint")
    clock.save(folder/"build.json",dict(**before,control=BUILD,compiler_driver=x.c.observe.digest(Path(__file__)),
               udp_wait=x.c.observe.digest(WAIT),log=b.digest(log),binary=b.digest(binary),units=units,sizes=sizes))
    print(b.digest(folder/"build.json"),b.digest(binary),sizes)


if __name__=="__main__":
    compile_pair(Path(sys.argv[1]),Path(sys.argv[2]))
