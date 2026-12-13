"""One compiled control for two full, three full and three short incoming bodies."""
import json
from pathlib import Path
import subprocess
import sys

import block1_refusal_build as ref
from block1_hold import phase, b, clock, x, require

NAME = "coaptic-upload-depth"
SOURCE = ref.build.SOURCE.with_name(NAME+".rs")
MODES = {"two":[2,4096], "three":[3,4096], "short":[3,1024]}
ARGS = [*ref.build.ARGS[:-1],NAME]


def inputs(stage):
    prior = stage/"upload-wait-1/build.json"
    require(b.digest(prior)==ref.wait.BUILD, "changed compiler control")
    original = json.loads(prior.read_bytes())
    meta = ref.identity(original)
    root = b.SUITE.parent/"coaptic-benchmark-source"
    latest = phase.read(x.BASE/phase.REUSE_ARCHIVE,phase.REUSE_SHA)["plan"]["build"]
    require(b.git(root,"diff","--name-only",latest["core"],meta["core"])=="PLAN.md",
            "source no longer matches the recovery build")
    return latest, dict(suite=meta["suite"],core=meta["core"], control=phase.REUSE_SHA,
        builder=x.c.observe.digest(Path(__file__)), source=x.c.observe.digest(SOURCE),
        previous=x.c.observe.digest(ref.build.SOURCE), wait=original["udp_wait"],
        rust=original["rust"], cargo=original["cargo"], lock=original["lock"], args=ARGS,
        modes=MODES, incremental=False,jobs=2)


def build(stage,out):
    old,meta = inputs(stage)
    require(not out.exists() and not out.resolve().is_relative_to(b.SUITE.parent), "new private directory")
    out.mkdir()
    log = out/"build.log"
    with log.open("xb") as stream:
        subprocess.run(ARGS,cwd=b.SUITE,stdout=stream,check=True,timeout=300)
    rows = [json.loads(line) for line in log.read_bytes().splitlines()]
    require(rows[-1]==dict(reason="build-finished",success=True), "Cargo did not finish")
    units = {}
    for name,source in (("coaptic",b.SUITE.parent/"coaptic-benchmark-source/src/lib.rs"),(NAME,SOURCE)):
        unit, = (v for v in rows if v["reason"]=="compiler-artifact" and v["target"]["name"]==name)
        previous = old["units"]["coaptic" if name=="coaptic" else ref.build.NAME]
        files = [b.digest(Path(p)) for p in unit["filenames"]]
        require(Path(unit["target"]["src_path"]).samefile(source) and unit["features"]==previous["features"]
                and unit["profile"]==previous["profile"], "changed source, features or profile")
        require(files==previous["files"] if name=="coaptic" else unit["fresh"] is False,
                "library differs from the verified build or example not rebuilt")
        units[name] = dict(fresh=unit["fresh"], features=unit["features"], profile=unit["profile"], files=files)
    binary = out/(NAME+".exe")
    with binary.open("xb") as file:
        file.write(Path(unit["executable"]).read_bytes())
    sizes = {mode:int(b.capture([binary,mode,"size"])) for mode in MODES}
    require(sizes["two"]==old["sizes"]["ready"] and b.digest(binary)==files[0]
            and inputs(stage)==(old,meta), "different controls")
    clock.save(out/"build.json",dict(**meta,log=b.digest(log),binary=b.digest(binary),units=units,sizes=sizes))
    print(b.digest(out/"build.json"),b.digest(binary),sizes,flush=True)


if __name__=="__main__":
    build(Path(sys.argv[1]),Path(sys.argv[2]))
