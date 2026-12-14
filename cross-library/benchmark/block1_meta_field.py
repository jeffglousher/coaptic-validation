"""Repeat the five-image 97 Hz campaign with the shared metadata candidate."""
from pathlib import Path
import sys
from unittest.mock import patch

import block1_field_view as original
import block1_meta_view as candidate
from block1_field import b, require, x
from block1_field_view import f

BASE = f.inputs
POLICY = dict(f.POLICY,id="WIN-BLOCK1-META-97",
    applicability=f.POLICY["applicability"]+" Coaptic 1efed8b. Retain the same three-slot "
        "mode verified in the metadata depth series. All four peer images stay fixed.",
    limits=f.POLICY["limits"]+" Report the original five-server timings separately. "
        "Different host load and run times preclude attributing a speed difference to storage.")


def metadata(root,previous,suite):
    build = candidate.phase.read(root/candidate.FILES[candidate.DEPTH],
                                 candidate.PACKED[candidate.DEPTH])["plan"]["build"]
    seal = candidate.BUILDS[candidate.DEPTH]
    require(candidate.digest(build)==seal and build["core"]==candidate.CORE,"wrong metadata build")
    return dict(previous,suite=suite,policy=POLICY,core=candidate.CORE,build=seal,
                previous=candidate.PACKED[candidate.DEPTH],reference=original.SHA,
                images=dict(previous["images"],coaptic=build["binary"]),
                collector=x.c.observe.digest(Path(__file__)))


def inputs(stage):
    commands,active,old = BASE(stage)
    x.equal(old,dict(original.metadata(x.BASE),suite=old["suite"]),"different controls")
    prior = candidate.load(x.BASE)[candidate.DEPTH]
    require(all(row["matched"] and row["targets"][1]==("FAIL" if row["actor"]==f.DIAGNOSTIC else "PASS")
                for row in prior["rows"] if row["arm"] not in ("two","short")),"changed wire profile")
    expected = metadata(x.BASE,old,old["suite"])
    folder = stage/"meta-1/build"
    build = b.load(folder/"build.json")
    path = folder/(candidate.study.OLD.NAME+".exe")
    require(b.digest(folder/"build.json")==expected["build"] and
            b.digest(folder/"build.log")==build["log"] and
            b.digest(path)==expected["images"]["coaptic"] and
            build["modes"]["three"]==[3,4096] and
            int(b.capture([path,"three","size"]))==prior["sizes"]["three"],"wrong release")
    commands["coaptic"] = [path,"three"]
    active = dict(active,server=expected["images"])
    return commands,active,expected


def run(stage,out):
    with patch.object(f,"inputs",inputs):
        f.run(stage,out)


if __name__=="__main__":
    run(*(Path(arg).resolve() for arg in sys.argv[1:]))
