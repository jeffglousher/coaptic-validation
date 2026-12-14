"""Repeat the measured upload windows with the current Rust image and unchanged C."""
from pathlib import Path
import sys
from unittest.mock import patch

import block1_window_view as current
import block1_pace as pace
from block1_pace import b, x, require

ORIGINAL = pace.inputs
POLICY = dict(pace.POLICY,id="WIN-BLOCK1-18909FA",
    question="Does the smaller three-slot release meet the original 97 Hz workload against "
             "the same C peer, and how large is the spread between identical binaries?",
    profile=pace.POLICY["profile"].replace(
        "Same Coaptic three by 4096 B and libcoap 4.3.5 programs from the depth trial.",
        "Coaptic 18909fa three by 4096 B from the window trial and original libcoap 4.3.5."),
    acceptance=pace.POLICY["acceptance"]+" Keep every loss. Timing requires all scheduled "
        "pairs to finish before the next release in every full window. Show each round's "
        "CPU and p99 change against C, plus identical-image spread. A single miss fails that "
        "server's timing target. This diagnostic cannot qualify a profile.",
    limits=pace.POLICY["limits"]+" The historical comparison is unpaired. No inference of "
        "causation from different collection times. No claims about native library clients.")


def inputs(stage):
    commands,active,meta = ORIGINAL(stage)
    folder = stage/"q-window-1/build"
    image = folder/(pace.depth.build.NAME+".exe")
    receipt = b.load(folder/"build.json")
    require(b.digest(folder/"build.json")==current.BUILD and receipt["core"]==current.CORE
            and receipt["binary"]==b.digest(image) and receipt["log"]==b.digest(folder/"build.log")
            and receipt["sizes"]["three"]==int(b.capture([image,"three","size"]))==40280,
            "different Rust build or size")
    result = current.load(x.BASE)
    require(result["status"]=="PASS" and
            all([r["three"] for r in result["rows"] if r["arm"]==arm]==["PASS","PASS"]
                for arm in ("three","libcoap")),"missing capacity control")
    commands["three"] = [image,"three"]
    active = dict(active,server=dict(active["server"],coaptic=receipt["binary"]))
    meta["source"][Path(__file__).name] = x.c.observe.digest(Path(__file__))
    return commands,active,dict(meta,core=current.CORE,build=current.BUILD,
                                reference=current.PACKED,policy=POLICY,
                                images=dict(meta["images"],coaptic=receipt["binary"]))


def run(stage,pilot,full):
    require(not pilot.exists() and not full.exists(),"two fresh private folders required")
    with patch.object(pace,"inputs",inputs),patch.object(pace,"POLICY",POLICY):
        pace.capture(stage,pilot,True)
        # The existing gate checks the pilot's complete independent transcript
        # and verifies matching images, sources and policy again before traffic.
        pace.capture(stage,full,False,pilot)


if __name__=="__main__":
    run(*(Path(arg).resolve() for arg in sys.argv[1:]))
