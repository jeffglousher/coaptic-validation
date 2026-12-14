"""Repeat the four Go directions without changing the process peers or checks."""
from pathlib import Path
import sys
from unittest.mock import patch

import plgd_ack_view as previous
from plgd_ack_view import w, p, require, source
from block1_window_view import CORE

IMAGE = "9e13c1bcc85a0cdf8061507c9e5dd50081c3908ebf34bfe8a4b87f2005ffda46"
RECEIPT = "3d7e8ce813546e24d9971527a94a0c69bc194bd34baeb0ce62bebba2b057f526"
BINS = dict(w.BINS,coaptic=IMAGE)
POLICY = dict(w.POLICY,binaries=BINS,rust=CORE,control=previous.ack.WIRE,
              coverage="All twelve local operations in the same order. Change only the Rust "
                       "process image. Grade every trace independently, including both C "
                       "directions. Retain previous failures. No timing or package retest.")


def inputs(stage):
    root = p.q.ROOT
    core = root/"coaptic"
    require(not p.b.git(root,"status","--porcelain") and not p.b.git(core,"status","--porcelain")
            and p.b.git(core,"rev-parse","HEAD")==CORE,"changed checkout")
    folder = stage/("q-"+CORE[:7])
    images = dict(p.paths(stage),coaptic=folder/"peer-coaptic.exe")
    require({k:p.b.digest(v) for k,v in images.items()}==BINS
            and p.b.digest(folder/"rust.json")==RECEIPT,"changed image or receipt")
    proof = p.b.load(folder/"rust.json")
    require(p.b.digest(folder/"rust-build.jsonl")==proof["log"],"changed build log")
    old = w.documents()[-1]["inputs"]
    require(old["python"]==p.platform.python_version() and old["platform"]==p.platform.platform()
            and old["arch"]==p.platform.machine() and old["sources"]==p.sources(),
            "changed wire controls")
    return images,dict(suite=p.b.git(root,"rev-parse","HEAD"),rust=proof,collector=source(w),
                       window=source(sys.modules[__name__]),control=previous.ack.WIRE,images=BINS)


if __name__=="__main__":
    with patch.object(w,"inputs",inputs),patch.object(w,"POLICY",POLICY):
        w.capture(*(Path(arg).resolve() for arg in sys.argv[1:]))
