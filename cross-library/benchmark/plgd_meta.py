"""Repeat all twelve Go 3.9.2 directions with the shared metadata candidate."""
from pathlib import Path
import sys
from unittest.mock import patch

import plgd_window as base
from plgd_window import w, source
from block1_meta_view import CORE

IMAGE = "137a997fdb6dbd769ce3be885b085ffad5874b46c24ee499e5c77b88c3f43e1e"
RECEIPT = "d27b1e11beb5f30bf4ee2981c31913c3828358f5088dc4c9c58cb392f1431445"
BINS = dict(base.BINS,coaptic=IMAGE)
POLICY = dict(base.POLICY,binaries=BINS,rust=CORE)


def inputs(stage):
    with (patch.object(base,"IMAGE",IMAGE),patch.object(base,"RECEIPT",RECEIPT),
          patch.object(base,"BINS",BINS),patch.object(base,"CORE",CORE)):
        images,proof = base.inputs(stage)
    return images,dict(proof,metadata=source(sys.modules[__name__]))


if __name__=="__main__":
    with patch.object(w,"inputs",inputs),patch.object(w,"POLICY",POLICY):
        w.capture(*(Path(arg).resolve() for arg in sys.argv[1:]))
