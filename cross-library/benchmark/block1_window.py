"""Repeat the pinned 1e43e51 workload with window-relative Q metadata."""
from pathlib import Path
import sys
from unittest.mock import patch

import block1_q_view as anchor
from block1_q_view import require, q, x

ORIGINAL = q.identity
CHANGES = ["PLAN.md","src/storage/block.rs"]
POLICY = dict(q.POLICY,id="WIN-BLOCK1-Q-WINDOW",
              oracle="block1_window_view.verify and block1_hold_view.replay",
              acceptance="All 14 ordered service results and all request and reply bytes must "
                         "match the 1e43e51 control. The fixed App must save at least eight bytes "
                         "per configured transmit and receive slot in all three profiles without "
                         "changing capacities or features. Do not offset a loss with another arm. "
                         "All original product failures remain visible. This checks shared "
                         "storage on classic Block1. No Q-Block wire result or CPU rank.")


def identity(stage):
    _,meta = ORIGINAL(stage)
    folder = stage/"q-receipt-1/build"
    file = folder/"build.json"
    binary = folder/(q.build.NAME+".exe")
    old = q.b.load(file)
    require(q.b.digest(file)==anchor.BUILD and old["core"]==anchor.CORE
            and q.b.digest(binary)==old["binary"] and q.b.digest(folder/"build.log")==old["log"]
            and old["sizes"]=={k:int(q.b.capture([binary,k,"size"])) for k in q.build.MODES},
            "wrong compact receipt baseline")
    require(q.b.git(q.ROOT,"diff","--name-only",anchor.CORE,meta["core"]).splitlines()==CHANGES,
            "unexpected source differences")
    return old,dict(meta,original=anchor.BUILD,previous=anchor.PACKED,
                    changed={k:meta["changed"][k] for k in CHANGES},
                    driver_window=x.c.observe.digest(Path(__file__)))


def run(stage,root):
    with patch.object(q,"identity",identity),patch.object(q,"POLICY",POLICY):
        q.run(stage,root)


if __name__=="__main__":
    run(*(Path(arg).resolve() for arg in sys.argv[1:]))
