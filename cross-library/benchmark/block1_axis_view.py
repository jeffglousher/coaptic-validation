"""Replay the one-port and shared-tag application controls against the original images."""
from datetime import datetime
from functools import partial
from pathlib import Path
from statistics import median

import block1_axis as axis
from block1_marked_view import common, h, inspect_window as inspect_original, require, study, x

SUITE = "87e49eb86d219fef09565e6a9c9bddbc32c9f617"
RUNS = {
    "shared-port": ("cf30ab70a1c9651a1f67eef62d4c522e85840b696c39789f1e6b305c9b995881",
                    "34ec79cfe841bb4ecd4975daa667d44042550d0698a4c09c4c3feec0623fd30e"),
    "shared-tag": ("6bf5ecc453b5353676616c4fcd890147c03de8efab5bcac0b9244ce5e206cccc",
                   "34521e9e011cb30a31288d2ed7f70cbb3891ba4686dc3fe60f57f8e8211c71e8"),
}
NOTE = ("Each row is an application observation with three logical uploads. The lane is "
        "the operation index. The same port carries all three in shared-port. In shared-tag "
        "three separate ports use tag 01. The fourth PUT always uses a fresh tag. A reuse "
        "pass requires a fresh 2.04 stored and one more effect relative to the preceding count. "
        "It cannot repair an earlier loss. Current observations do not identify an internal cause.")


def inspect_window(row, treatment):
    require(treatment in RUNS,"unknown identity control")
    return inspect_original(row,treatment)


def verify(treatment, doc, previous):
    plan, end, rows = doc["plan"], doc["finish"], doc["windows"]
    require(len(rows)==30 and common.digest(end)==RUNS[treatment][1]
            and common.digest(plan)==end["plan"]
            and [common.digest(r,True) for r in rows]==end["hashes"], "incomplete identity run")
    old = previous["plan"]
    ref = dict(old["reference"], suite=SUITE)
    x.equal(plan,dict(old, suite=SUITE,reference=ref,control=axis.reference.PACKED,
                      policy=axis.policy(treatment),axis=treatment,started=plan["started"],
                      extension=x.c.observe.digest(Path(axis.__file__))),"changed peer or profile")
    require(datetime.fromisoformat(previous["finish"]["finished"])<datetime.fromisoformat(plan["started"]),
            "control order")
    layout = dict(doc,plan=dict(plan,order=[item[:2] for item in plan["order"]]))
    active = dict(server=old["images"],python_image=ref["python_worker"])
    results,span = common.trials(layout,active,("three",),partial(inspect_window,treatment=treatment))
    elapsed = [r["duration_ns"] for r in results]
    return dict(suite=SUITE,core=plan["core"],policy=axis.reference.display_policy(plan["policy"]),versions=ref["versions"],
                evidence="block1-"+treatment+".json.gz",rows=results,span_s=span,
                duration_ns=[median(elapsed),min(elapsed),max(elapsed)],boundary=NOTE,axis=treatment)


def load(root):
    control = h.phase.read(root/axis.reference.FILE,axis.reference.PACKED)
    data = []
    last = control["finish"]["finished"]
    for treatment,(pin,_) in RUNS.items():
        doc=h.phase.read(root/("block1-"+treatment+".json.gz"),pin)
        require(datetime.fromisoformat(last)<datetime.fromisoformat(doc["plan"]["started"]),"overlap")
        last=doc["finish"]["finished"]
        data.append(verify(treatment,doc,control))
    return data


def markdown(groups):
    return "\n".join(axis.reference.markdown(g) for g in groups)
