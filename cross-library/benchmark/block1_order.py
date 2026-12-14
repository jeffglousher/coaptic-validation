"""Rotate shared-port final order to separate the opening and finishing positions."""
from pathlib import Path
import sys
from unittest.mock import patch

import block1_axis as axis
from block1_axis import base, require
import block1_axis_view as analysis

POSITIONS = {"middle-first":[1,0,2],"first-first":[0,2,1]}


def policy(name):
    original = axis.policy("shared-port")
    sequence = POSITIONS[name]
    return dict(original,id="WIN-BLOCK1-ORDER-"+name.upper(),
                question="Is successful recognition associated with opening order, finishing order, or both?",
                procedure=original["procedure"].replace("Finish in reverse.",
                    f"Finish in zero-based opening positions {sequence}."),
                comparison="Combine these two rotations with the original 2,1,0 order. Each opening "
                           "and finishing combination occurs twice per stack. Use all 18 trials "
                           "per stack. Report initial effects, final codes, counter probes, reuse and "
                           "atomic service separately. Do not infer a lookup algorithm or performance.",
                oracle="block1_order_view.verify and block1_marked_view.inspect_window")


def inputs(stage,name):
    commands,active,meta=axis.inputs(stage,"shared-port")
    anchor=analysis.RUNS["shared-port"][0]
    previous=base.old.phase.read(base.x.BASE/"block1-shared-port.json.gz",anchor)["plan"]
    expected=dict(previous,suite=meta["suite"],reference=dict(previous["reference"],suite=meta["suite"]))
    base.x.equal(meta,{k:v for k,v in expected.items() if k!="started"},"different single-port plan")
    return commands,active,dict(meta,policy=policy(name),rotation=name,earlier=anchor,
                      driver_order=base.x.c.observe.digest(Path(__file__)))


def offer(name,lanes,exchange,sample):
    next_probe = 0
    def counter():
        nonlocal next_probe
        exchange(3,base.hold.u.probe(next_probe),None)
        next_probe += 1
    def send(lane,n,group=0):
        return exchange(0,base.hold.pair.put(group,lane,n),n)
    def prefix(lane,group=0):
        return all(send(lane,n,group) in ("continue","clear") for n in range(15))

    counter()
    sample()
    admitted=[]
    for lane in lanes:
        admitted.append(prefix(lane))
        counter()
        sample()
    for index in POSITIONS[name]:
        if admitted[index]:
            send(lanes[index],15)
            counter()
    sample()
    fresh=prefix(lanes[-1],2)
    counter()
    if fresh:
        send(lanes[-1],15,2)
    counter()
    sample()


def run(stage,name,out):
    require(name in POSITIONS,"unknown rotation")
    with (patch.object(base,"inputs",lambda root:inputs(root,name)),
          patch.object(base,"marked",lambda selected:axis.maker("shared-port",selected)),
          patch.object(base.hold,"offer",lambda *args:offer(name,*args))):
        base.capture(stage,out)


if __name__=="__main__":
    run(Path(sys.argv[1]).resolve(),sys.argv[2],Path(sys.argv[3]).resolve())
