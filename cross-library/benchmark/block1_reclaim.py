"""Test a new Block1 admission after releasing just one occupied slot."""
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
from unittest.mock import patch

import block1_depth as depth
import block1_field as f
import block1_field_view as baseline
from block1_depth import hold, b, clock, now, wire, require, x


MODES = depth.build.MODES
POLICY = dict(id="WIN-BLOCK1-RECLAIM",role="server",case="R-CAPACITY",rfc=hold.POLICY["rfc"],
    question="Can the same worker use one released slot while the other admitted bodies remain?",
    obligation="Measure separate two, three and four operation targets. A smaller capacity can "
        "meet its own target. A refusal is a service observation, not an RFC violation.",
    setup="Unprotected Windows IPv4 UDP loopback. The same five images as the 97 Hz comparison. "
        "Three Coaptic modes at 18909fa. Each directed order starts a new worker. Four distinct "
        "PUT ports. Counter GETs always use port index 3, including when that port holds a PUT. "
        "One outstanding CON in total. Reverse opening order and server order together.",
    procedure="Hold up to four 960-byte prefixes. Finish only the most recent admission. On the "
        "last offered port start and finish a new 1024-byte body with a new tag, even after "
        "refusal. Then finish every remaining original in reverse admission order. Probe initially, "
        "after every prefix and after each final. Observe 120 ms of final silence.",
    expected="First d admissions uninterrupted for depth d. Any remaining refusals must be "
        "contiguous at block zero with 4.13 or 5.03 and no Block1 option. No earlier effects. "
        "All Continue replies must carry M. Every admitted final needs 2.04 stored and exactly "
        "one new effect. The fresh PUT must succeed before finishing the other prefixes.",
    memory="Record worker private and peak working set after initial GET, each original prefix "
        "check, single release, new prefix, fresh completion and drain. Inline App bytes already "
        "include configured storage. Keep all three memory measures separate.",
    seed="Original pair.put group 0 on lanes 0..3, group 2 for new work. Distinct MIDs and tokens. "
        "Use counter indices from zero. Each body uses the controlled 1 KiB pattern in 64 B blocks.",
    limits="An observed depth is a lower bound on that fixture. Identical bodies and aggregate "
        "effects do not establish per-body identity, equal configured maxima or allocation parity. "
        "No timing, CPU, leak, independent client, security or device grade.",
    oracle="block1_reclaim_view.replay",deadline_ns=hold.LIMIT,block_bytes=64,
    body_sha256=hold.POLICY["body_sha256"],modes=MODES,max_bytes=768*1024)


def order():
    arms = ["two","libcoap","three","go-coap","short","coap-rs","aiocoap"]
    return [[arm,list(range(4))[::d]] for d in (1,-1) for arm in arms[::d]]


def offer(lanes, exchange, sample):
    index = 0

    def counter():
        nonlocal index
        exchange(3,hold.u.probe(index),None)
        index += 1

    def prefix(lane,group=0):
        return all(exchange(lane,hold.pair.put(group,lane,i),i) in ("continue","clear")
                   for i in range(15))

    def finish(lane,group=0):
        exchange(lane,hold.pair.put(group,lane,15),15)
        counter()

    pending = []
    counter()
    sample()
    for lane in lanes:
        if prefix(lane):
            pending.append(lane)
        counter()
        sample()
    if pending:
        finish(pending.pop())
    sample()
    admitted = prefix(lanes[-1],2)
    counter()
    sample()
    if admitted:
        finish(lanes[-1],2)
    sample()
    for lane in reversed(pending):
        finish(lane)
    sample()


def inputs(stage):
    commands,active,meta = f.inputs(stage)
    control = baseline.metadata(x.BASE)
    x.equal(meta,dict(control,suite=meta["suite"]),"different original images")
    image = commands["three"][0]
    build = b.load(image.with_name("build.json"))
    sizes = {m:int(b.capture([image,m,"size"])) for m in MODES}
    require(sizes==build["sizes"] and build["binary"]==active["server"]["coaptic"],"changed sizes")
    for mode in MODES:
        commands[mode] = [image,mode]
    return commands,active,dict(suite=meta["suite"],control=baseline.SHA,core=meta["core"],
        policy=POLICY,order=order(),images=meta["images"],python=meta["python"],sizes=sizes,
        versions=meta["versions"],source=x.c.observe.digest(Path(__file__)),harness=hold.source())


def run(stage,out):
    require(out.parent==stage and not out.exists() and not out.is_relative_to(b.SUITE.parent),
            "new private folder")
    commands,active,plan = inputs(stage)
    out.mkdir()
    clock.save(out/"plan.json",dict(plan,started=datetime.now(timezone.utc).isoformat()))
    hashes = []
    total = 0
    for index,(arm,lanes) in enumerate(plan["order"]):
        actor = "coaptic" if arm in MODES else arm
        row = dict(actor=actor,arm=arm,lanes=lanes,index=index,start=now(),events=[],memory=[])
        try:
            with patch.object(hold,"offer",offer):
                hold.trial(commands[arm],active,row)
            row["complete"] = True
        except (ValueError,wire.Mismatch,OSError,b.Blocked,clock.psutil.Error) as exc:
            row.update(complete=False,error=type(exc).__name__)
        row["end"] = now()
        file = out/f"{index:02}.json"
        raw = (json.dumps(row,allow_nan=False,sort_keys=True,separators=(",",":"))+"\n").encode()
        total += len(raw)
        require(total<=POLICY["max_bytes"],"capture budget")
        with file.open("xb") as stream:
            stream.write(raw)
        hashes.append(b.digest(file))
        print(index,arm,len(row["events"]),row.get("error","complete"),flush=True)
    x.equal(inputs(stage)[2],plan,"changed controls")
    clock.save(out/"finish.json",dict(plan=b.digest(out/"plan.json"),hashes=hashes,
                                      finished=datetime.now(timezone.utc).isoformat()))
    print(b.digest(out/"finish.json"),total)


if __name__=="__main__":
    run(*(Path(arg).resolve() for arg in sys.argv[1:]))
