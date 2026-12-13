"""Repeat the exact three-prefix offer with three Coaptic capacities and the four original peers."""
import json
from datetime import datetime,timezone
from pathlib import Path
import sys

import block1_depth_build as build
import block1_hold as hold
from block1_hold import b, clock, now, wire, require, x

BUILD = "7d89fccba2dfdb23ef5cbc0bfb0c93f711fc45ff0cc9f713b0ccc30fe8053504"
POLICY = dict(hold.POLICY,id="WIN-BLOCK1-DEPTH",
    obligation="Grade both two and three concurrent 1 KiB operations. Each requires strict atomic "
               "responses and successful reuse on the third socket. A permitted third refusal "
               "can pass two but fails the three-operation target.",
    setup="Same unprotected IPv4 loopback driver and four original peers. One Coaptic example "
          "with two 4096 B slots, three 4096 B slots or three 1024 B slots. Readiness throughout.",
    oracle="block1_depth_view.verify and block1_hold_view.replay",
    limits="The short treatment lowers a configured capacity. It is a separate service profile. "
           "Report inline bound App size including storage, separate from both process readings. "
           "Equal count of completed 1 KiB requests cannot establish equivalent retention limits, "
           "per-client attribution, platform costs, CPU or memory superiority.",
    max_bytes=640*1024)


def order():
    names = ["two","libcoap","three","go-coap","short","coap-rs","aiocoap"]
    return [[name,list(range(3))[::d]] for d in (1,-1) for name in names[::d]]


def sources():
    return dict(hold.source(), **{p.name:x.c.observe.digest(p) for p in
                (Path(__file__),Path(build.__file__),build.SOURCE)})


def inputs(stage):
    commands, active, prior = hold.controls(stage)
    folder = stage/"upload-depth-1"
    binary = folder/(build.NAME+".exe")
    require(b.digest(folder/"build.json")==BUILD,"different depth build")
    receipt = b.load(folder/"build.json")
    require(b.digest(binary)==receipt["binary"] and b.digest(folder/"build.log")==receipt["log"]
            and x.c.observe.digest(build.SOURCE)==receipt["source"]
            and receipt["sizes"]=={m:int(b.capture([binary,m,"size"])) for m in build.MODES},
            "different server, compiler log or size")
    for mode in build.MODES:
        commands[mode]=[binary,mode]
    active = dict(active,server=dict(active["server"],coaptic=receipt["binary"]))
    return commands,active,dict(policy=POLICY,reference=prior,build=receipt,source=sources(),order=order())


def capture(stage,out):
    require(not out.exists() and not out.resolve().is_relative_to(b.SUITE.parent), "new private folder")
    commands, active, plan = inputs(stage)
    out.mkdir()
    clock.save(out/"plan.json",dict(**plan,started=datetime.now(timezone.utc).isoformat()))
    hashes = []
    total = 0
    for index, (arm,lanes) in enumerate(order()):
        actor = "coaptic" if arm in build.MODES else arm
        row = dict(actor=actor,arm=arm,lanes=lanes,index=index,start=now(),events=[],memory=[])
        try:
            hold.trial(commands[arm],active,row)
            row["complete"] = True
        except (ValueError, wire.Mismatch, OSError, b.Blocked, clock.psutil.Error) as exc:
            row.update(complete=False,error=type(exc).__name__+" "+str(exc)[:96])
        row["end"]=now()
        file=out/f"{index:02}.json"
        with file.open("x",encoding="utf8",newline="\n") as stream:
            json.dump(row,stream,allow_nan=False,sort_keys=True,separators=(",",":"))
            stream.write("\n")
        hashes.append(b.digest(file))
        total+=file.stat().st_size
        require(total<=POLICY["max_bytes"],"capture budget")
        print(index,arm,len(row["events"]),row.get("error","complete"),flush=True)
    x.equal(inputs(stage)[2],plan,"changed controls")
    clock.save(out/"finish.json",dict(plan=b.digest(out/"plan.json"),hashes=hashes,
                                      finished=datetime.now(timezone.utc).isoformat()))
    print(b.digest(out/"finish.json"), total)


if __name__=="__main__":
    capture(Path(sys.argv[1]),Path(sys.argv[2]))
