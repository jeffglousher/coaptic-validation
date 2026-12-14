"""Rotate the accepted representation among three ordinary concurrent PUT requests."""
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
from unittest.mock import patch

import block1_q_view as old
from block1_q_receipt import b, clock, hold, now, require, wire, x

ARMS = ("three","libcoap","go-coap","coap-rs","aiocoap")
PUT = hold.pair.put
POLICY = dict(id="WIN-BLOCK1-MARKED", role="server", rfc=hold.POLICY["rfc"]+["7252#section-5.9.2.1"],
    question="Can an aggregate count hide which concurrent request the application accepted?",
    setup="Same five server images as the compact upload control. Unprotected Windows IPv4 UDP "
          "loopback. Coaptic has three 4096 B RX body slots. Four driver ports. One CON at a time.",
    procedure="Start a fresh server. Hold three 1 KiB PUTs at 960 B each using 64 B blocks and "
              "independent ports, Request-Tags, tokens and MIDs. Rotate the recognized prefix "
              "among ports. The two other representations differ by XOR 1 and 2 throughout their "
              "prefixes. All final blocks are identical. Finish in reverse. Probe after each "
              "prefix and final. Reuse the last opened sender with a new tag and recognized body. "
              "Reverse server and port order. Finish with a 120 ms quiet interval.",
    obligation="Atomic service profile. The exact 4.00 fixture response is an application contract.",
    expected="All 45 prefix blocks must return 2.31 with M set. No early effect. Only the recognized "
             "body receives 2.04 stored and advances the counter by one. Other bodies require "
             "4.00 and no effect. Reuse must produce one more 2.04 stored and one effect.",
    seed="Initial lane i uses prefix mask (i - accepted) modulo 3. Reuse mask zero. "
         "Block1 pair groups 0 and 2. Ascending counter probe sequence.",
    oracle="block1_marked_view.inspect_window and block1_hold_view.trials",
    limits="Six trials per stack. A matching response and a separate count change can locate the "
           "recognized body among three lanes. Rejection cannot distinguish the other two bodies "
           "from one another or prove their internal bytes. No process, capacity ceiling, CPU "
           "ranking, client stack, retransmission, protected or device claim.",
    body_sha256=hold.POLICY["body_sha256"], deadline_ns=hold.LIMIT, block_bytes=64,
    max_bytes=2*1024*1024)


def order():
    return [[arm,list(range(3))[::direction],selected]
            for direction in (1,-1) for selected in range(3) for arm in ARMS[::direction]]


def marked(selected):
    def put(group,lane,index):
        request = PUT(group,lane,index)
        if group or index == 15:
            return request
        mask = (lane-selected)%3
        return request[:-64]+bytes(value^mask for value in request[-64:])
    return put


def source():
    return x.c.observe.digest(Path(__file__))


def inputs(stage):
    commands, active, control = old.q.ref.study.inputs(stage)
    folder = stage/"q-receipt-1/build"
    receipt = b.load(folder/"build.json")
    binary = folder/(old.q.build.NAME+".exe")
    require(old.digest(receipt) == old.BUILD and b.digest(binary) == receipt["binary"]
            and b.digest(folder/"build.log") == receipt["log"] and receipt["core"] == old.CORE,
            "changed compact build")
    commands["three"] = [binary,"three"]
    active = dict(active,server=dict(active["server"],coaptic=receipt["binary"]))
    meta = dict(policy=POLICY, baseline=old.PACKED, build=old.BUILD, core=old.CORE,
                suite=b.git(b.SUITE,"rev-parse","HEAD"), driver=source(), order=order(),
                images=active["server"], reference=control["reference"])
    return commands, active, meta


def capture(stage, out):
    require(not out.exists() and not out.is_relative_to(b.SUITE.parent) and out.parent.is_dir(),
            "new private directory")
    commands, active, meta = inputs(stage)
    out.mkdir()
    clock.save(out/"plan.json",dict(meta,started=datetime.now(timezone.utc).isoformat()))
    hashes = []
    total = 0
    for index, (arm, lanes, selected) in enumerate(order()):
        actor = "coaptic" if arm == "three" else arm
        row = dict(actor=actor,arm=arm,lanes=lanes,selected=selected,index=index,
                   start=now(),events=[],memory=[])
        try:
            # Reuse the exact socket, timestamp, ownership and lifetime harness.
            # Only the generator of the first 15 payload blocks changes.
            with patch.object(hold.pair,"put",marked(selected)):
                hold.trial(commands[arm],active,row)
            row["complete"] = True
        except (ValueError,wire.Mismatch,OSError,b.Blocked,clock.psutil.Error) as exc:
            row.update(complete=False,error=type(exc).__name__)
        row["end"] = now()
        path=out/f"{index:02}.json"
        with path.open("x",encoding="utf8",newline="\n") as stream:
            json.dump(row,stream,sort_keys=True,allow_nan=False,separators=(",",":"))
            stream.write("\n")
        total += path.stat().st_size
        require(total <= POLICY["max_bytes"],"capture limit")
        hashes.append(b.digest(path))
        print(index,arm,len(row["events"]),row.get("error","complete"),flush=True)
    x.equal(inputs(stage)[2],meta,"changed controls")
    clock.save(out/"finish.json",dict(plan=b.digest(out/"plan.json"),hashes=hashes,
                                      finished=datetime.now(timezone.utc).isoformat()))
    print(b.digest(out/"finish.json"),total)


if __name__ == "__main__":
    capture(*(Path(arg).resolve() for arg in sys.argv[1:]))
