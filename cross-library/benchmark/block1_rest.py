"""Observe one aiocoap worker after the five-server upload workload and on reuse."""
from datetime import datetime, timezone
from pathlib import Path
import select
import sys
from unittest.mock import patch

import block1_field as f
import block1_field_view as control
from block1_field import b, x, pair, clock, NS, now, require

NAME = "aiocoap"
SECONDS = [5,60,120,180,235,248,260]
POLICY = dict(id="WIN-BLOCK1-AIO-REST",rfc=["7252#section-4.8.2",*f.POLICY["rfc"]],
    question="How much of the active private-byte increase persists without further work?",
    obligation="Supplementary process observation. Keep the original missed deadlines.",
    procedure="One aiocoap 0.4.16 worker, original five-server profile, no warm-up or retries. "
        "Sample the same process after 5, 60, 120, 180, 235, 248 and 260 seconds of silence. "
        "Then complete one fresh pair on the original sockets with unused MIDs and tags.",
    expected="Exact 512-pair transcript. No early or extra datagrams. Worker and sockets stay "
        "live. 1024 effects before the new finals, then 1026. Exact 34 new exchanges.",
    threshold="Report process private bytes at every point. Compare the 260 s change relative "
        "to the active increase. No memory pass or failure threshold. Grade reuse separately.",
    limits="One run, no allocator instrumentation, no comparison or leak inference. RFC 7252 "
        "gives a default exchange lifetime of 247 seconds. This is a sampling landmark, "
        "not a memory release requirement or proof of a particular cache.",
    seconds=SECONDS,tolerance_ns=2*NS,phase_ns=300*NS,max_bytes=128*1024)


def watch(row,sockets,quiet,cycles):
    worker = clock.psutil.Process(row["binding"]["worker"])
    anchor = now()
    row.update(observe=anchor,samples=[],probe=[])
    def sample(label):
        at = now()
        require(round(worker.create_time()*1e6)==row["born_us"] and
                [s.getsockname()[1] for s in sockets]==row["ports"],"worker or senders changed")
        ports = clock.owner(worker,[row["port"]])
        counts = pair.snapshot(dict(server=worker),cycles)["server"]
        row["samples"].append(dict(label=label,start=at,finish=now(),ports=ports,values=counts))
    for target in SECONDS:
        quiet(sockets,anchor+target*NS)
        sample(target)
        print("sample",target,row["samples"][-1]["values"][2],flush=True)
    peer = b.LOOPBACK,row["port"]
    quiet(sockets,now()+1_000_000)
    for original,step,lanes in f.schedule():
        if original<0:
            continue
        if original>0:
            break
        checks = []
        for lane in lanes:
            tx,rx = f.expected(NAME,f.N,step,lane)
            sock = sockets[lane]
            event = dict(start=now(),request=tx.hex(),lane=lane,local=sock.getsockname()[1])
            row["probe"].append(event)
            require(sock.sendto(tx,peer)==len(tx),"short send")
            checks.append((event,sock,rx))
        for event,sock,rx in checks:
            left = f.LIMIT-(now()-checks[0][0]["start"])
            require(left>0 and select.select([sock],[],[],left/NS)[0],"timeout")
            raw,remote = sock.recvfrom(1473)
            require(remote==peer,"different source")
            event.update(reply=raw.hex(),finish=now(),port=remote[1])
            require(raw==rx and event["finish"]-checks[0][0]["start"]<=f.LIMIT,"reply or time")
    quiet(sockets,now()+f.POLICY["quiet_ns"])
    sample("reused")


def run(stage,out):
    require(not out.exists() and out.parent==stage and not out.is_relative_to(b.SUITE.parent),
            "fresh private file")
    cmds,active,meta = f.inputs(stage)
    comp = control.load(x.BASE)
    before = meta.copy()
    before["suite"] = control.SUITE
    x.equal(before,control.metadata(x.BASE),"different baseline")
    require(next(r for r in comp["results"] if r["actor"]==NAME)["private_change"][1]>0,
            "no prior question")
    cycles = clock.five.windows_cycle_reader()
    row = dict(actor=NAME,index=0,round=0,label="observation",groups=[],exchanges=0)
    doc = dict(policy=POLICY,source=x.c.observe.digest(Path(__file__)),control=control.SHA,
               suite=meta["suite"],started=datetime.now(timezone.utc).isoformat(),trial=row)
    quiet = pair.retry.silence
    row["start"] = now()
    try:
        # The existing collector owns this worker, the three bound sockets
        # and their shutdown. Extend only its post-measurement quiet interval.
        def observe(sockets,deadline):
            quiet(sockets,deadline)
            watch(row,sockets,quiet,cycles)
        with patch.object(pair.retry,"silence",observe):
            f.measure(row,cmds[NAME],active,cycles)
        row["complete"] = True
    except (ValueError,OSError,b.Blocked,clock.psutil.Error) as exc:
        row.update(complete=False,error=type(exc).__name__)
    row["end"] = now()
    doc["finished"] = datetime.now(timezone.utc).isoformat()
    x.equal(f.inputs(stage)[2],meta,"changed inputs")
    clock.save(out,doc)
    print(row["complete"],row["exchanges"],b.digest(out),out.stat().st_size)


if __name__=="__main__":
    run(*(Path(arg).resolve() for arg in sys.argv[1:]))
