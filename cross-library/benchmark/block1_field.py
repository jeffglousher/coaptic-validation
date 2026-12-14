"""Equal scheduled 1 KiB PUT pairs across the five pinned native servers."""
from contextlib import ExitStack
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import select
import sys

import block1_repeat as anchor
from block1_repeat import pace, current, b, x, require
from block1_pace import now, NS, RATE, LIMIT, pair, clock, wire

N = 512
ARMS = ["coaptic","libcoap","go-coap","coap-rs","aiocoap"]
DIAGNOSTIC = "coap-rs"
FORMS = {
    # Empty Content-Format on Go counter reads. Continue uses the same
    # NUM, SZX and M except for the separately identified Rust diagnostic.
    "coaptic": ("", "d10ef2", True),
    "libcoap": ("", "", True),
    "go-coap": ("c0", "c0d102f2", True),
    "coap-rs": ("", "d10ef2", False),
    "aiocoap": ("", "d10ef2", True),
}
# Independent enumeration of the framed transactions for the shortened run.
EXPECTED = {
    "coaptic":"d22cca71005f5750d0d90888260568ff86158fa1a196f27d4d393ce52db68c37",
    "libcoap":"40024879634dc08cfeb02b31602d0e71acdd6a89fc190d7ee187f64689dbecf1",
    "go-coap":"637c0fa81a9908bad98410d9370fb36b46065ef5a60e7f5fc6384f6a78453948",
    "coap-rs":"1f5da2961066d26b9063f507a85e6ab7caba690cb0dc5784556fb9d8139567f3",
    "aiocoap":"d22cca71005f5750d0d90888260568ff86158fa1a196f27d4d393ce52db68c37",
}
POLICY = dict(id="WIN-BLOCK1-FIVE-97",role="server",case="P-BLOCK1",rfc=pace.POLICY["rfc"],
    requirement="Two concurrent atomic uploads. Require M on every Continue, one verified "
                "receipt per final and an observed increase of two after each pair.",
    applicability="Unprotected Windows UDP loopback, Python verification driver with two "
        "senders and independent counter socket. Same three by 4096 B release and original "
        "four peers as the depth control. Separate process per window. No warm-up.",
    procedure="One pilot per image. Retain any failed pilot and exclude that arm from full "
        "timing. Five rotations of primary and reverse-order identical-image repeats. "
        "Each stack occupies every position once per half. Work does not skip late starts. "
        "512 groups of two 1024 B PUTs in 64 B blocks at 97 groups/s. "
        "One initial GET plus two GETs per pair. Include the initial GET in active cost.",
    seed="First 512 pairs of WIN-BLOCK1-PACE. Distinct tags 1..1024. Token equals MID. "
         "PUT IDs 1..16384. Counter IDs 49153..50177. Original i+53*floor(i/256) modulo 256.",
    oracle="Exact datagram, sender and counter verification at runtime. Replay raw process "
           "readings, timing, transcript digests and socket ownership against frozen controls.",
    acceptance="Require 1024 verified PUTs and zero groups reaching the next scheduled release "
        "in each full window. Never award timing credit when strict atomic M fails. Compare "
        "server worker and verification driver separately. For descriptive CPU separation require "
        "all 20 readings from both servers to clear 20 increments, the same sign in all ten "
        "pairs and each gap larger than any same-image gap from either server. Check cycles "
        "separately. Never rank a failed workload. Report every gap, no qualification.",
    limits="Aggregate effects. Distinct tags and identical payloads. No causal attribution, "
        "same-source change estimate, native client or capacity parity. Process snapshots "
        "include platform costs. The Python launcher is recorded separately. Shorter than "
        "WIN-BLOCK1-18909FA and independently collected. No cross-campaign pooling.",
    arms=ARMS,forms=FORMS,groups=N,hz=RATE,block_bytes=64,body_sha256=pace.POLICY["body_sha256"],
    exchange_ns=LIMIT,active_limit_ns=25*NS,quantum_ns=pace.POLICY["quantum_ns"],floor=20,
    idle_ns=NS,quiet_ns=120_000_000,bytes=3*1024**2)


def order():
    for turn in range(len(ARMS)):
        names = ARMS[turn:]+ARMS[:turn]
        for label,names_in_order in (("primary",names),("repeat",names[::-1])):
            for name in names_in_order:
                yield turn,label,name


def expected(name,group,step,lane):
    fmt,end,more = FORMS[name]
    tx,rx = pace.packet(group,step,lane,False)
    if lane==2:
        rx = rx[:6]+bytes.fromhex(fmt)+rx[6:]
    elif step==15:
        rx = rx[:6]+bytes.fromhex(end)+rx[6:]
    elif not more:
        rx = rx[:-1]+bytes([rx[-1]&~8])
    return tx,rx


def schedule():
    yield -1,0,(2,)
    for g in range(N):
        for n in range(15):
            yield g,n,(0,1)
        yield g,0,(2,)
        yield g,15,(0,1)
        yield g,1,(2,)


def reference(name):
    material = sha256()
    sent = received = count = 0
    for group,step,lanes in schedule():
        for lane in lanes:
            tx,rx = expected(name,group,step,lane)
            pace.add(material,lane,tx,rx)
            sent += len(tx)
            received += len(rx)
            count += 1
    require(material.hexdigest()==EXPECTED[name] and sent==1403915 and count==17409,
            "different schedule, lengths or reply profile")
    return dict(transcript=material.hexdigest(),sent=sent,received=received,exchanges=count)


def inputs(stage):
    commands,active,meta = anchor.inputs(stage)
    commands["coaptic"] = commands["three"]
    for module in (anchor,sys.modules[__name__]):
        src = Path(module.__file__)
        meta["source"][src.name] = x.c.observe.digest(src)
    require(b.git(b.SUITE.parent,"status","--porcelain")=="","dirty timing suite")
    data = current.load(x.BASE)
    for name in ARMS:
        arm = "three" if name=="coaptic" else name
        status = [r["three"] for r in data["rows"] if r["arm"]==arm]
        require(status==["FAIL" if name==DIAGNOSTIC else "PASS"]*2,"eligibility changed")
    return commands,active,dict(suite=meta["suite"],core=meta["core"],build=current.BUILD,
        previous=current.PACKED,source=meta["source"],versions=data["versions"],policy=POLICY,
        images={k:active["server"][k] for k in ARMS},python=active["python_image"],
        oracle={name:reference(name) for name in ARMS})


def measure(row,cmd,active,cycles):
    # Include request construction and independent checks in the driver cost.
    diagnostics = {}
    name = row["actor"]
    with ExitStack() as stack:
        port,pid = stack.enter_context(b.server(cmd,diagnostics,include_pid=True,mode="serve"))
        worker,binding = x.owner(pid,"server",name,active)
        procs = dict(driver=clock.psutil.Process(),server=worker)
        if worker.pid!=pid:
            stack.callback(x.stop_child,worker)
            procs["launcher"] = clock.psutil.Process(pid)
        args = worker.cmdline()[1:]
        require(args==[str(a) for a in cmd[1:]]+["serve"],"unexpected worker mode")
        sockets = [stack.enter_context(b.datagram_socket()) for _ in range(3)]
        ports = [sock.getsockname()[1] for sock in sockets]

        def owned():
            return dict(server=clock.owner(worker,[port]),driver=clock.owner(procs["driver"],ports))

        row.update(port=port,ports=ports,binding=binding,driver=procs["driver"].pid,
                   args=[Path(a).name for a in args],born_us=round(worker.create_time()*1e6),
                   owned=owned(),ready=now(),idle_start=pair.snapshot(procs,cycles))
        base = now()
        clock.wait_until(base+NS)
        row.update(idle_ns=now()-base,idle_end=pair.snapshot(procs,cycles))
        peer = b.LOOPBACK,port
        trace = sha256()
        row["before"] = pair.snapshot(procs,cycles)
        start = now()
        try:
            for g,step,lanes in schedule():
                if lanes==(0,1) and step==0:
                    clock.wait_until(start+g*NS//RATE)
                batch = [(lane,sockets[lane],*expected(name,g,step,lane)) for lane in lanes]
                sent = []
                for lane,sock,tx,rx in batch:
                    sent.append(now()-start)
                    require(sock.sendto(tx,peer)==len(tx),"incomplete send")
                if lanes==(0,1) and step==0:
                    first = sent
                for lane,sock,tx,rx in batch:
                    left = LIMIT-(now()-start-sent[0])
                    if left<=0 or not select.select([sock],[],[],left/NS)[0]:
                        row["failure"] = [g,step,lane,tx.hex(),None]
                        raise ValueError("timeout")
                    raw,addr = sock.recvfrom(1473)
                    if addr!=peer or raw!=rx or now()-start-sent[0]>LIMIT:
                        row["failure"] = [g,step,lane,tx.hex(),raw.hex() if addr==peer else None]
                        raise ValueError("different reply or delay")
                    pace.add(trace,lane,tx,raw)
                    row["exchanges"] += 1
                if lanes==(2,) and step==1:
                    row["groups"].append([*first,now()-start])
                    require(now()-start<=POLICY["active_limit_ns"],"active budget")
            clock.wait_until(start+N*NS//RATE)
        finally:
            row.update(elapsed_ns=now()-start,after=pair.snapshot(procs,cycles),
                       transcript=trace.hexdigest())
        row["owned_after"] = owned()
        pair.retry.silence(sockets,now()+POLICY["quiet_ns"])
    require(not diagnostics.get("server_stderr"),"worker diagnostic")


def run(stage,folder):
    require(not folder.exists() and folder.parent==stage and not folder.is_relative_to(b.SUITE.parent),
            "new private folder required")
    commands,active,meta = inputs(stage)
    folder.mkdir()
    plan = folder/"plan.json"
    clock.save(plan,dict(meta,order=list(order()),started=datetime.now(timezone.utc).isoformat()))
    cycles = clock.five.windows_cycle_reader()
    passed,hashes,total = set(),[],0
    pilots = [(-1,"pilot",name) for name in ARMS]
    for index,(turn,label,name) in enumerate(pilots+list(order())):
        row = dict(index=index,round=turn,label=label,actor=name,start=now(),groups=[],exchanges=0)
        if turn!=-1 and name not in passed:
            row.update(complete=False,error="pilot")
        else:
            try:
                measure(row,commands[name],active,cycles)
                ref = meta["oracle"][name]
                require(row["transcript"]==ref["transcript"] and row["exchanges"]==ref["exchanges"]
                        and len(row["groups"])==N,"different completed transcript")
                row["complete"] = True
                if label=="pilot":
                    passed.add(name)
            except (ValueError,OSError,b.Blocked,wire.Mismatch,clock.psutil.Error) as exc:
                row.update(complete=False,error=type(exc).__name__+" "+str(exc)[:80])
        row["end"] = now()
        path = folder/f"{index:02}.json"
        with path.open("x",encoding="utf8",newline="\n") as f:
            f.write(json.dumps(row,sort_keys=True,allow_nan=False,separators=(",",":"))+"\n")
        hashes.append(b.digest(path))
        total += path.stat().st_size
        require(total<=POLICY["bytes"],"campaign budget")
        print(index,name,len(row["groups"]),row.get("error","complete"),flush=True)
    x.equal(inputs(stage)[2],meta,"different controls")
    clock.save(folder/"finish.json",dict(plan=b.digest(plan),hashes=hashes,
               finished=datetime.now(timezone.utc).isoformat()))


if __name__=="__main__":
    run(*(Path(arg).resolve() for arg in sys.argv[1:]))
