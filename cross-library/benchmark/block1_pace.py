"""Calibrate process CPU with longer paired uploads on the confirmed three-sender builds."""
from contextlib import ExitStack
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import select
import sys

import block1_depth as depth
import block1_depth_view as prior
from block1_hold import clock, b, phase, x, pair, require, wire, u, now, NS, LIMIT


N = 1536
RATE = 97
ARMS = ("three","libcoap","three-repeat","libcoap-repeat")
POLICY = dict(id="WIN-BLOCK1-PACE",case="P-BLOCK1",role="server",rfc=pair.POLICY["rfc"],
    question="Do longer paired windows clear the same 20-tick process CPU resolution floor?",
    profile="Unprotected Windows UDP loopback. Same Coaptic three by 4096 B and libcoap "
            "4.3.5 programs from the depth trial. Both passed the three-sender atomic test. "
            "Two active sockets for PUT, third for GET, one outstanding per socket. "
            "1536 groups at 97 Hz, each two 1024 B PUTs with 64 B blocks. Fresh worker and "
            "one second idle observation per arm. No warm-up. Include initial counter in active cost.",
    schedule="Pilot one window per binary, then four balanced rotations including identical repeats. "
             "Fixed intended releases, no skipped work. Probe effects before and after each pair of "
             "final blocks. Count a pair only after the independent post-final counter. "
             "Measure p50, p99, jitter and deadline misses from the intended releases. "
             "Late at the next intended release. Also retain misses at the earlier 125 ms threshold.",
    oracle="Independent deterministic byte transcript, including the two observed permitted 2.04 "
           "forms. Strict M=1 Continue, counter follows 0,0,2,2,...,3072. Stop on any other wire "
           "result and preserve completed groups and failure evidence. Exact receipt form is a "
           "build control, not a general RFC mandate.",
    acceptance="Report counts above 20 observed 15.625 ms increments on each endpoint. Require "
               "every active reading at or above that floor for resolution. Freeze one pilot "
               "per image. Only start full rotations after both pilots confirm all work. "
               "Measure absolute identical-process CPU variation per round. Report any late "
               "groups. No CPU qualification or speed rank regardless of direction.",
    limits="Two selected servers, fixed load and new driver. The original short and long rates, "
           "work and observation intervals differ. The driver includes independent checking. "
           "No CPU subtraction, conversion from cycles, per-client effect attribution, "
           "retention parity or inference about other peers or protected traffic.",
    seed="Each 16-block operation uses one two-byte tag. PUT IDs 1 through 49152, "
         "GET IDs 49153 through 52225. Token is the two-byte MID. No reuse within a window.",
    pairs=N, rate=RATE, floor=20, quantum_ns=phase.TICK, timeout_ns=LIMIT,
    idle_ns=NS, max_bytes=2*1024**2, body_sha256=pair.POLICY["body_sha256"])


def order(pilot):
    if pilot:
        return [[0,arm] for arm in ARMS[:2]]
    return [[turn,ARMS[(turn+j)%4]] for turn in range(4) for j in (0,1,3,2)]


def packet(group, step, lane, echo):
    if lane==2:
        number = 0 if group<0 else 1+2*group+step
        mid = (1+32*N+number).to_bytes(2,"big")
        value = 0 if group<0 else 2*(group+step)
        tx = u.coap_message(1,int.from_bytes(mid,"big"),mid,[(11,b"sink")])
        rx = b"\x62\x45"+mid+mid+b"\xff"+str(value).encode()
    else:
        op = group*2+lane
        num = op*16+step+1
        mid = num.to_bytes(2,"big")
        option = bytes([step*16+(10 if step<15 else 2)])
        tx = u.coap_message(3,num,mid,[(11,b"sink"),(12,b"*"),(27,option),
                            (292,(1+op).to_bytes(2,"big"))],u.BODY[step*64:step*64+64])
        block = b"\xd1\x0e"+option
        rx = (b"\x62\x5f"+mid+mid+block if step<15 else
              b"\x62\x44"+mid+mid+(block if echo else b"")+b"\xffstored")
    return tx,rx


def add(message, lane, tx, rx):
    message.update(bytes([lane,len(tx),len(rx)]))
    message.update(tx)
    message.update(rx)


def measure(row, cmd, active, cycles):
    diagnostics = {}
    name = row["actor"]
    echo = name=="coaptic"
    with ExitStack() as stack:
        port,pid = stack.enter_context(b.server(cmd,diagnostics,include_pid=True,mode="serve"))
        worker,binding = x.owner(pid,"server",name,active)
        require(worker.pid==pid and worker.cmdline()[1:]==cmd[1:]+["serve"],"different server mode")
        procs = {"driver":clock.psutil.Process(),"server":worker}
        sockets = [stack.enter_context(b.datagram_socket()) for _ in range(3)]
        ports = [s.getsockname()[1] for s in sockets]

        def owned():
            return dict(server=clock.owner(worker,[port]), driver=clock.owner(procs["driver"],ports))

        def snapshot():
            return pair.snapshot(procs,cycles)

        row.update(port=port,ports=ports,binding=binding,driver=procs["driver"].pid,args=worker.cmdline()[1:],
                   born_us=round(worker.create_time()*1e6),owned=owned(),ready=now(),idle_start=snapshot())
        base=now()
        clock.wait_until(base+NS)
        row.update(idle_ns=now()-base,idle_end=snapshot())
        peer=(b.LOOPBACK,port)
        transcript = sha256()

        def send(group,step,lanes):
            batch=[]
            for lane in lanes:
                tx,rx=packet(group,step,lane,echo)
                batch.append((lane,sockets[lane],tx,rx))
            sent=[]
            for lane,sock,tx,rx in batch:
                sent.append(now()-start)
                require(sock.sendto(tx,peer)==len(tx),"incomplete send")
            for lane,sock,tx,rx in batch:
                left=LIMIT-(now()-start-sent[0])
                if left<=0 or not select.select([sock],[],[],left/NS)[0]:
                    row["failure"]=[group,step,lane,tx.hex(),None]
                    raise ValueError("no answer")
                raw,addr=sock.recvfrom(1473)
                if addr!=peer or raw!=rx or now()-start-sent[0]>LIMIT:
                    row["failure"]=[group,step,lane,tx.hex(),raw.hex()]
                    raise ValueError("different reply, endpoint or delay")
                add(transcript,lane,tx,raw)
                row["exchanges"]+=1
            return sent

        row["before"]=snapshot()
        start=now()
        try:
            send(-1,0,(2,))
            for g in range(N):
                clock.wait_until(start+g*NS//RATE)
                first=send(g,0,(0,1))
                for n in range(1,15):
                    send(g,n,(0,1))
                send(g,0,(2,))
                send(g,15,(0,1))
                send(g,1,(2,))
                row["groups"].append([*first,now()-start])
            clock.wait_until(start+N*NS//RATE)
        finally:
            row.update(elapsed_ns=now()-start,after=snapshot(),transcript=transcript.hexdigest())
        row["owned_after"]=owned()
        pair.retry.silence(sockets,now()+120_000_000)
    require(not diagnostics.get("server_stderr"), "worker diagnostic")


def sources():
    return {**depth.sources(),Path(__file__).name:x.c.observe.digest(Path(__file__))}


def inputs(stage):
    commands,active,control = depth.inputs(stage)
    runs = prior.load(x.BASE)
    for arm in ARMS[:2]:
        require([r["three"] for r in runs["rows"] if r["arm"]==arm]==["PASS","PASS"],
                "three-sender service not demonstrated")
    build = control["build"]
    return commands,active,dict(suite=control["reference"]["suite"],core=build["core"],
        build=depth.BUILD,reference=prior.PACKED,images={k:active["server"][k] for k in ("coaptic","libcoap")},
        source=sources(),policy=POLICY)


def capture(stage,out,pilot,pilot_folder=None):
    import pace_guard as gate
    require(not out.exists() and not out.resolve().is_relative_to(b.SUITE.parent),"fresh private folder")
    commands,active,meta = inputs(stage)
    meta["source"]["pace_guard.py"]=x.c.observe.digest(Path(gate.__file__))
    if not pilot:
        require(pilot_folder is not None,"specify the completed pilot with --pilot-folder")
        meta["pilot_finish"]=gate.allow(gate.slots.assemble(pilot_folder),meta)
    schedule = order(pilot)
    out.mkdir()
    clock.save(out/"plan.json",dict(**meta,pilot=pilot,order=schedule,started=datetime.now(timezone.utc).isoformat()))
    cycles = clock.five.windows_cycle_reader()
    hashes = []
    total = 0
    for index,(turn,arm) in enumerate(schedule):
        mode=arm.removesuffix("-repeat")
        name="coaptic" if mode=="three" else "libcoap"
        row=dict(index=index,round=turn,arm=arm,actor=name,groups=[],exchanges=0,start=now())
        try:
            measure(row,commands[mode],active,cycles)
            row["complete"]=True
        except (ValueError,wire.Mismatch,OSError,b.Blocked,clock.psutil.Error) as exc:
            row.update(complete=False,error=type(exc).__name__+" "+str(exc)[:96])
        row["end"]=now()
        file=out/f"{index:02}.json"
        with file.open("x",encoding="utf8",newline="\n") as stream:
            json.dump(row,stream,sort_keys=True,allow_nan=False,separators=(",",":"))
            stream.write("\n")
        hashes.append(b.digest(file))
        total+=file.stat().st_size
        require(total<=POLICY["max_bytes"],"calibration budget")
        print(index,arm,row["exchanges"],row.get("error","complete"),flush=True)
    current = inputs(stage)[2]
    current["source"]["pace_guard.py"]=x.c.observe.digest(Path(gate.__file__))
    if not pilot:
        current["pilot_finish"]=gate.allow(gate.slots.assemble(pilot_folder),current)
    x.equal(current,meta,"different controls")
    clock.save(out/"finish.json",dict(plan=b.digest(out/"plan.json"),hashes=hashes,
                                      finished=datetime.now(timezone.utc).isoformat()))
    print(b.digest(out/"finish.json"),total)
    gate.verify_windows(gate.slots.assemble(out),meta,pilot)


if __name__=="__main__":
    import argparse
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage",type=Path)
    parser.add_argument("out",type=Path)
    parser.add_argument("--pilot",action="store_true")
    parser.add_argument("--pilot-folder",type=Path)
    capture(**vars(parser.parse_args()))
