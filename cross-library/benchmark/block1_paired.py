"""Single, concurrent and return-to-single atomic Block1 service on Windows loopback."""
import argparse
from contextlib import ExitStack
from datetime import datetime,timezone
from hashlib import sha256
import json
from pathlib import Path
import select
import sys
from time import perf_counter_ns as now

import block1_retry as retry
import long_blocks as clock
from replay import require
import wire

b,u,x=retry.b,retry.u,retry.x
NS=10**9
STEP=125_000_000
LIMIT=500_000_000
LANES=[1]+[2]*8+[1]
POLICY=dict(id="WIN-BLOCK1-PAIR",version=1,role="server",case="P-BLOCK1",
    rfc=["7959#section-2.3","7959#section-2.5","7959#section-2.9.1","9175#section-3.3",
         "7252#section-5.8.3","7252#section-5.2.1"],
    requirement="Selected atomic /sink PUT with piggybacked replies. Require 2.31, matching NUM, "
                "M=1, SZX 2 and empty body then 2.04 stored. No classic size change.",
    schedule="Six balanced rotations of five original upload servers and the identical Coaptic repeat. "
             "Fresh server, two sender sockets, one counter socket, unprotected Windows IPv4 loopback. "
             "One CON outstanding per socket. Send each block to both peers before receiving. "
             "Start with one upload, eight paired releases and finish with one using the first port.",
    oracle="Check MID, token, origin and options independently. Require a zero initial count then read "
           "before and after each final block. Only count a group with exactly as many new effects "
           "as valid final receipts. M=0 on Continue fails the atomic profile even if effects match. "
           "Keep explicit 4.xx/5.xx responses distinct from a verified upload.",
    timing="Measure through the independent post-final GET. Both lanes share a confirmation time. "
           "Miss at or after the next release. Include the counter reads in elapsed and CPU. "
           "Report per-process user plus system CPU without idle subtraction. Stop on missing traffic "
           "or undecodable receipt and retain incomplete attempts without a performance grade.",
    limits="Diagnostic. Aggregate effects and a common body cannot prove per-sender attribution. "
           "The short windows cannot resolve CPU, memory or throughput rank. Retention, service, "
           "polling and runtime guarantees differ. The last single upload is a reuse check only. "
           "No packet loss, connection or authenticated recovery claim.",
    seed="Dense IDs from (group*2+lane)*16+block. Tag is 1+group*2+lane. Counter probe 0 through 20.",
    step_ns=STEP,service_timeout_ns=LIMIT,lanes=LANES,idle_ns=NS//2,body_bytes=len(u.BODY),
    body_sha256=sha256(u.BODY).hexdigest(),block_bytes=64,max_bytes=4*1024**2,ranking=False)


def put(group,lane,index):
    seq=(group*2+lane)*16+index
    part=u.BODY[index*64:(index+1)*64]
    value=bytes([16*index+(10 if index<15 else 2)])
    return u.coap_message(3,0x6000+seq,(0xc000+seq).to_bytes(2,"big"),
                          [(11,b"sink"),(12,b"*"),(27,value),(292,bytes([1+group*2+lane]))],part)


def upload_response(req,raw,elapsed):
    require(0<elapsed<=LIMIT,"invalid exchange duration")
    if raw[1:2]!=b"\x8d":
        return u.reply(dict(tx=req.hex(),rx=raw.hex(),ns=elapsed),req)
    # Retain Size1 on any 4.13, including temporary slot refusals. Only
    # the declared byte-limit case has a size target. The decoder checks
    # option lengths and uniqueness before any value is interpreted.
    msg=wire.decode(raw,block1_response=True)
    require(msg.type==wire.ACK and msg.mid==req[2:4] and msg.token==req[4:4+(req[0]&15)]
            and all(n in (27,60) or n==12 and v in (b"",b"\x01\x01") for n,v in msg.options),
            "bad limit response")
    return msg


def receipt(req,raw,step,elapsed):
    msg=upload_response(req,raw,elapsed)
    opt=dict(msg.options).get(27)
    if step is None:
        wire.check(msg.code==69 and opt is None and msg.body.isdigit() and
                   len(msg.body)<=3 and str(int(msg.body)).encode()==msg.body,"invalid effect read")
        return int(msg.body)
    if 128<=msg.code<192:
        return f"{msg.code>>5}.{msg.code&31:02d}"
    if step==15:
        wire.check(msg.code==68 and msg.body==b"stored" and opt in (None,b"\xf2"),"final receipt")
        return "stored"
    wire.check(msg.code==95 and not msg.body and opt is not None,"missing Continue")
    number,more,szx=wire.decode_block2(opt)
    wire.check(number==step and szx==2 and len(opt)==1,"wrong Continue")
    return "continue" if more else "clear"


def exercise(exchange,wait):
    """Run the same state machine over sockets or retained, independently checked bytes."""
    current=exchange({2:u.probe(0)},None)[2]
    require(current==0,"nonempty fresh server")
    groups=[]
    for group,count in enumerate(LANES):
        wait(group)
        live=set(range(count))
        refused={}
        clear=0
        for step in range(16):
            if step==15:
                prefix=exchange({2:u.probe(1+group*2)},None)[2]
            if not live:
                continue
            for lane,result in exchange({lane:put(group,lane,step) for lane in sorted(live)},step).items():
                if result=="clear":
                    clear+=1
                elif result[0].isdigit():
                    live.remove(lane)
                    refused[lane]=[step,result]
        final=exchange({2:u.probe(2+group*2)},None)[2]
        effects=prefix==current and final==prefix+len(live)
        groups.append(dict(planned=count,verified=len(live) if effects else 0,refused=refused,
                           m_clear=clear,before=current,prefix=prefix,after=final,effects=effects))
        current=final
    return groups


def snapshot(procs,reader):
    result={}
    for label,process in procs.items():
        cpu,mem=process.cpu_times(),process.memory_info()
        result[label]=[round((cpu.user+cpu.system)*NS),reader(process.pid),mem.private,mem.peak_wset]
    return result


def measure(row,cmd,actor,inputs,reader,*,offsets=None):
    observation={}
    with ExitStack() as stack:
        port,pid=stack.enter_context(b.server(cmd,observation,include_pid=True,mode="serve"))
        server,binding=x.owner(pid,"server",actor,inputs)
        if server.pid!=pid:
            stack.callback(x.stop_child,server)
        procs={"driver":clock.psutil.Process(),"server":server}
        sockets=[stack.enter_context(b.datagram_socket()) for _ in range(3)]
        ports=[s.getsockname()[1] for s in sockets]
        def owned():
            return dict(server=clock.owner(server,[port]),driver=clock.owner(procs["driver"],ports))
        row.update(binding=binding,port=port,ports=ports,owned=owned(),
                   born_us=round(server.create_time()*10**6),driver=procs["driver"].pid,
                   idle_start=snapshot(procs,reader))
        begin=now()
        clock.wait_until(begin+POLICY["idle_ns"])
        row.update(idle_ns=now()-begin,idle_end=snapshot(procs,reader))
        peer=(b.LOOPBACK,port)
        def exchange(requests,step):
            waiting={}
            result={}
            limit=now()+LIMIT
            for lane,req in requests.items():
                sock=sockets[lane]
                item=[lane,now()-start,req.hex()]
                row["events"].append(item)
                require(sock.sendto(req,peer)==len(req),"short send")
                waiting[sock]=(lane,req,item)
            while waiting:
                ready=select.select(list(waiting),[],[],max(0,limit-now())/NS)[0]
                require(ready,"service timeout")
                for sock in ready:
                    lane,req,item=waiting.pop(sock)
                    data,origin=sock.recvfrom(1473)
                    require(origin==peer and len(data)<=1472,"wrong peer or length")
                    item.extend([now()-start,data.hex()])
                    result[lane]=receipt(req,data,step,item[3]-item[1])
                    item.append(now()-start)
                    require(now()<=limit,"overrun")
            return result
        row["before"]=snapshot(procs,reader)
        start=now()
        try:
            exercise(exchange,lambda g:clock.wait_until(start+g*STEP+(offsets[g] if offsets else 0)))
            clock.wait_until(start+len(LANES)*STEP)
        finally:
            row.update(elapsed_ns=now()-start,after=snapshot(procs,reader))
        row["owned_after"]=owned()
        require(not select.select(sockets,[],[],0.12)[0],"trailing data")
    require(not observation.get("server_stderr"),"server diagnostic")


def collect(stage,out,pilot):
    require(not out.exists() and not out.resolve().is_relative_to(b.SUITE.parent),"new private folder required")
    suite=b.git(b.SUITE,"rev-parse","HEAD")
    commands,meta=retry.pin(stage,suite,False)
    source={p.name:x.c.observe.digest(p) for p in (Path(__file__),Path(clock.__file__),Path(retry.__file__))}
    order=clock.order()[:6] if pilot else clock.order()
    plan=dict(schema=1,suite=suite,policy=POLICY,pilot=pilot,order=order,source=source,meta=meta,
              started=datetime.now(timezone.utc).isoformat())
    out.mkdir()
    clock.save(out/"plan.json",plan)
    reader=clock.five.windows_cycle_reader()
    hashes=[]
    total=0
    for index,(turn,arm) in enumerate(order):
        actor="coaptic" if arm=="repeat" else arm
        row=dict(index=index,round=turn,actor=arm,events=[],start=now())
        try:
            measure(row,commands[actor],actor,meta["inputs"],reader)
            row["complete"]=True
        except (ValueError,wire.Mismatch,OSError,b.Blocked,clock.psutil.Error) as exc:
            row.update(complete=False,error=type(exc).__name__+" "+str(exc)[:100])
        row["end"]=now()
        path=out/f"{index:02}.json"
        with path.open("x",encoding="utf8",newline="\n") as stream:
            json.dump(row,stream,sort_keys=True,allow_nan=False,separators=(",",":"))
            stream.write("\n")
        total+=path.stat().st_size
        hashes.append(b.digest(path))
        print(index,arm,len(row["events"]),row.get("error","complete"),flush=True)
        require(total<=POLICY["max_bytes"],"wire budget")
    x.equal(retry.pin(stage,suite,False)[1],meta,"source or environment drift")
    clock.save(out/"finish.json",dict(hashes=hashes,plan=b.digest(out/"plan.json"),
               finished=datetime.now(timezone.utc).isoformat()))
    print(b.digest(out/"finish.json"),total,flush=True)


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage",type=Path)
    parser.add_argument("out",type=Path)
    parser.add_argument("--pilot",action="store_true")
    collect(**vars(parser.parse_args()))
