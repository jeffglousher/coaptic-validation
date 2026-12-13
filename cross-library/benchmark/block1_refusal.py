"""Recovery of an independently refused Block1 sender on Windows loopback."""
import argparse
from contextlib import ExitStack
from datetime import datetime,timezone
import json
import os
from pathlib import Path
import select

import block1_wait as control
from block1_wait import b,build,clock,now,pair,require,retry,wire,x

AFTER="011f6830ef328291d093cab2e9592228ebca93944735586dac95cd227df237f2"
ARMS=("old-one","new-two","libcoap","go-coap","old-two","new-one","aiocoap","coap-rs")
POLICY=dict(id="WIN-BLOCK1-RETURN",role="server",rfc=["7959#section-2.3","7959#section-2.5",
    "7959#section-2.9.3","7252#section-5.9.2.9","7252#section-5.2.1","9175#section-3.3"],
    workload=pair.POLICY["id"],service=pair.POLICY,
    schedule="Eight arms. Two rounds with reversed arm order, each using the previous ten-group workload. "
             "Then one fresh return trial on each server, with both arrival orders in the same process.",
    setup="Unprotected Windows UDP loopback. Two senders, one counter socket, unchanged 1 KiB body, 64 B blocks. "
          "Both Coaptic binaries request 1 ms sleep. App sizes and peer images must match their controls.",
    expected="Do not waive any refused upload. Separately, a second block zero must be accepted or "
             "get final 4.13 with no Block1 negotiation under this storage policy. Finish admitted bodies. "
             "Issue a fresh full upload on the second port with a new tag and IDs. Require a receipt and "
             "one new effect before interchanging sender order. Record M signaling separately.",
    overflow="Also attempt 65 blocks of 64 bytes on fresh one-slot Coaptic instances without Size1. "
             "Expect 4.13 with no false negotiation and zero effects. Record the rejected block.",
    limits="Service policy, not a mandatory code for all refusals. Return is a new operation after release, "
           "not automatic client retry. Same bodies give only aggregate effect counts. "
           "Two repetitions, no CPU or timing rank. Overflow is a Coaptic storage check only.",
    timeout_ns=pair.LIMIT,max_bytes=3*1024**2)


LIMIT_BUILD="651d29fdb21fc41e88a3c43f89aacd554f4889d0c6b81c3d299418d950ab111e"
LIMIT_POLICY=dict(POLICY,id="WIN-BLOCK1-SIZE1",version=1,rfc=POLICY["rfc"]+["7252#section-5.10.9","7959#section-4"],
    obligation="RFC 7252 sections 5.9.2.9 and 5.10.9. Conditional SHOULD when a maximum is available.",
    applicability="Only the two one-slot Coaptic instances in the fixed byte control declare this limit. "
                  "No Size1 requirement on competing senders or unknown peer limits.",
    expected_limit=4096,
    interpretation="Size1 here is the maximum reassembly capacity. The synthetic application only "
                   "stores its exact 1024-byte fixture. It can reject smaller or different data.",
    post_overflow="Immediately after the rejection and counter read, require a new 1 KiB operation "
                  "from the other port to finish in the same one-slot process. Require 15 valid "
                  "atomic Continue replies, one receipt, then one increment. Separate local "
                  "recovery target. No timeout or automatic retry credit.",
    overflow="After 64 accepted blocks, the 65th block must be refused with 4.13 and no effect. "
             "Record Size1 independently. Require a single correct maximum in that response. "
             "Retain every original service, refusal and return control, including the four other peers.")


REUSE_BUILD="e330ec14571aaeb2e1be2863d522c8eb4f959b8f73730295f47206a900450405"
REUSE_POLICY=dict(LIMIT_POLICY,id="WIN-BLOCK1-OVERFLOW-RETURN",post_max_ns=500_000_000,
    start_bound="Time from receiving the fixed-size refusal through sending the fresh NUM 0 must "
                "be at most 500 ms, including the intervening counter read. A later success is partial.")


def inputs(stage,limit=False,reuse=False):
    suite=b.git(b.SUITE,"rev-parse","HEAD")
    commands,meta=retry.pin(stage,suite,False)
    builds={}
    refs=(("old","upload-refusal-1",AFTER),("new","upload-size-1",LIMIT_BUILD)) if limit else (
          ("old","upload-wait-1",control.BUILD),("new","upload-refusal-1",AFTER))
    if reuse:
        refs=(("old","upload-size-1",LIMIT_BUILD),("new","upload-size-2",REUSE_BUILD))
    for key,folder,expected in refs:
        root=stage/folder
        binary=root/(build.NAME+".exe")
        path=root/"build.json"
        require(b.digest(path)==expected,"changed build")
        info=builds[key]=json.loads(path.read_bytes())
        require(b.digest(binary)==info["binary"] and b.digest(root/"build.log")==info["log"]
                and info["sizes"]=={k:int(b.capture([binary,k,"size"])) for k in ("one","two","ready")},
                "wrong artifact or layout")
        for mode in ("one","two"):
            commands[key+"-"+mode]=[binary,mode]
    core=b.SUITE.parent/"coaptic-benchmark-source"
    require(builds["new"]["core"]==b.git(core,"rev-parse","HEAD") and not b.git(core,"status","--porcelain")
            and (x.c.observe.digest(build.SOURCE)==builds["old"]["source"] if not (limit or reuse) else
                 b.digest(stage/"upload-wait-1/build.json")==control.BUILD and
                 json.loads((stage/"upload-wait-1/build.json").read_bytes())["source"]==x.c.observe.digest(build.SOURCE)),
            "changed input")
    sources={p.name:x.c.observe.digest(p) for p in map(Path,(__file__,pair.__file__,retry.__file__,clock.__file__))}
    return commands,dict(suite=suite,builds=builds,reference=meta,sources=sources,policy=REUSE_POLICY if reuse else LIMIT_POLICY if limit else POLICY)


def target(doc,arm):
    inputs=doc["reference"]["inputs"]
    if not arm.startswith(("new-","old-")):
        return arm,inputs
    active=doc["builds"][arm.split("-")[0]]
    return "coaptic",dict(inputs,core=active["core"],server=dict(inputs["server"],coaptic=active["binary"]))


def program(exchange):
    """The competitor has to use its own original socket after each release."""
    counter=0
    def count():
        nonlocal counter
        value=exchange(2,pair.u.probe(counter),None)
        counter+=1
        return value
    def body(group,lane,start):
        return [exchange(lane,pair.put(group,lane,step),step) for step in range(start,16)]
    results=[]
    prior=count()
    require(prior==0,"wrong initial count")
    for i in (0,1):
        other=1-i
        opening=exchange(i,pair.put(2*i,i,0),0)
        require(opening in ("continue","clear"),"missing initial admission")
        contender=exchange(other,pair.put(2*i,other,0),0)
        admitted=contender in ("continue","clear")
        prefix=count()
        responses=[opening]+body(2*i,i,1)
        if admitted:
            responses.extend([contender]+body(2*i,other,1))
        post=count()
        recovery=body(2*i+1,other,0)
        final=count()
        require(all(r in ("stored","clear","continue") for r in responses+recovery),"interrupted transfer")
        results.append(dict(first=i,second=other,contender=contender,counts=[prior,prefix,post,final],
                            admitted=admitted,m_clear=(responses+recovery).count("clear"),
                            preserved=prefix==prior and post==prefix+1+int(admitted),
                            returned=final==post+1 and recovery[-1]=="stored"))
        prior=final
    return results


def overflow(exchange,post=False):
    before=exchange(2,pair.u.probe(0),None)
    for i in range(65):
        value=(16*i+(10 if i<64 else 2)).to_bytes(1 if i<16 else 2,"big")
        req=pair.u.coap_message(3,0x7100+i,(0xa100+i).to_bytes(2,"big"),
          [(11,b"sink"),(12,b"*"),(27,value),(292,b"O")],bytes([i])*64)
        result=exchange(0,req,i)
        if result!="continue":
            break
    data=dict(before=before,after=exchange(2,pair.u.probe(1),None),step=i,answer=result)
    if post:
        answers=[]
        for index in range(16):
            reply=exchange(1,pair.put(0,1,index),index)
            answers.append(reply)
            if reply not in ("continue","clear"):
                break
        data.update(post=answers,final=exchange(2,pair.u.probe(2),None))
    return data


def response(req,raw,step,duration,large):
    if large and step is not None and req[2]==0x71:
        msg=pair.upload_response(req,raw,duration)
        if msg.code>=128:
            return f"{msg.code>>5}.{msg.code&31:02d}"
        opt=dict(msg.options).get(27)
        require(step<64 and msg.code==95 and not msg.body and opt is not None
                and wire.decode_block2(opt)==(step,True,2),"different overflow prefix")
        return "continue"
    return pair.receipt(req,raw,step,duration)


def observe(row,pid):
    mode=row["actor"].split("-")[-1]
    args=clock.psutil.Process(pid).cmdline()
    require(args[1:]==[mode,"serve"],"unexpected process mode")
    row.update(mode=mode,observed_worker=pid)


def trial(doc,cmd,row):
    diagnostics={}
    actor,inputs=target(doc,row["actor"])
    large=row["kind"]=="overflow"
    with ExitStack() as stack:
        port,pid=stack.enter_context(b.server(cmd,diagnostics,include_pid=True,mode="serve"))
        server,binding=x.owner(pid,"server",actor,inputs)
        if server.pid!=pid:
            stack.callback(x.stop_child,server)
        if actor=="coaptic":
            observe(row,server.pid)
        driver=clock.psutil.Process()
        sockets=[stack.enter_context(b.datagram_socket()) for _ in range(3)]
        ports=[s.getsockname()[1] for s in sockets]
        def owned():
            return dict(server=clock.owner(server,[port]),driver=clock.owner(driver,ports))
        row.update(port=port,ports=ports,binding=binding,driver=driver.pid,owned=owned(),ready=now(),
                   born_us=round(server.create_time()*1e6))
        def exchange(lane,req,step):
            sock=sockets[lane]
            sent=now()
            event=[lane,sent,req.hex()]
            row["events"].append(event)
            require(sock.sendto(req,(b.LOOPBACK,port))==len(req),"short send")
            require(select.select(sockets,[],[],pair.LIMIT/pair.NS)[0]==[sock],"unexpected response or timeout")
            raw,addr=sock.recvfrom(1473)
            received=now()
            require(addr==(b.LOOPBACK,port) and len(raw)<=1472 and received-sent<=pair.LIMIT,"endpoint or timing")
            event.extend([received,raw.hex()])
            return response(req,raw,step,received-sent,large)
        if large:
            overflow(exchange,doc["policy"] in (LIMIT_POLICY,REUSE_POLICY))
        else:
            program(exchange)
        require(not select.select(sockets,[],[],0.12)[0],"trailing traffic")
        row["owned_after"]=owned()
    require(not diagnostics.get("server_stderr"),"server diagnostic")


def order():
    return [(kind,arm) for kind,arms in (("forward",ARMS),("reverse",reversed(ARMS)),("return",ARMS),
            ("overflow",("old-one","new-one"))) for arm in arms]


def capture(stage,out,limit=False,reuse=False):
    require(not out.exists() and not out.resolve().is_relative_to(b.SUITE.parent),"new private directory required")
    commands,meta=inputs(stage,limit,reuse)
    out.mkdir()
    clock.save(out/"plan.json",dict(**meta,order=order(),started=datetime.now(timezone.utc).isoformat()))
    cycles=clock.five.windows_cycle_reader()
    total=0
    hashes=[]
    for index,(kind,arm) in enumerate(order()):
        row=dict(index=index,actor=arm,kind=kind,events=[],start=now())
        try:
            if kind in ("return","overflow"):
                trial(meta,commands[arm],row)
            else:
                actor,settings=target(meta,arm)
                def reader(pid):
                    if actor=="coaptic" and pid!=os.getpid() and "mode" not in row:
                        observe(row,pid)
                    return cycles(pid)
                row["round"]=int(kind=="reverse")
                pair.measure(row,commands[arm],actor,settings,reader)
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
        print(index,kind,arm,len(row["events"]),row.get("error","complete"),flush=True)
        require(total<=POLICY["max_bytes"],"capture limit")
    x.equal(inputs(stage,limit,reuse)[1],meta,"source drift")
    clock.save(out/"finish.json",dict(hashes=hashes,plan=b.digest(out/"plan.json"),
               finished=datetime.now(timezone.utc).isoformat()))
    print(b.digest(out/"finish.json"),total,flush=True)


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage",type=Path)
    parser.add_argument("out",type=Path)
    comparison=parser.add_mutually_exclusive_group()
    comparison.add_argument("--limit",action="store_true")
    comparison.add_argument("--reuse",action="store_true")
    capture(**vars(parser.parse_args()))
