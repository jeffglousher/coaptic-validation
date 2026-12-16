"""Hold one Observe relation fixed and vary only the registration MID and trial challenge."""
import argparse
from contextlib import ExitStack
from datetime import datetime,timezone
from hashlib import sha256
from pathlib import Path
import re
import secrets
import select
import subprocess
from time import perf_counter_ns as clock

import roles_observe_server as base
from roles_observe_server import b,window,wire,o,NS,GAP,require,build,read,save,digest,fingerprint

MIDS=(1,2,64)
FORWARD=[(actor,mid) for offset,mid in enumerate(MIDS)
         for actor in base.SLOTS[offset:]+base.SLOTS[:offset]]
SCHEDULE=[(i,actor,mid) for i,order in enumerate((FORWARD,reversed(FORWARD)),1) for actor,mid in order]
POLICY=dict(id="observe-mid-1",case="O-OBSERVE-MID",schedule=[list(x) for x in SCHEDULE],
            rfc=["7252/4.4","7252/4.8.2","7252/5.2.2","7252/5.2.3","7641/4.2","7641/4.4","7641/4.5.1"],
            topology="Unprotected IPv4 loopback. Fresh server and two client sockets per trial.",
            question="Can a distinct notification use the same server MID as a preceding separate response?",
            procedure="Issue CON Observe GET /counter with MID 1, 2 or 64. Keep the same observer socket. "
            "Trigger two changes over a second socket with a 3.2 second guard before each. ACK CONs, "
            "even on a duplicate MID. Verify an independent final GET of 2 on the writer. Reverse order once.",
            expected="Distinct CON or NON messages to the same observer must not reuse the server MID during "
            "EXCHANGE_LIFETIME. Ignore echoed ACK IDs and never pool by sender alone. Require values 0, 1, 2, "
            "fresh serials, both writer receipts, a matching registration ACK and the final wire response.",
            limits="Diagnostic counter profile. Assumes the RFC 7252 default 247 s EXCHANGE_LIFETIME. "
            "Distinct bodies establish distinct messages. Does not grade duplicate reception by a client, "
            "MID randomness, retransmission or cancellation. Size2 is recorded separately. "
            "Missing ACK means unobserved within a two-second separate ACK wait. Continue after the wait. "
            "No delivery, causation or product-wide claim from loopback timings.",
            request_ns=3*NS,ack_wait_ns=2*NS,update_ns=5*NS,gap_ns=GAP,closing_ns=window.SPAN,
            max_events=22,max_ns=540*NS,max_bytes=4*1024**2)


def inputs(stage,roles,observer=None):
    meta,commands=base.inputs(stage,roles,observer)
    return dict(policy=POLICY,server_plan=meta,observer=meta["observer"],
                driver=build.pins.code_hash(Path(__file__))),commands


class Miss(Exception):
    """The recorded endpoint interaction fell outside the profile."""


def expect(ok,reason):
    if not ok:
        raise Miss(reason)


def exercise(row,step):
    challenge=bytes.fromhex(row["nonce"])
    token=challenge+b"\x00"
    request=o.counter.coap_message(1,row["mid"],token,[(6,b""),*o.counter.PATH])
    empty=wire.header(wire.ACK,0,request[2:4])
    mids={}
    issues=[]
    messages=[]
    repeats=[]
    writers=[]
    result=dict(ack="unreached",messages=messages,repeats=repeats,writer_receipts=writers,
                readback=False,size2=[],readback_size2=None,issues=issues)

    def receive(channel,budget):
        raw=step(channel,"rx",budget)
        expect(raw is not None,"Missing "+channel+" datagram")
        return raw

    def content(raw,n):
        msg=wire.decode(raw)
        separate=msg.type in (wire.CON,wire.NON)
        expect(separate or (n==0 and msg.type==wire.ACK and msg.mid==request[2:4] and result["ack"]!="empty"),
               "Wrong delivery type or MID")
        if not separate and msg.token==token and msg.code>>5 in (2,4,5):
            result["ack"]="piggyback"
        expect(msg.code==69 and msg.token==token and msg.body==str(n).encode(),"Wrong counter reply")
        opts=dict(msg.options)
        expect(len(opts)==len(msg.options) and 6 in opts and set(opts)<={4,6,12,14,28} and len(opts[6])<=3,
               "Unexpected Observe options")
        if 28 in opts:
            expect(int.from_bytes(opts[28],"big")==1,"Wrong size indication")
            result["size2"].append(n)
        fmt=int.from_bytes(opts[12],"big") if 12 in opts else None
        serial=int.from_bytes(opts[6],"big")
        mid=int.from_bytes(msg.mid,"big")
        if separate:
            if mid in mids:
                repeats.append(dict(mid=mid,previous=mids[mid],current=n))
                issues.append("Server MID reused across distinct messages")
            else:
                mids[mid]=n
        if n and not o.counter.newer(messages[-1]["serial"],serial):
            issues.append("Out-of-order Observe value")
        if n and messages[0]["format"]!=fmt:
            issues.append("Changed Content-Format")
        messages.append(dict(value=n,mid=mid,kind=("CON","NON","ACK")[msg.type],serial=serial,format=fmt))
        if msg.type==wire.CON:
            step("watch","tx",wire.header(wire.ACK,0,msg.mid))
        return separate

    def run():
        step("watch","tx",request)
        raw=receive("watch",3*NS)
        if raw==empty:
            result["ack"]="empty"
            raw=receive("watch",3*NS)
        if content(raw,0) and result["ack"]!="empty":
            ack=step("watch","rx",2*NS)
            if ack is None:
                result["ack"]="missing"
                issues.append("No observed Empty ACK for registration")
            else:
                expect(ack==empty,"Wrong registration ACK")
                result["ack"]="empty"
        for n in (1,2):
            expect(step("both","guard",GAP) is None,"Traffic before writer POST")
            post=o.counter.coap_message(2,0x7100+n,challenge+bytes([n]),o.counter.PATH)
            step("write","tx",post)
            expect(receive("write",3*NS)==wire.header(wire.ACK,68,post[2:4],post[4:11]),"Wrong change receipt")
            writers.append(n)
            content(receive("watch",5*NS),n)
        if sum((c["serial"]-a["serial"])%(1<<24) for a,c in zip(messages,messages[1:]))>1<<23:
            issues.append("Excessive serial progression")
        get=o.counter.coap_message(1,0x7103,challenge+b"\x03",o.counter.PATH)
        step("write","tx",get)
        m=wire.decode(receive("write",3*NS))
        opts=dict(m.options)
        if 28 in opts:
            result["readback_size2"]=int.from_bytes(opts[28],"big")
        expect(m.type==wire.ACK and m.mid==get[2:4] and m.token==get[4:11] and m.code==69 and m.body==b"2"
               and len(opts)==len(m.options) and set(opts)<={4,12,14,28}
               and result["readback_size2"] in (None,1),"Wrong readback")
        result["readback"]=True

    try:
        run()
    except (Miss,wire.Mismatch) as error:
        issues.append(str(error))
    return dict(result,status="FAIL" if issues else "PASS",
                reason=" · ".join(issues) if issues else "Distinct messages and full wire receipts")


def capture(row,command):
    process={}
    with ExitStack() as stack:
        server=stack.enter_context(b.server(command,process,mode="serve"))
        sockets={k:stack.enter_context(b.datagram_socket()) for k in ("watch","write")}
        target=b.LOOPBACK,server
        start=clock()
        def step(channel,action,arg):
            require(len(row["events"])<POLICY["max_events"],"event bound")
            at=clock()-start
            packet=None
            if action=="tx":
                packet=arg
                require(sockets[channel].sendto(packet,target)==len(packet),"short write")
            else:
                active=list(sockets.values()) if action=="guard" else [sockets[channel]]
                while True:
                    left=start+at+arg-clock()
                    ready=select.select(active,[],[],max(0,left)/NS)[0]
                    if ready:
                        sock=ready[0]
                        packet,addr=sock.recvfrom(65535)
                        require(addr==target,"unexpected sender")
                        channel=next(k for k,v in sockets.items() if v is sock)
                        break
                    if left<=0:
                        break
            end=clock()-start
            row["events"].append(dict(channel=channel,action=action,at=at,end=end,
                port=sockets[channel].getsockname()[1] if channel!="both" else None,server=server,
                packet=packet.hex() if packet is not None else None))
            return packet
        row["observation"]=exercise(row,step)
        row["ns"]=clock()-start
        row["window"]=window.observe({k:(v,server) for k,v in sockets.items()})
    row["stream"]=process.get("server_stderr","")
    row["diagnostics"]=sha256(row["stream"].encode()).hexdigest()


def replay(row):
    require("error" not in row and type(row["mid"]) is int and row["mid"] in MIDS and
            re.fullmatch("[a-f0-9]{12}",row["nonce"]) and type(row["ns"]) is int and
            0<row["ns"]<=30*NS and 0<len(row["events"])<=POLICY["max_events"],"trace limits")
    extra=window.verify_window(row["window"],["watch","write"])
    ports=row["window"]["ports"]
    server=ports["watch"][1]
    require(ports["write"][1]==server,"different server")
    index=-1
    events=iter(row["events"])
    last=0
    sent=None
    late=[]
    def step(channel,action,arg):
        nonlocal last,sent,index
        index+=1
        e=next(events,None)
        require(e and e["action"]==action,"wrong step")
        expected=e["channel"]
        raw=None if e["packet"] is None else bytes.fromhex(e["packet"])
        if channel=="both" and raw is not None:
            require(expected in ports,"unknown guard endpoint")
        else:
            require(expected==channel,"changed channel")
        require(e["server"]==server and e["port"]==(ports[expected][0] if expected in ports else None) and
                (raw is None or raw.hex()==e["packet"] and len(raw)<=1472),"wrong endpoint or encoding")
        a,z=e["at"],e["end"]
        require(type(a) is type(z) is int and last<=a<z<=row["ns"] and a-last<=NS,"bad clock")
        if action=="tx":
            require(raw==arg and z-a<=250_000_000,"wrong or late transmission")
            if arg[0]>>4==4:
                if arg[1]==2:
                    require(a-last<=20_000_000,"gap after queue check")
                sent=a
            else:
                require(z-last<=250_000_000,"late control write")
        else:
            require(z-a<=arg+NS and (raw is not None or z-a>=arg),"bad receive interval")
            if raw is not None and action=="rx":
                require(sent is not None,"response without stimulus")
                if z-a>arg or z-sent>(3*NS if arg==2*NS else arg):
                    late.append(index)
        last=z
        return raw
    result=exercise(row,step)
    require(result==row["observation"] and next(events,None) is None and 0<=row["ns"]-last<=NS,
            "changed outcome or surplus events")
    require(re.fullmatch("[a-f0-9]{64}",row["diagnostics"]),"bad diagnostic digest")
    result.update(late=late,closing=extra)
    if result["status"]=="PASS" and (extra or late or row["diagnostics"]!=sha256(b"").hexdigest()):
        result.update(status="PARTIAL",reason="Closing traffic, timing or server output requires review")
    return result


def check(data):
    plan=data["plan"]
    meta=plan["server_plan"]
    require(plan["policy"]==POLICY and meta["policy"]==base.POLICY and meta["build"]==base.BUILD and
            meta["observer"]==plan["observer"] and set(meta["hashes"])==set(base.SLOTS) and
            len(set(meta["hashes"].values()))==5,"changed plan")
    require(len(data["rows"])==len(SCHEDULE) and data["elapsed_ns"]<=POLICY["max_ns"],"wrong trial count or time")
    seen=set()
    times=set()
    previous=0
    for (rotation,actor,mid),r in zip(SCHEDULE,data["rows"],strict=True):
        require((r["rotation"],r["actor"],r["mid"])==(rotation,actor,mid) and
                r["image"]==meta["hashes"][actor] and r["nonce"] not in seen,"slot or identity mismatch")
        seen.add(r["nonce"])
        trace=tuple((e["at"],e["end"]) for e in r["events"])
        require(trace and trace not in times,"reused timestamps")
        times.add(trace)
        a,z=r["span"]
        require(type(a) is type(z) is int and previous<=a<z<=data["elapsed_ns"] and
                z-a>=r["ns"]+r["window"]["ns"],"span mismatch")
        previous=z
        require(replay(r)==r["result"],"verdict mismatch")
    base.roles_upload.check_time(dict(data,isolation={},uploads=[dict(elapsed_ns=r["span"][1]-r["span"][0])
                                                                for r in data["rows"]]))


def verify(folder,plan,pin):
    require(read(folder/"plan.json")==plan and digest(folder/"record.json")==pin,"wrong evidence")
    data=read(folder/"record.json")
    require(data["plan"]==plan,"plan mismatch")
    check(data)
    names={"record.json","plan.json"}
    for i,r in enumerate(data["rows"]):
        name=f"server-{i:02}.json"
        names.add(name)
        require(digest(folder/name)==fingerprint(r) and len(r["stream"])<=4096 and
                sha256(r["stream"].encode()).hexdigest()==r["diagnostics"],"changed sidecar or diagnostics")
    require({p.name for p in folder.iterdir()}==names and
            sum(p.stat().st_size for p in folder.iterdir())<=POLICY["max_bytes"],"file census or budget")
    return data


def acquire(paths,out,settings):
    plan,commands=settings
    build.src.clean(build.src.SUITE,plan["observer"])
    out.mkdir()
    save(out/"plan.json",plan)
    data=dict(plan=plan,rows=[],started=datetime.now(timezone.utc).isoformat())
    start=clock()
    for i,(rotation,actor,mid) in enumerate(SCHEDULE):
        row=dict(rotation=rotation,actor=actor,mid=mid,nonce=secrets.token_hex(6),events=[],
                 image=plan["server_plan"]["hashes"][actor])
        a=clock()-start
        try:
            capture(row,commands[actor])
            row["result"]=replay(row)
        except (OSError,ValueError,wire.Mismatch,b.Blocked,subprocess.TimeoutExpired) as error:
            row["error"]=dict(kind=type(error).__name__,reason=str(error)[:256])
        finally:
            row["span"]=[a,clock()-start]
            data["rows"].append(row)
            save(out/f"server-{i:02}.json",row)
        print(rotation,actor,mid,row.get("error") or row["result"]["reason"],flush=True)
        require(clock()-start<=POLICY["max_ns"],"budget exceeded")
    data.update(elapsed_ns=clock()-start,finished=datetime.now(timezone.utc).isoformat())
    if any("error" in r for r in data["rows"]):
        save(out/"interrupted.json",data)
        raise ValueError("interrupted campaign, retain traces")
    save(out/"record.json",data)
    pin=digest(out/"record.json")
    print("Retain separately",pin,flush=True)
    require(inputs(*paths)[0]==plan,"changed image set")
    build.src.clean(build.src.SUITE,plan["observer"])
    return verify(out,plan,pin)


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    for name in ("stage","roles","out"):
        cli.add_argument(name,type=Path)
    mode=cli.add_mutually_exclusive_group()
    mode.add_argument("--verify")
    mode.add_argument("--preflight",action="store_true")
    args=cli.parse_args()
    paths=args.stage.resolve(),args.roles.resolve()
    out=args.out.resolve()
    setup=inputs(*paths,read(out/"plan.json")["observer"] if args.verify else None)
    if args.preflight:
        print(len(SCHEDULE),setup[0]["server_plan"]["hashes"])
    elif args.verify:
        data=verify(out,setup[0],args.verify)
        for r in data["rows"]:
            print(r["rotation"],r["actor"],r["mid"],r["result"]["status"],r["result"]["repeats"])
    else:
        acquire(paths,out,setup)
