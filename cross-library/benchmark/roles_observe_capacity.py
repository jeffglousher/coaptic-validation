"""Reuse observe_capacity's two waves on the five rebuilt counter servers."""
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

import observe_capacity as original
import roles_observe_server as base
from roles_observe_server import b,window,wire,NS,GAP,require,build,read,save,digest,fingerprint

LIMITS={**original.LIMITS,"go-coap":2}
CHANNELS=(*original.WATCHERS,original.WRITER)
WAIT=original.BUDGET
POLICY=dict(id="observe-capacity-2",case="R-CAPACITY",schedule=base.SLOTS,slots=LIMITS,
            original={k:original.POLICY[k] for k in ("rfc","case","profile","requirement")},
            applicability="Two configured relations on Coaptic. The Go application caps its own list at two. "
            "The other three profiles have no declared ceiling for this experiment.",
            topology="Unprotected UDP on IPv4 loopback. Six observer sockets and an independent writer per server.",
            procedure="Replay both observe_capacity.plan waves. Add the same fresh six-byte challenge prefix to "
            "every token in a trial and check the entire reflected token. Guard all queues for 3.2 seconds "
            "before each POST and before the first cancellation per wave. Keep the full two-second POST "
            "observations and a 120 ms closing window. ACK each CON. One process per implementation.",
            expected="Serve all admitted observers exactly once per change. Cancel each and keep them quiet. "
            "Read back 2 and 4. For a declared ceiling of two, admit the first two and decline the third "
            "then reuse both places with different clients. No ceiling credit when the ceiling is unknown.",
            oracle="Original observe_capacity.grade after full token and Content-Format validation.",
            limits="Go has two application-owned slots with blockwise disabled. Coaptic uses Constrained, "
            "two Observe entries and four dedup entries with blockwise disabled. coap-rs uses an internal PUT. "
            "Other profiles have no declared ceiling for this test. No rank or sustained-load inference. A "
            "cancellation for a declined relation is a no-op. Short silence cannot prove permanent removal.",
            gap_ns=GAP,closing_ns=window.SPAN,max_ns=420*NS,max_events=32,max_bytes=4*1024**2)


def inputs(stage,roles,observer=None):
    meta,commands=base.inputs(stage,roles,observer)
    root=stage/"suite"
    go=root/"tools/benchmark/peers/go/cmd/observe-server/main.go"
    rust=root/"cross-library/peers/coaptic-udp/examples/coaptic-observe.rs"
    profile=root/"coaptic-benchmark-source/src/storage/profiles.rs"
    require("slots   [2]relation" in go.read_text(encoding="utf8") and
            "options.WithBlockwise(false" in go.read_text(encoding="utf8"),"changed Go application")
    source=rust.read_text(encoding="utf8")
    require("App::profile::<Constrained>()" in source and ".block_wise::<false>()" in source and
            re.search(r"impl_profile!\s*\{\s*Constrained\s+[^}]*dedup = 4;\s*observe = 2;",
                      profile.read_text(encoding="utf8")),"changed constrained profile")
    return dict(policy=POLICY,server_plan=meta,observer=meta["observer"],
                sources={p.name:build.pins.code_hash(p) for p in (go,rust,profile,Path(__file__),Path(original.__file__))}),commands


def challenge(packet,nonce):
    size=packet[0]&15
    require(size in (1,2) and len(nonce)==6,"bad token")
    return bytes([packet[0]+6])+packet[1:4]+nonce+packet[4:]


def guard_for(action,who):
    return action in ("change","quiet") or (action=="cancel" and who in ("a","d"))


def capture(row,command):
    process={}
    nonce=bytes.fromhex(row["nonce"])
    with ExitStack() as stack:
        port=stack.enter_context(b.server(command,process,mode="serve"))
        address=(b.LOOPBACK,port)
        sockets={k:stack.enter_context(b.datagram_socket()) for k in CHANNELS}
        names={v:k for k,v in sockets.items()}
        row.update(clients={k:v.getsockname()[1] for k,v in sockets.items()},port=port,steps=[])
        begin=clock()
        for _,action,who,raw in original.plan():
            packet=challenge(raw,nonce)
            guard=clock()-begin
            until=guard+(GAP if guard_for(action,who) else 0)
            while True:
                left=until-(clock()-begin)
                ready=select.select(list(names),[],[],max(0,left)/NS)[0]
                if ready:
                    data,sender=ready[0].recvfrom(65535)
                    row["early"]=dict(who=names[ready[0]],at=clock()-begin,wire=data.hex(),origin=list(sender))
                    raise ValueError("traffic before stimulus")
                if left<=0:
                    break
            start=clock()-begin
            step=dict(action=action,who=who,request=packet.hex(),guard=guard,start=start,events=[])
            row["steps"].append(step)
            require(sockets[who].sendto(packet,address)==len(packet),"short request write")
            step["sent"]=clock()-begin
            ack=reply=False
            deadline=start+WAIT
            while True:
                left=deadline-(clock()-begin)
                if left<=0:
                    break
                for sock in select.select(list(names),[],[],left/NS)[0]:
                    data,sender=sock.recvfrom(65535)
                    require(sender==address and 4<=len(data)<=1472 and len(step["events"])<POLICY["max_events"],
                            "unexpected peer, size or traffic")
                    event=dict(who=names[sock],origin=list(sender),local=sock.getsockname()[1],
                               wire=data.hex(),time=clock()-begin)
                    step["events"].append(event)
                    kind=data[0]>>4 & 3
                    if kind==wire.CON:
                        control=wire.header(wire.ACK,0,data[2:4])
                        require(sock.sendto(control,address)==len(control),"short receipt write")
                        event.update(ack=control.hex(),acked=clock()-begin)
                    if names[sock]==who:
                        ack|=kind==wire.ACK and data[2:4]==packet[2:4]
                        if action=="quiet" and not reply and data[1]!=0:
                            deadline=event["time"]+WAIT
                        reply|=data[1]!=0
                if action not in ("change","quiet") and ack and reply:
                    break
            step["end"]=clock()-begin
        row["ns"]=clock()-begin
        row["window"]=window.observe({k:(sock,port) for k,sock in sockets.items()})
    row["stream"]=process.get("server_stderr","")
    row["diagnostics"]=sha256(row["stream"].encode()).hexdigest()


def replay(r):
    require(not {"early","error"}.intersection(r) and re.fullmatch("[0-9a-f]{12}",r["nonce"]) and
            r["actor"] in LIMITS and type(r["ns"]) is int and 0<r["ns"]<=90*NS,"interrupted or invalid trial")
    nonce=bytes.fromhex(r["nonce"])
    extra=window.verify_window(r["window"],CHANNELS)
    require(r["window"]["ports"]=={k:[p,r["port"]] for k,p in r["clients"].items()},"changed ports")
    steps=[]
    formats={}
    sizes=[]
    last=0
    for i,(step,(_,action,who,packet)) in enumerate(zip(r["steps"],original.plan(),strict=True)):
        guard,start,sent,end=(step[k] for k in ("guard","start","sent","end"))
        gap=GAP if guard_for(action,who) else 0
        require(step["request"]==challenge(packet,nonce).hex() and
                all(type(t) is int for t in (guard,start,sent,end)) and last<=guard<=last+100_000_000 and
                gap<=start-guard<=gap+100_000_000 and start<sent<=start+250_000_000 and sent<end<=r["ns"],
                "changed dispatch, guard or challenge")
        last=sent
        events=[]
        for j,event in enumerate(step["events"]):
            raw=bytes.fromhex(event["wire"])
            require(raw.hex()==event["wire"] and 4<=len(raw)<=1472 and
                    type(event["time"]) is int and last<=event["time"]<=end,"bad receive")
            last=event["time"]
            msg=wire.decode(raw)
            if msg.type==wire.CON:
                require(type(event.get("acked")) is int and last<event["acked"]<=min(last+250_000_000,end),
                        "missing ACK write timestamp")
                last=event["acked"]
            else:
                require("acked" not in event,"unexpected ACK write timestamp")
            token=msg.token
            if msg.code!=0:
                require(len(token) in (7,8) and token[:6]==nonce,"wrong server challenge")
                token=token[6:]
            opts=dict(msg.options)
            require(len(opts)==len(msg.options),"duplicate option")
            if 6 in opts:
                fmt=int.from_bytes(opts[12],"big") if 12 in opts else None
                require(formats.setdefault(event["who"],fmt)==fmt,"changed representation format")
            if 28 in opts and 23 not in opts:
                sizes.append([i,j])
            # Reuse the original oracle only after checking the extra fields.
            projected=wire.header(msg.type,msg.code,msg.mid,token)+base.interop.coap_options(
                [(k,v) for k,v in msg.options if k!=12])+(b"\xff"+msg.body if msg.body else b"")
            events.append(dict(event,wire=projected.hex()))
        steps.append(dict(step,events=events,request=packet.hex()))
        last=end
    require(0<=r["ns"]-last<=NS and re.fullmatch("[0-9a-f]{64}",r["diagnostics"]),"bad final state")
    result=original.grade(r["actor"],dict(r,steps=steps))
    require(result["declared"]==LIMITS[r["actor"]],"changed advertised limit")
    if extra:
        result["errors"].append("Closing datagram on "+r["window"]["extra"][0]["channel"])
        result["status"]="FAIL"
    diagnostic=r["diagnostics"]!=sha256(b"").hexdigest()
    if diagnostic and result["status"]=="PASS":
        result["status"]="PARTIAL"
    if result["capacity_status"]=="PASS":
        result["capacity_status"]=result["status"]
    return dict(result,size2_without_block2=sizes,formats=formats,diagnostic=diagnostic,closing=extra)


def check(data):
    plan=data["plan"]
    meta=plan["server_plan"]
    require(plan["policy"]==POLICY and meta["policy"]==base.POLICY and meta["build"]==base.BUILD and
            meta["observer"]==plan["observer"] and set(meta["hashes"])==set(base.SLOTS) and
            len(set(meta["hashes"].values()))==5,"changed plan")
    require(len(data["rows"])==len(base.SLOTS) and data["elapsed_ns"]<=POLICY["max_ns"],"trial count or budget")
    seen=set()
    times=set()
    previous=0
    for actor,r in zip(base.SLOTS,data["rows"],strict=True):
        require(r["actor"]==actor and r["image"]==meta["hashes"][actor] and r["nonce"] not in seen,
                "slot or identity mismatch")
        seen.add(r["nonce"])
        trace=tuple((e["start"],e["end"]) for e in r["steps"])
        require(trace and trace not in times,"copied timings")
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
    for i,actor in enumerate(base.SLOTS):
        row=dict(actor=actor,nonce=secrets.token_hex(6),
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
        print(actor,row.get("error") or row["result"],flush=True)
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
        print(len(base.SLOTS),setup[0]["server_plan"]["hashes"])
    elif args.verify:
        data=verify(out,setup[0],args.verify)
        for r in data["rows"]:
            print(r["actor"],r["result"]["status"],r["result"]["demonstrated"])
    else:
        acquire(paths,out,setup)
