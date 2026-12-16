"""Five rebuilt Observe servers, challenged over UDP and replayed by the existing counter oracle."""
import argparse
from contextlib import ExitStack
from datetime import datetime,timezone
from hashlib import sha256
import os
from pathlib import Path
import re
import secrets
import select
import subprocess
from time import perf_counter_ns as clock

import observe_native as native
from observe_native import b,o,wire
import run as interop
import roles_build as build
import roles_upload
import roles_window as window
from roles_view import BUILD,fingerprint
from fresh_sources import digest,read,save
from replay import require

FIRST = "23dd9a82e1f6e9289bf3ecf784814b499e824ecd"
FIRST_PIN = "1893e60c5ed66c408a4734dcfbbfcab9b267b95558cad923622f738e89eaef01"
FIRST_DRIVER = "9496d12c6d5cef6d5ec7dbb1dea413f28c7618f33231d88d3e6b92be075c901c"
NS = window.NS
GAP = 3_200_000_000
IMAGES = {"coaptic":"coaptic-observe","libcoap":"observe-libcoap","go-coap":"observe-server",
          "coap-rs":"rs-observe"}
SLOTS = [*IMAGES,"aiocoap"]
POLICY = dict(id="counter-servers-1",schedule=SLOTS,case="P-OBSERVE",related=["OBS_01","OBS_02","OBS_06","OBS_12"],
              rfc=["7641/2","7641/4.1","7641/4.2","7641/4.4","7641/4.5","7641/4.5.1","7252/5.2.2","7252/5.2.3"],
              topology="Unprotected IPv4 loopback, single server per process, two independent client sockets.",
              procedure="Replay observe_native.server_lifecycle. Prefix each one-byte token with a fresh 48-bit "
              "trial nonce. Wait 3.2 s before each change and the deregistration request, including after Reset. "
              "Poll both sockets through each delay and immediately before each request. "
              "One attempt per server. Observe both channels for 120 ms after final readback.",
              expected="GET /counter with Observe zero, full token echoed. Check 0, 1, 2 in order, cancel with "
              "Observe one and read 2 without Observe. Change to 3, watch for five seconds, register a second token, "
              "check 3 and 4, reject the latter with Reset. Change to 5, watch for five seconds, read 5. Require "
              "a stable Content-Format per observation, matching ACKs for CONs, fresh serials and no additional traffic. Two seconds per request, five seconds "
              "per update. Allow 250 ms from notification read through control write. Keep a missing separate ACK distinct from the subsequent service result.",
              limits="Application profile only. Neither a Plugtest result nor a performance claim. A short silence "
              "cannot prove removal. A NON Reset may be treated as lost. A write does not prove receipt. Go uses "
              "an application-managed observer list. Only ETag, Observe, Content-Format, Max-Age and Size2 are "
              "within the response option profile. A last pre-send poll cannot exclude a concurrent arrival. "
              "coap-rs uses an internal PUT to publish each change.",
              oracle="roles_observe_server.replay and observe_native.server_lifecycle",gap_ns=GAP,
              max_bytes=2*1024**2,max_ns=360*NS,closing_ns=window.SPAN,limit=48)
READERS = (native,o,o.counter,interop,wire,b,build,roles_upload,window)


def inputs(stage,roles,observer=None):
    plan,images = build.verify(stage,roles,BUILD)
    root,exe,env,proof = build.common.context(stage)
    require(proof==plan["inputs"]["proof"],"wrong proof")
    for key in ("PYTHONPATH","PYTHONDONTWRITEBYTECODE","PYTHONNOUSERSITE","PYTHONUTF8"):
        os.environ[key]=env[key]
    commands = {k:[str(roles/"bin"/(v+".exe"))] for k,v in IMAGES.items()}
    hashes = {k:images[v] for k,v in IMAGES.items()}
    script = root.parent/"peers/observe_aiocoap.py"
    commands["aiocoap"] = [str(exe),"-B",str(script)]
    hashes["aiocoap"] = digest(exe)
    require(hashes["aiocoap"]==proof["images"]["aiocoap"] and
            digest(script)==plan["inputs"]["python"][script.name],"changed Python participant")
    for key in IMAGES:
        require(build.src.run(root,*commands[key],"version",env=env,timeout=10)==proof["versions"][key],
                "version mismatch "+key)
    require(len(set(hashes.values()))==5,"overlapping server images")
    revision = observer or build.src.run(build.src.SUITE,"git","rev-parse","HEAD")
    require(re.fullmatch("[a-f0-9]{40}",revision) and int(revision,16)>0,"bad observer")
    meta = dict(policy=POLICY,build=BUILD,hashes=hashes,proof=proof,script=digest(script),builder=plan["builder"],
                observer=revision,driver=build.pins.code_hash(Path(__file__)),
                readers={m.__name__:build.pins.code_hash(Path(m.__file__)) for m in READERS},
                catalog=build.pins.code_hash(build.src.SUITE/"tests/plugtest/td-coap4/block.yml"))
    if observer==FIRST:
        meta["driver"]=FIRST_DRIVER
    else:
        meta.update(reference=FIRST_PIN,diagnostics="Retain up to 4096 stderr bytes as decoded, trimmed text. "
                    "Unchanged verdict rule. Attribute a Reset log only against this run's own message ID.")
    return meta,commands


def challenge(packet,nonce):
    if not packet or packet[0]&15==0:
        return packet
    require(packet[0]&15==1 and len(nonce)==6,"unexpected fixture token")
    return bytes([packet[0]+6])+packet[1:4]+nonce+packet[4:]


def original(packet,nonce):
    if not packet or packet[0]&15==0:
        return packet
    require(len(packet)>=11 and packet[0]&15==7 and packet[4:10]==nonce,"wrong trial token")
    return bytes([packet[0]-6])+packet[1:4]+packet[10:]


def paced(who,action,packet):
    return action=="send" and ((who=="write" and packet[1]==2) or packet[5:7]==b"\x61\x01")


def exercise(perform,nonce):
    """Use the same normalization for live dispatch and offline reading."""
    late = []
    quiet = []
    formats = {}
    mids = set()
    serials = {}
    def response(packet):
        # Check format and freshness metadata on the original datagram before
        # projecting the subset accepted by the earlier counter fixture.
        raw = original(packet,nonce)
        if not raw:
            return raw
        msg = wire.decode(raw)
        opts = dict(msg.options)
        if msg.type in (wire.NON,wire.CON):
            require(msg.mid not in mids,"reused server MID")
            mids.add(msg.mid)
        if 6 in opts:
            serial = o.counter.sequence(raw)
            require(msg.token not in serials or o.counter.newer(serials[msg.token],serial),
                    "stale or repeated Observe value")
            serials[msg.token]=serial
            fmt = int.from_bytes(opts[12],"big") if 12 in opts else None
            require(formats.setdefault(msg.token,fmt)==fmt,"changed notification Content-Format")
        if not ({12,14} & opts.keys()):
            return raw
        other = [(k,v) for k,v in msg.options if k not in (12,14)]
        return raw[:4+len(msg.token)]+interop.coap_options(other)+(b"\xff"+msg.body if msg.body else b"")

    def step(who,action,arg):
        if action=="send":
            perform(who,action,challenge(arg,nonce),paced(who,action,arg))
            return
        raw,elapsed = perform(who,action,arg*NS,False)
        if action=="quiet":
            quiet.append(elapsed)
            if raw:
                item = wire.decode(response(raw))
                expected = (b"\xb1",b"3") if len(quiet)==1 else (b"\xb2",b"5")
                require((item.token,item.body)==expected and item.code==69 and item.type in (wire.CON,wire.NON),
                        "unexpected quiet traffic")
                late.append(dict(value=item.body.decode(),serial=o.counter.sequence(raw),mid=item.mid.hex()))
            return b""
        return response(raw)

    result = native.server_lifecycle(step)
    if late:
        result["explicit"]=not any(item["value"]=="3" for item in late)
        result["reset"]=not any(item["value"]=="5" for item in late)
        if not result["explicit"] or result["notifications"][-1]=="CON":
            result.update(status="FAIL",reason="Observed a later change after cancellation in this profile")
        elif result["status"]=="PASS":
            result.update(status="PARTIAL",reason="Further update after a NON Reset write. Receipt unresolved")
    return dict(result,late=late,quiet_ns=quiet)


def receive(sock,budget):
    deadline = clock()+budget
    while True:
        left = deadline-clock()
        if select.select([sock],[],[],max(0,left)/NS)[0]:
            return sock.recvfrom(65535)
        if left<=0:
            return b"",None


def capture(row,command):
    process = {}
    nonce = bytes.fromhex(row["nonce"])
    with ExitStack() as stack:
        port = stack.enter_context(b.server(command,process,mode="serve"))
        sockets = {name:stack.enter_context(b.datagram_socket()) for name in ("watch","write")}
        target = (b.LOOPBACK,port)
        base = clock()
        def perform(who,action,arg,delay):
            require(len(row["events"])<POLICY["limit"],"event guard")
            guard = None
            if action=="send" and arg[0]>>4==4:
                start = clock()-base
                deadline = start+(GAP if delay else 0)
                while True:
                    left = deadline-(clock()-base)
                    ready = select.select(list(sockets.values()),[],[],max(0,left)/NS)[0]
                    if ready:
                        packet,addr = ready[0].recvfrom(65535)
                        row["early"]=dict(at=clock()-base,packet=packet.hex(),port=addr[1],
                                          channel=next(k for k,v in sockets.items() if v==ready[0]))
                        raise ValueError("queued traffic before stimulus")
                    if left<=0:
                        break
                guard = [start,clock()-base]
            sock = sockets[who]
            start = clock()-base
            if action=="send":
                packet = arg
                require(sock.sendto(arg,target)==len(arg),"short write")
            else:
                packet,addr = receive(sock,arg)
                require(addr==target and packet or addr is None and not packet,"unexpected peer or empty datagram")
            end = clock()-base
            row["events"].append(dict(who=who,action=action,at=start,end=end,guard=guard,packet=packet.hex(),
                                      port=sock.getsockname()[1],server=port))
            return packet,end-start
        row["observation"]=exercise(perform,nonce)
        row["ns"]=clock()-base
        row["window"]=window.observe({k:(sock,port) for k,sock in sockets.items()})
    row["stream"]=process.get("server_stderr","")
    row["diagnostics"]=sha256(row["stream"].encode()).hexdigest()


def classify(row):
    text=row["stream"]
    require(isinstance(text,str) and len(text)<=4096 and sha256(text.encode()).hexdigest()==row["diagnostics"],
            "changed server diagnostics")
    if not text:
        return "empty"
    writes=[e["packet"][4:] for e in row["events"] if e["action"]=="send" and e["packet"].startswith("7000")]
    log=re.fullmatch(r"[^\r\n]*?got RST for mid=0x([0-9a-fA-F]{4})",text)
    if log and writes==[log[1].lower()]:
        return "Reset log matched the sole Reset MID"
    return "other diagnostic"


def replay(row):
    require("error" not in row and "early" not in row,"interrupted or premature trace")
    require(re.fullmatch(r"[a-f0-9]{12}",row["nonce"]) and 0<len(row["events"])<=POLICY["limit"],
            "invalid trace")
    nonce = bytes.fromhex(row["nonce"])
    extra = window.verify_window(row["window"],["watch","write"])
    ports = row["window"]["ports"]
    require(ports["watch"][1]==ports["write"][1],"changed server")
    end = sent = latest = 0
    events = iter(row["events"])
    def perform(who,action,arg,delay):
        nonlocal end,sent,latest
        e = next(events,None)
        require(e and (e["who"],e["action"])==(who,action) and [e["port"],e["server"]]==ports[who],
                "event identity")
        raw = bytes.fromhex(e["packet"])
        a,z = e["at"],e["end"]
        require(type(a) is type(z) is int and end<=a<z<=row["ns"] and 0<z-a<=6*NS and
                (GAP<=a-end<=GAP+NS if delay else a-end<=NS) and raw.hex()==e["packet"] and len(raw)<=1472,
                "invalid event time, guard or packet")
        if action=="send" and arg[0]>>4==4:
            guard = e.get("guard")
            require(isinstance(guard,list) and len(guard)==2 and all(type(t) is int for t in guard) and
                    end<=guard[0]<=guard[1]<=a and guard[1]-guard[0]>=(GAP if delay else 0)
                    and a-guard[1]<=20_000_000,"unobserved pre-request queue")
        else:
            require(e.get("guard") is None,"unexpected guard")
            if action=="send":
                require(z-end<=250_000_000,"late ACK or Reset write")
        end=z
        if action=="send":
            require(raw==arg,"changed request or control")
            if raw[0]>>4==4:
                sent = a
                latest = a+(5 if raw[1]==2 else 2)*NS
        elif not raw:
            require(action in ("quiet","ack_wait") and z-a>=arg,"short observation or missing packet")
        else:
            require(4<=len(raw) and z-a<=arg,"invalid live response")
            if action!="quiet":
                require(sent and z<=latest and z-sent<=arg,"response deadline from dispatch")
        return raw,z-a

    result = exercise(perform,nonce)
    require(not list(events) and result==row["observation"] and type(row["ns"]) is int and
            end<=row["ns"]<=end+NS and row["ns"]<60*NS,"changed outcome or surplus events")
    if extra or row["diagnostics"]!=sha256(b"").hexdigest():
        require(re.fullmatch("[0-9a-f]{64}",row["diagnostics"]),"invalid diagnostic digest")
        if result["status"]=="PASS":
            result.update(status="PARTIAL",reason="Closing traffic or process diagnostics need review")
    # An elective size indication without Block2 lies outside the usage in
    # RFC 7959 section 4. Preserve service separately from this option finding.
    result["size2_without_block2"]=[]
    for i,e in enumerate(row["events"]):
        if e["action"]!="send" and e["packet"]:
            options = dict(wire.decode(bytes.fromhex(e["packet"])).options)
            if 28 in options and 23 not in options:
                result["size2_without_block2"].append(i)
    return result


def check(data,folder):
    plan = data["plan"]
    require(plan["policy"]==POLICY and len(data["rows"])==len(SLOTS) and data["elapsed_ns"]<=POLICY["max_ns"],
            "roster or budget mismatch")
    seen,events = set(),set()
    expected = {"record.json","plan.json"}
    last = 0
    for i,(actor,row) in enumerate(zip(SLOTS,data["rows"],strict=True)):
        key = f"server-{i:02}.json"
        expected.add(key)
        require(row["actor"]==actor and row["image"]==plan["hashes"][actor] and row["nonce"] not in seen,
                "wrong server, challenge or order")
        if plan["observer"]==FIRST:
            require("stream" not in row,"diagnostics absent from original collection")
        else:
            classify(row)
        seen.add(row["nonce"])
        times = tuple((e["at"],e["end"]) for e in row["events"])
        require(times not in events,"copied timing")
        events.add(times)
        a,z = row["span"]
        require(type(a) is type(z) is int and last<=a<z<=data["elapsed_ns"] and z-a>=row["ns"]+row["window"]["ns"],
                "impossible server span")
        last=z
        require(replay(row)==row["result"] and digest(folder/key)==fingerprint(row),"changed trial")
    require(expected=={p.name for p in folder.iterdir()} and
            sum(p.stat().st_size for p in folder.iterdir())<=POLICY["max_bytes"],"file census")
    roles_upload.check_time(dict(data,uploads=[dict(elapsed_ns=r["span"][1]-r["span"][0]) for r in data["rows"]],
                                 isolation={}))


def verify(folder,plan,pin):
    if plan["observer"]==FIRST:
        require(pin==FIRST_PIN,"wrong first Observe receipt")
    require(digest(folder/"record.json")==pin and read(folder/"plan.json")==plan,"wrong receipt")
    data = read(folder/"record.json")
    require(data["plan"]==plan,"wrong acquisition plan")
    check(data,folder)
    if plan["observer"]!=FIRST:
        first = folder.parent/"servers-1/record.json"
        require(digest(first)==FIRST_PIN,"wrong reference campaign")
        previous = read(first)
        require(previous["plan"]["hashes"]==plan["hashes"] and previous["plan"]["policy"]==POLICY,
                "different repeat settings")
        verify(first.parent,previous["plan"],FIRST_PIN)
        rows = previous["rows"]+data["rows"]
        require(len({r["nonce"] for r in rows})==len(rows)==len({
            tuple((e["at"],e["end"]) for e in r["events"]) for r in rows}),"reused Observe sample")
    return data


def acquire(paths,folder,plan,commands):
    build.src.clean(build.src.SUITE,plan["observer"])
    folder.mkdir()
    save(folder/"plan.json",plan)
    data = dict(plan=plan,rows=[],started=datetime.now(timezone.utc).isoformat())
    begin = clock()
    for i,actor in enumerate(SLOTS):
        row = dict(actor=actor,image=plan["hashes"][actor],nonce=secrets.token_hex(6),events=[])
        a = clock()-begin
        try:
            capture(row,commands[actor])
            row["result"]=replay(row)
        except (ValueError,wire.Mismatch,OSError,AssertionError,b.Blocked,subprocess.TimeoutExpired) as exc:
            row["error"]=dict(kind=type(exc).__name__,message=str(exc)[:256])
        finally:
            row["span"]=[a,clock()-begin]
            data["rows"].append(row)
            save(folder/f"server-{i:02}.json",row)
        print(actor,row.get("error") or row["result"],flush=True)
        require(clock()-begin<=POLICY["max_ns"],"campaign exceeded time budget")
    data.update(elapsed_ns=clock()-begin,finished=datetime.now(timezone.utc).isoformat())
    if any("error" in row for row in data["rows"]):
        save(folder/"interrupted.json",data)
        raise ValueError("retain incomplete traces for review")
    save(folder/"record.json",data)
    pin = digest(folder/"record.json")
    print("Retain separately",pin,flush=True)
    require(inputs(*paths)[0]==plan,"different binaries after campaign")
    build.src.clean(build.src.SUITE,plan["observer"])
    return verify(folder,plan,pin)


if __name__=="__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("stage","roles","out"):
        cli.add_argument(name,type=Path)
    mode = cli.add_mutually_exclusive_group()
    mode.add_argument("--verify")
    mode.add_argument("--preflight",action="store_true")
    args = cli.parse_args()
    paths = args.stage.resolve(),args.roles.resolve()
    out = args.out.resolve()
    plan,commands = inputs(*paths,read(out/"plan.json")["observer"] if args.verify else None)
    if not args.verify:
        require(digest(out.parent/"servers-1/record.json")==FIRST_PIN,"missing reference")
    if args.preflight:
        print(plan["hashes"],plan["proof"]["versions"])
    elif args.verify:
        print([(r["actor"],r["result"]["status"]) for r in verify(out,plan,args.verify)["rows"]])
    else:
        acquire(paths,out,plan,commands)
