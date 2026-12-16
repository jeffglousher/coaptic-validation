"""Independent post-completion observation for native Block1 trials on loopback."""
from contextlib import ExitStack
import select
import subprocess
import tempfile
import threading
from time import perf_counter_ns as clock

import benchmark as b
import current_upload
from replay import require
import upload_matrix as u
import wire

NS = 1_000_000_000
SPAN = 120_000_000
CAP = 4
POLICY = dict(upload=u.POLICY, observation_ns=SPAN, packet_limit=CAP, max_observation_ns=2*NS,
              procedure="After the client receipt and final counter where applicable, poll every open "
              "fixture UDP socket together. Include already queued datagrams. Record up to four extras.",
              expected="No extra packets observed during the window. A packet fails this fixture contract "
              "even if its protocol status is unknown. No credit for an incomplete observation.",
              output="Record when the reader observes client output. A success must follow the start of "
              "the final reply write. Reader scheduling can delay observations. No producer timestamp.",
              scope="No packet arrival-time attribution, network-wide capture, long-term silence or retry guarantee. "
              "One attempt per scheduled direction. Retain the separate wire, receipt and counter verdict.")


def observe(channels):
    names = {sock:name for name,(sock,_) in channels.items()}
    require(names and len(names)==len(channels), "socket alias")
    ports = {name:[sock.getsockname()[1],dest] for name,(sock,dest) in channels.items()}
    events = []
    start = clock()
    while len(events)<CAP:
        left = start+SPAN-clock()
        # Even after a scheduling delay, sample the queue at the boundary.
        ready = select.select(list(names),[],[],max(0,left)/NS)[0]
        if not ready and left<=0:
            break
        for sock in ready:
            packet,addr = sock.recvfrom(65535)
            name = names[sock]
            if name=="client" and ports[name][1] is None:
                ports[name][1]=addr[1]
            require(addr==(b.LOOPBACK,ports[name][1]),"unrelated datagram")
            events.append(dict(channel=name,at=clock()-start,packet=packet.hex()))
            if len(events)==CAP:
                break
    return dict(ports=ports,ns=clock()-start,extra=events)


def verify_window(window, names, *, missing_client=False):
    require(set(window)=={"ports","ns","extra"} and set(window["ports"])==set(names),
            "unobserved socket")
    ports,duration,events = (window[k] for k in ("ports","ns","extra"))
    for name,pair in ports.items():
        if name=="client" and missing_client and isinstance(pair,list) and len(pair)==2 and pair[1] is None:
            require(type(pair[0]) is int and 0<pair[0]<65536 and
                    all(event["channel"]!="client" for event in events),"missing client port")
            continue
        require(isinstance(pair,list) and len(pair)==2 and
                all(type(p) is int and 0<p<65536 for p in pair),"socket pair")
    local = {p[0] for p in ports.values()}
    require(len(local)==len(ports) and not local.intersection(p[1] for p in ports.values()),"socket alias")
    if "origin" in ports:
        require(ports["origin"][1]==ports["counter"][1] and
                ("client" not in ports or ports["client"][1]!=ports["origin"][1]),"endpoint alias")
    require(isinstance(events,list) and len(events)<=CAP and type(duration) is int
            and 0<duration<=POLICY["max_observation_ns"] and (duration>=SPAN or len(events)==CAP),
            "incomplete or unbounded observation")
    last=0
    for event in events:
        raw=event["packet"]
        require(set(event)=={"channel","packet","at"} and event["channel"] in ports
                and type(event["at"]) is int and last<=event["at"]<=duration
                and len(raw)<=2*65507 and bytes.fromhex(raw).hex()==raw,"trailing packet evidence")
        last=event["at"]
    return bool(events)


def verdict(base, window, names, *, missing_client=False):
    require(not missing_client or base["status"]=="FAIL","missing request on success")
    if verify_window(window,names,missing_client=missing_client):
        return dict(status="FAIL",reason="Extra datagram observed on "+window["extra"][0]["channel"])
    return {key:base[key] for key in ("status","reason")}


def review(row,hashes):
    require("interruption" not in row,"interrupted slot cannot be graded")
    a,b_ = row["client"],row["server"]
    names = [] if a==u.ORIGIN else ["client"]
    if b_!=u.ORIGIN:
        names.extend(("origin","counter"))
    require(row["binaries"]=={k:hashes[k] for k in (a,b_) if k!=u.ORIGIN}
            and row["result"]==u.grade(row),"wrong source or prefix verdict")
    current_upload.shape(row)
    if a!=u.ORIGIN:
        output=row["output"]
        sent,first,eof=(output[k] for k in ("reply_ns","first_ns","eof_ns"))
        require(set(output)=={"reply_ns","first_ns","eof_ns"} and type(eof) is int
                and 0<=eof<=row["elapsed_ns"] and (first is None or type(first) is int and 0<=first<=eof)
                and (sent is None or type(sent) is int and 0<=sent<=row["elapsed_ns"]),"bad output timeline")
        if b_!=u.ORIGIN:
            require(row["checks"] and row["checks"][-1]["at"]==len(row["blocks"])
                    and eof+row["checks"][-1]["ns"]<=row["elapsed_ns"],"counter overlaps client output")
        if row["receipt"]["stdout"]:
            require(first is not None,"missing stdout time")
        if row["stop"]=="complete":
            require(sent is not None and sent>=sum(e["ns"] for e in row["blocks"]+row["checks"][:-1]),
                    "missing or premature response write")
        if row["receipt"]["exit"]==0 and row["receipt"]["stdout"].startswith("RESULT 68 "):
            require(first is not None and sent is not None and first>=sent,"premature client completion")
    else:
        require("output" not in row,"reference has no process")
    missing=a!=u.ORIGIN and not row["blocks"]
    if missing:
        require(row["stop"] in ("client timeout","missing client block","client deadline")
                and (row["window"]["ports"]["client"][1] is None or
                     any(e["channel"]=="client" for e in row["window"]["extra"])),"unobserved client")
    return verdict(row["result"],row["window"],names,missing_client=missing)


def upload(row,commands,hashes):
    client,server=row["client"],row["server"]
    row.update(blocks=[],checks=[],stop="incomplete",
               binaries={a:hashes[a] for a in (client,server) if a!=u.ORIGIN})
    channels={}
    with ExitStack() as stack:
        def connect(name,port):
            sock=stack.enter_context(b.datagram_socket())
            if port:
                sock.connect((b.LOOPBACK,port))
            sock.settimeout(u.POLICY["deadline_ms"]/1000)
            channels[name]=(sock,port)
            return sock

        def count(i):
            row["checks"].append(dict(u.exchange(observer,u.probe(i)),at=len(row["blocks"])))

        if server!=u.ORIGIN:
            port=stack.enter_context(b.server(commands[server],{},mode="serve"))
            origin,observer=connect("origin",port),connect("counter",port)
        start=clock()
        if server!=u.ORIGIN:
            count(0)
        if client!=u.ORIGIN:
            relay=connect("client",None)
            cmd=commands[client]+["put",f"{b.LOOPBACK}:{relay.getsockname()[1]}"]
            errors=stack.enter_context(tempfile.TemporaryFile())
            process=stack.enter_context(subprocess.Popen(cmd,stdout=subprocess.PIPE,stderr=errors,
                                                         text=True,encoding="utf-8",errors="replace"))
            output=row["output"]=dict(reply_ns=None,first_ns=None)
            received=[]

            def read():
                first=process.stdout.read(1)
                if first:
                    output["first_ns"]=clock()-start
                received.append(first+process.stdout.read(512))
                output["eof_ns"]=clock()-start

            reader=threading.Thread(target=read,daemon=True)
            reader.start()
            stack.callback(reader.join,1)
            stack.callback(b.stop,process)
            source=None
        for i in range(64):
            if clock()-start > u.POLICY["client_deadline_ms"]*1_000_000:
                row["stop"]="client deadline"
                break
            if client==u.ORIGIN:
                tx=u.put(i)
            else:
                try:
                    tx,addr=relay.recvfrom(65535)
                except TimeoutError:
                    row["stop"]="missing client block"
                    break
                source=source or addr
                require(addr==source and addr[0]==b.LOOPBACK,"unexpected client")
                channels["client"]=(relay,addr[1])
            parsed=clock()
            try:
                more=u.request(tx)[5]
            except wire.Mismatch:
                row["blocks"].append(dict(tx=tx.hex(),rx=None,ns=clock()-parsed,rejected=True))
                row["stop"]="invalid request"
                break
            if not more and server!=u.ORIGIN:
                count(1)
            if server==u.ORIGIN:
                sent=clock()
                event=dict(tx=tx.hex(),rx=u.reference_ack(tx).hex(),ns=clock()-sent)
            else:
                event=u.exchange(origin,tx)
            row["blocks"].append(event)
            if client!=u.ORIGIN:
                if event["rx"] is not None:
                    packet=bytes.fromhex(event["rx"])
                    if not more:
                        output["reply_ns"]=clock()-start
                    require(relay.sendto(packet,source)==len(packet),"short relay write")
                if server!=u.ORIGIN:
                    event.update(forwarded=tx.hex(),returned=event["rx"])
            if event["rx"] is None:
                row["stop"]="origin timeout"
                break
            if not more:
                row["stop"]="complete"
                break
            if bytes.fromhex(event["rx"])[1:2]!=b"\x5f":
                row["stop"]="early response"
                break
        if client!=u.ORIGIN:
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                b.stop(process)
                row["stop"]="client timeout"
            reader.join(timeout=1)
            require(not reader.is_alive() and len(received)==1 and len(received[0])<513,"incomplete client output")
            stdout=received[0]
            errors.seek(0)
            stderr=errors.read(4096).decode("utf-8",errors="replace")
            diagnostic=("final Block1 omitted" if "Block1 option completely ignored" in stderr else
                        "other diagnostic" if stderr.strip() else "none")
            row["receipt"]=dict(exit=process.returncode,stdout=stdout.strip(),diagnostic=diagnostic)
        if server!=u.ORIGIN:
            count(2)
        row["elapsed_ns"]=clock()-start
        row["window"]=observe(channels)
    row["result"]=u.grade(row)
    row["verdict"]=review(row,hashes)
