"""Fresh C–Go EDHOC bootstrap and OSCORE use, independently of the pipe comparison.

The C side uses libedhoc for the handshake and aiocoap for the CoAP mapping
and OSCORE. The Go adapter supplies the CoAP envelope around the Aquilliam
libraries. No persistence, secret receipt, combined mode or endpoint credit.
"""
import asyncio
from importlib import metadata
from pathlib import Path
import os
import re
import secrets
import socket
from time import perf_counter_ns as clock

import cgo_handshake as h
from cgo_handshake import GO,C,p,b,require,same,stamp

HOST="127.0.0.1"
QUIET=100_000_000
POLICY=dict(case="S-EDHOC-C-GO-UDP",method=3,suite=2,message4=True,budget_ns=h.BUDGET,
            profile="Unprotected EDHOC forward mapping. Fresh loopback session, C_I=0 C_R=1, mutual "
                    "CCS references, no EAD. OSCORE AES-CCM-16-64-128, HKDF SHA-256, replay window 64.",
            procedure="Both initiator roles. POST /.well-known/edhoc with Content-Format 65, Changed 64. "
                      "After M4, check both session receipts before processing PUT /provisioned "
                      "and verify a protected 2.04, then 100 ms quiet. Native 8-byte nonempty tokens.",
            obligation="Sequential profile. The fixture requires explicit Content-Format using the "
                       "assigned values. Distinct IDs only. No active collision or reuse test.",
            expected="Both handshake receipts agree on profile, credentials and reciprocal identifiers. "
                     "No application credit without authenticated code, format and exact full bodies.",
            oracle="Direct UDP observer, C bare-message receipts and transient export into aiocoap, "
                   "Go peer receipts, clean exits and independent request and response body checks.",
            limits="C libedhoc plus aiocoap; Go Aquilliam plus fixture CoAP mapping. No plgd, libcoap "
                   "or native integrated transport credit. Redacted replay cannot decrypt, prove "
                   "identities from scratch or replace a separately pinned digest. The timestamps "
                    "are observer-local. The Go request may already be queued. No timing grade.",
            rfc=["9528#section-3.3.3","9528#section-5.3.3","9528#section-5.4.3",
                 "9528#section-5.5.3","9528#section-10.9","9528#appendix-A.1",
                 "9528#appendix-A.2","9528#appendix-A.2.1",
                 "8613#section-8.1","8613#section-8.2","8613#section-8.3","8613#section-8.4",
                 "9668#section-4.1","9668#section-5"])
DEPS=dict(aiocoap="0.4.16",cryptography="49.0.0",cbor2="5.8.0",psutil="7.2.2")


def expected(suite,diagnostic):
    from observe_peer import PACKAGE_SHA256
    inputs=h.metadata(suite,diagnostic)
    inputs.update(schema="libedhoc-aquilliam-udp/1",policy=POLICY,deps=DEPS,aiocoap=PACKAGE_SHA256)
    inputs["sources"].update({path.name:p.source_hash(path) for path in
                              (Path(__file__),b.HERE/"observe_peer.py")})
    return inputs


def pin(go,c,suite,diagnostic):
    import aiocoap,cbor2,cryptography,psutil
    import observe_peer
    h.pin(go,c,suite,diagnostic)
    if not diagnostic:
        require(Path(__file__).resolve().parent==b.HERE and
                b.git(h.ROOT,"ls-files","--error-unmatch","cross-library/benchmark/"+Path(__file__).name),
                "private or untracked UDP driver")
    for module in (aiocoap,cbor2,cryptography,psutil):
        key=module.__name__
        require(metadata.version(key)==DEPS[key] and Path(module.__file__).samefile(
            metadata.distribution(key).locate_file(key+"/__init__.py")),"wrong package")
    require(observe_peer.identity()["package_sha256"]==observe_peer.PACKAGE_SHA256,"wrong oracle")
    return expected(suite,diagnostic)


def context(receipt):
    # Follow tools/interop/edhoc_udp.py VolatileContext. That module depends on
    # blake3 via its Coaptic-specific principal check. Neither peer here uses it.
    from aiocoap import oscore
    class Volatile(oscore.CanProtect,oscore.CanUnprotect,oscore.SecurityContextUtils):
        def post_seqnoincrease(self):
            pass
    obj=Volatile()
    obj.alg_aead=oscore.algorithms["AES-CCM-16-64-128"]
    obj.hashfun=oscore.hashfunctions["sha256"]
    obj.sender_id=p.canonical(receipt["sender_id"],1)
    obj.recipient_id=p.canonical(receipt["recipient_id"],1)
    obj.id_context=None
    obj.sender_sequence_number=0
    obj.echo_recovery=None
    obj.recipient_replay_window=oscore.ReplayWindow(64,lambda:None)
    obj.recipient_replay_window.initialize_empty()
    obj.derive_keys(p.canonical(receipt["master_salt"],8),p.canonical(receipt["master_secret"],16))
    return obj


def plain(n):
    import aiocoap as a
    require(n in (5,6),"application stage")
    msg=a.Message(code=a.PUT if n==5 else a.CHANGED,payload=p.REQUEST if n==5 else p.RESPONSE)
    if n==5:
        msg.opt.uri_path=("provisioned",)
    msg.opt.content_format=42
    return msg


def receipt(role):
    return dict(code=68 if role==0 else 3,content_format=42,
                body_sha256=p.digest(p.RESPONSE if role==0 else p.REQUEST),
                operation="response" if role==0 else "handled",count=1)


def protect(ctx,n,binding):
    msg=plain(n)
    result,link=ctx.protect(msg,binding)
    require(result.opt.oscore is not None and [int(o.number) for o in result.opt.option_list()]==[9],
            "wrong protected options")
    return result,link


def unprotect(ctx,wire,n,binding):
    import aiocoap
    from aiocoap.message import Direction
    msg=aiocoap.Message.decode(wire)
    msg.direction=Direction.INCOMING
    try:
        data,link=ctx.unprotect(msg,binding)
    except Exception:
        raise ValueError("authentication failed") from None
    want=plain(n)
    require(data.code==want.code and data.opt.encode()==want.opt.encode()
            and data.payload==want.payload,"wrong authenticated application result")
    return link


def envelope(n,mid,token):
    return dict(message=n,mid=mid,token_sha256=token,code=2 if n%2 else 68,
                mtype=0 if n%2 else 2,options_and_prefix=p.OPTIONS[n-1].hex(),
                size=12+len(p.OPTIONS[n-1])+p.LENGTHS[n-1])


def parse(data,n):
    require(1<=n<=6 and len(data)>=12,"short datagram")
    info=envelope(n,int.from_bytes(data[2:4],"big"),p.digest(data[4:12]))
    prefix=p.OPTIONS[n-1]
    require(len(data)==info["size"] and data[:2]==(b"\x48\x02" if n%2 else b"\x68\x44")
            and data[12:].startswith(prefix),"wrong CoAP profile")
    body=data[12+len(prefix):]
    if n<=4:
        p.inspect(body,n,[])
    return info,body


def identity(port,proc,target):
    import psutil
    worker=psutil.Process(proc.pid)
    require(proc.returncode is None and worker.is_running() and worker.ppid()==os.getpid(),
            "not the launched Go child")
    sockets=worker.net_connections(kind="udp4")
    require(len(sockets)==1 and (sockets[0].laddr.ip,sockets[0].laddr.port)==(HOST,port)
            and b.digest(Path(worker.exe()))==target and worker.is_running()
            and proc.returncode is None,"wrong native endpoint owner")
    return dict(pid=proc.pid,image=target,port=port)


def grade(row,initiator,seen):
    order=h.peer_order(initiator)
    require(set(row)=={"initiator","ports","owner","start","ready","events","handshake",
                       "quiet","drained","end","go","c","apps","exits","status"} and
            row["initiator"]==initiator and len(row["events"])==6,"direction or evidence")
    ports=row["ports"]
    require(set(ports)=={GO,C} and len(set(ports.values()))==2 and
            all(type(v) is int and 0<v<65536 for v in ports.values()),"UDP ports")
    pid=row["owner"]["pid"]
    require(type(pid) is int and 0<pid<2**32,"PID")
    same(row["owner"],dict(pid=pid,port=ports[GO],image=h.BUILD["go_binary"]),"role binding")
    stamp(row["start"],row["ready"],row["handshake"],row["quiet"],row["drained"],row["end"])
    require(row["end"]-row["start"]<=h.BUDGET and row["drained"]-row["quiet"]>=QUIET,"trial budget")
    mids=set()
    tokens=set()
    last=row["ready"]
    for n,event in enumerate(row["events"],1):
        if n==5:
            stamp(last,row["handshake"])
            last=row["handshake"]
        stamp(last,event["start"],event["finish"],row["quiet"])
        last=event["finish"]
        wire=event["wire"]
        mid,token=wire["mid"],wire["token_sha256"]
        require(type(mid) is int and 0<=mid<=65535 and h.nonempty_digest(token),"wire identity")
        if n%2:
            # The narrow fixtures choose different MID sequences. Neither
            # rule applies to unrelated, conforming CoAP implementations.
            if initiator==C:
                require(mid==100+n,"wrong C wrapper MID")
            elif n>1:
                require(mid==(request[0]+1)%65536,"wrong Go fixture MID")
            require(mid not in mids and token not in tokens and token not in seen,"reused request identity")
            seen.add(token)
            mids.add(mid)
            tokens.add(token)
            request=(mid,token)
        else:
            require((mid,token)==request,"ACK identity")
        sha=event["datagram_sha256"]
        bare=event["payload_sha256"]
        require(h.nonempty_digest(sha) and h.nonempty_digest(bare) and sha!=bare and sha not in seen
                and bare not in seen,"duplicated or empty digest")
        seen.update((sha,bare))
        same(event,dict(wire=envelope(n,mid,token),src=ports[order[(n-1)%2]],dst=ports[order[n%2]],
                        datagram_sha256=sha,payload_sha256=bare,start=event["start"],finish=event["finish"]),
             "changed packet profile")
    same(row["c"],h.c_session(order.index(C)),"C session")
    same(row["go"],p.session(GO,order.index(GO)),"Go session")
    apps={peer:receipt(role) for role,peer in enumerate(order)}
    apps[GO].update(mid=request[0],token_sha256=request[1])
    same(row["apps"],apps,"application work")
    same(row["exits"],{C:0,GO:0},"unclean peers")
    return "PASS"


def verify(doc,suite,*,diagnostic=False):
    same({k:v for k,v in doc.items() if k!="rows"},expected(suite,diagnostic),"UDP inputs")
    previous=1
    seen=set()
    for row,initiator in zip(doc["rows"],(GO,C),strict=True):
        stamp(previous,row["start"],row["end"])
        previous=row["end"]
        require(row["status"]==grade(row,initiator,seen),"unexpected result")
    return [row["status"] for row in doc["rows"]]


async def exchange(go,c,sock,row):
    import aiocoap as a
    order=h.peer_order(row["initiator"])
    ci=order.index(C)
    gi=order.index(GO)
    if ci==1:
        same(await p.receive(c),{"ready":True},"C startup")
    startup=await p.receive(go)
    addr=STARTUP.fullmatch(startup["local"])
    require(addr and 0<int(addr[1])<=65535,"invalid native port")
    target=(HOST,int(addr[1]))
    same(startup,dict(ready=True,local=f"{HOST}:{target[1]}"),"Go startup")
    ports={GO:target[1],C:sock.getsockname()[1]}
    require(ports[C]!=ports[GO],"socket collision")
    row.update(ports=ports,owner=identity(ports[GO],go,h.BUILD["go_binary"]),ready=clock())
    ctx=link=None
    for n in range(1,7):
        if n==5:
            raw=await p.receive(c)
            row["c"],_=h.c_receipt(raw,ci)
            ctx=context(raw)
            del raw
            code,error=await h.finish(c)
            require(code==0 and not error,"C exit")
            row["exits"][C]=code
            row["go"],_=p.observe_session(await p.receive(go),GO,gi,True)
            row["handshake"]=clock()
        start=clock()
        source,destination=order[(n-1)%2],order[n%2]
        require(sock.getsockname()==(HOST,ports[C]),"changed observer binding")
        if source==C:
            if n%2:
                mid=100+n
                token=secrets.token_bytes(8)
            if n<=4:
                msg=h.frame(await p.receive(c),n)
                packet=a.Message(code=a.POST if n%2 else a.CHANGED,
                                 payload=(b"\xf5" if n==1 else b"\x01" if n==3 else b"")+msg)
                if n%2:
                    packet.opt.uri_path=(".well-known","edhoc")
                packet.opt.content_format=65 if n%2 else 64
            else:
                packet,link=protect(ctx,n,link)
            packet.mid,packet.token,packet.mtype=mid,token,a.CON if n%2 else a.ACK
            data=packet.encode()
            info,bare=parse(data,n)
            if n<=4:
                require(bare==msg,"changed C handshake message")
            require(sock.sendto(data,target)==len(data),"short UDP send")
        else:
            data,remote=await asyncio.get_running_loop().sock_recvfrom(sock,1281)
            require(remote==target,"unexpected UDP endpoint")
            info,bare=parse(data,n)
            if n%2:
                mid,token=info["mid"],data[4:12]
            else:
                require(info["mid"]==mid and data[4:12]==token,"mismatched ACK")
            if n<=4:
                await p.send(c,bare.hex().encode())
            else:
                link=unprotect(ctx,data,n,link)
                row["apps"][C]=receipt(ci)
        row["events"].append(dict(wire=info,src=ports[source],dst=ports[destination],
            datagram_sha256=p.digest(data),payload_sha256=p.digest(bare),start=start,finish=clock()))
    native=await p.receive(go)
    same(native,p.application(GO,gi,mid,token.hex()),"Go application receipt")
    row["apps"][GO]=dict(receipt(gi),mid=native["mid"],
                         token_sha256=p.digest(p.canonical(native["token"],8)))
    code,error=await h.finish(go)
    require(code==0 and not error,"Go exit")
    row["exits"][GO]=code
    row["quiet"]=clock()
    until=row["quiet"]+QUIET
    while (remaining:=until-clock())>0:
        await asyncio.sleep(remaining/1e9)
    try:
        sock.recvfrom(1281)
    except BlockingIOError:
        row["drained"]=clock()
        return
    raise ValueError("extra UDP packet")


STARTUP=re.compile(r"127\.0\.0\.1:([1-9][0-9]{0,4})")


async def trial(go,c,initiator):
    row=dict(start=clock(),initiator=initiator,events=[],apps={},exits={},status=None)
    procs={}
    order=h.peer_order(initiator)
    try:
        async with asyncio.timeout(h.BUDGET/1e9):
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
                sock.bind((HOST,0))
                sock.setblocking(False)
                port=sock.getsockname()[1]
                procs[C]=await h.launch(c,p.ROLES[order.index(C)])
                procs[GO]=await h.launch(go,p.ROLES[order.index(GO)],[HOST+":0",f"{HOST}:{port}"])
                await exchange(procs[GO],procs[C],sock,row)
    finally:
        await h.stop(procs)
    row["end"]=clock()
    row["status"]=grade(row,initiator,set())
    return row


async def run(go,c,record):
    rows=[]
    for case in (GO,C):
        row=await trial(go,c,case)
        # Only grade-checked redacted projections may enter the failure ledger.
        if record is not None:
            record(row)
        rows.append(row)
    return rows


def acquire(go,c,suite,*,diagnostic=False,record=None):
    go,c=Path(go).resolve(strict=True),Path(c).resolve(strict=True)
    inputs=pin(go,c,suite,diagnostic)
    doc=dict(**inputs,rows=asyncio.run(run(go,c,record)))
    same(pin(go,c,suite,diagnostic),inputs,"changed UDP inputs")
    verify(doc,suite,diagnostic=diagnostic)
    return doc
