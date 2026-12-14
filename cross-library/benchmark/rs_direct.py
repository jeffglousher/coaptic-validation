"""Optional coap-rs endpoint versus the Coaptic and aiocoap sequential mapping fixtures."""
import argparse
import asyncio
from datetime import datetime,timezone
from hashlib import sha256
import json
import logging
from pathlib import Path
from time import perf_counter_ns as now
from types import SimpleNamespace

import edhoc_aiocoap as mapping
import rs_pair_build as build
from rs_pair_build import rs,b,p,require
from rs_handshake import live

R,A,P=rs.R,"coaptic","aiocoap"
HOST=b.LOOPBACK
NS=10**9
BUILD="04099f945e54036b9f8b21cb7b4b25da22867143dda9db053becd018ebfe2bb6"
ORDER=[[R,A],[A,R],[R,P],[P,R]]
POLICY=dict(case="S-EDHOC-OPTIONAL-RS",parent="S-EDHOC",order=[ORDER[i] for i in (0,1,3)],
    repeat="Check both Rust roles again. Wait up to one second for the Coaptic completion "
           "record before stop. Revisit the unobserved Python client only. A unique wildcard "
           "sender port owned by Python can match only a packet from IPv4 loopback. Keep "
           "all original rows. No repeat of the Python server setup.",
    rfc=["9528#appendix-A.2","9528#appendix-A.2.1","9528#section-3.3.3","9528#section-10.9",
         "9668#section-2","7252#section-5.3.2"],
    obligation="Optional EDHOC and router features on coap 0.29.0. Direct native CoAP mapping only.",
    profile="Method 3, suite 2, message 4, preconfigured public synthetic P-256 CCS by KID. "
            "Fresh native children and Python contexts, ephemeral keys and compact IDs. No combined operation.",
    procedure="One fresh pair per direction. Forward unmodified loopback UDP between the two "
              "named sockets through one observer. Stop at the fourth handshake datagram or "
              "first non-handshake traffic. No protected application forwarding. Retain only "
              "header metadata, correlation digests, profile flags and public completion checks.",
    expected="CON POST /.well-known/edhoc, Content-Format 65, then piggybacked Changed with "
             "Content-Format 64. Require matched MIDs and tokens twice. Verify message shapes "
             "and compact noncolliding IDs. Record any missing mapping option even if accepted. "
             "Require both endpoint session receipts and clean stop for a paired completion.",
    grades="Grade FAIL only for a verified format mismatch on a named message with valid framing "
           "and matched origin. Keep that failure even with completed sessions. Grade PARTIAL "
           "for bounded incomplete receipts or clean mapping with shared implementation ancestry. "
           "Report setup faults as BLOCKED. Preserve incomplete attempts.",
    oracle="rs_direct_view.grade",budget_ns=6*NS,setup_ns=4*NS,packet_limit=10,
    limits="Selected explicit formats. No general RFC violation inferred. The endpoints share "
           "Lakers ancestry. coap-rs reports master material digests, Coaptic reports derived "
           "context fields and aiocoap exposes no session receipt here. No direct comparison "
           "of exported bytes, independent crypto, application, persistence or CPU claim. "
           "Never promote the original non-EDHOC coap-rs executable. Best grade PARTIAL.")


def sources():
    return {n:p.source_hash(b.HERE/n) for n in ("rs_direct.py","rs_pair_build.py",
            *rs.SOURCES,*mapping.source_digests())}


def inputs(stage):
    suite=b.git(rs.h.ROOT,"rev-parse","HEAD")
    pin=rs.pin(stage/"rust-edhoc-dev",suite,False)
    env=mapping.identity(SimpleNamespace(core=b.SUITE.parent/"coaptic",
        coaptic=stage/"edhoc-candidate/edhoc_udp_peer.exe",diagnostic=False,build_log=None))
    # The old UDP executable is a control for the Python environment only.
    root=stage/"edhoc-rs-1"
    require(b.digest(root/"build.json")==BUILD,"different Coaptic receipt")
    receipt=b.load(root/"build.json")
    require(receipt["core"]==build.CORE and receipt["image"]==b.digest(root/"edhoc_udp_peer.exe")
            and receipt["log"]==b.digest(root/"build.log") and receipt["args"]==build.ARGS,
            "different Coaptic build")
    return dict(suite=suite,host=pin["host"],versions=env["versions"],python=env["runtime"],
                lakers=mapping.LIBRARY,aiocoap=mapping.observe_peer.PACKAGE_SHA256,
                sources=sources(),rust=pin["build"][R],coaptic=receipt,policy=POLICY)


def observed(raw,name,at):
    info=mapping.packet(raw,name,at)
    body=raw[-info["payload"]:] if info["payload"] else b""
    # Both one-byte integer ranges are permitted. Only the compact IDs
    # remain in local memory to cross-check the two public role reports.
    number=None
    compact=None
    for i,n in enumerate(p.LENGTHS[:4]):
        prefix=int(i in (0,2))
        if len(body)!=n+prefix or not body[prefix:].startswith(p.PREFIX[i]):
            continue
        if i==0 and body[:1]!=b"\xf5":
            continue
        if prefix:
            compact=live.compact((body[-1:] if i==0 else body[:1]).hex())
        number=i+1
    info.pop("method3_suite2")
    info.pop("cid_collision")
    return dict(info,number=number),compact


async def launch(exe,role,implementation,port,children,row):
    args=(str(port),) if implementation==R else (HOST+":0",HOST+":"+str(port))
    proc=children[implementation]=await live.h.launch(exe,role,args)
    ready=await p.receive(proc)
    host,raw=ready["local"].rsplit(":",1)
    require(host==HOST and 0<int(raw)<=65535 and int(raw)!=port and ready["ready"] is True,"bad address")
    row["owners"][implementation]=live.owner(proc,exe,role,args,int(raw))
    return host,int(raw)


def python_udp(address, listener):
    # The source was observed as IPv4 loopback. Windows can report a
    # wildcard for the local side of the client's connected UDP socket.
    import psutil
    import ipaddress
    ip,port=address
    require(ip==HOST and port!=listener,"different local origin")
    sockets=[m for m in psutil.Process().net_connections(kind="udp") if m.laddr.port==port]
    require(len(sockets)==1,"ambiguous Python UDP port")
    s=sockets[0]
    addr=ipaddress.ip_address(s.laddr.ip)
    if addr.version==6 and addr.ipv4_mapped is not None:
        addr=addr.ipv4_mapped
    require(str(addr)==HOST or addr.is_unspecified,"nonlocal Python transport")
    if s.raddr:
        require(s.raddr.port==listener and ipaddress.ip_address(s.raddr.ip).is_loopback,
                "different connected UDP peer")
    return "wildcard" if addr.is_unspecified else "loopback"


async def transport(row,sock,addresses):
    client,server=row["pair"]
    identifiers={}
    loop=asyncio.get_running_loop()
    start=row["ready"]=now()
    while len(row["packets"])<POLICY["packet_limit"]:
        elapsed=now()-start
        if elapsed>=POLICY["budget_ns"]:
            break
        try:
            raw,addr=await asyncio.wait_for(loop.sock_recvfrom(sock,2049),(POLICY["budget_ns"]-elapsed)/NS)
        except TimeoutError:
            continue
        at=now()-start
        require(addr[0]==HOST and addr!=sock.getsockname() and len(raw)<=2048
                and at<=POLICY["budget_ns"],"unexpected datagram")
        if client==P and not addresses.get(P):
            require(addr!=addresses[server],"wrong first speaker")
            addresses[P]=addr
        require(addr in addresses.values(),"unregistered endpoint")
        if P in addresses:
            mode=python_udp(addresses[P],sock.getsockname()[1])
            require(row.setdefault("binding",mode)==mode,"changed UDP binding")
            row["python_socket"]=True
        name=client if addr==addresses[client] else server
        target=addresses[server if name==client else client]
        event,cid=observed(raw,name,at)
        if 9 in event["options"]:
            row["boundary"]="application"
            break
        row["packets"].append(event)
        n=event["number"]
        if cid is not None:
            require(identifiers.setdefault(n,cid)==cid,"changed identifier")
        require(target!=addr and sock.sendto(raw,target)==len(raw),"incomplete relay")
        if n==4 or n is None or event["code"]>=128:
            row["boundary"]="four" if n==4 else "other"
            break
    row["elapsed"]=now()-start
    if set(identifiers)=={1,3}:
        row["distinct"]=identifiers[1]!=identifiers[3]
    return identifiers


async def consume(row,children,ids):
    first=b""
    if A in children and row["boundary"]=="four":
        # Read the local test receipt before the stop command can win
        # the next poll. No application datagram is forwarded.
        first=await asyncio.wait_for(children[A].stdout.readline(),1)
        require(first.endswith(b"\n") and len(first)<=4096,"missing completion")
        row["completion_before_stop"]=json.loads(first).get("complete") is True
    for name,child in children.items():
        if name==A and child.returncode is None:
            await p.send(child,b"stop")
        if name==R and row["pair"][1]==R and child.returncode is None:
            await p.send(child,b"STOP")
    for name,child in children.items():
        output,error=await child.communicate()
        if name==A:
            output=first+output
        require(len(output)<=8192 and len(error)<=1024,"fixture output budget")
        row["exits"][name]=dict(code=child.returncode,diagnostic=bool(error))
        for line in output.splitlines():
            item=json.loads(line)
            if item.get("complete") is True and "stats" not in item:
                require(name not in row["sessions"] and set(ids)=={1,3},"unbound receipt")
                tx,rx=(3,1) if row["pair"][0]==name else (1,3)
                require(item["method"]==3 and item["suite"]==2 and item["message4"] is True
                        and item["sender_id"]==ids[tx] and item["recipient_id"]==ids[rx],"different role")
                if name==R:
                    live.rust_session(item,dict(initiator=row["pair"][0],ci=ids[1],cr=ids[3]))
                else:
                    require(all(len(bytes.fromhex(item[field]))==size for field,size in
                                (("sender_key",16),("recipient_key",16),("common_iv",13))),
                            "wrong context shape")
                row["sessions"].append(name)
            elif item.get("stats") is True and name==A:
                require(item==dict(stats=True,complete=A in row["sessions"],handled_count=0,response_count=0),
                        "unexpected application traffic")
                row["app_idle"]=True
            elif item.get("stopped") is True and name==R:
                require(item["sessions"] in (0,1) and item["pending"] in (0,1),"invalid hook counts")
                row["hook"]=[item["sessions"],item["pending"]]
            else:
                raise ValueError("unexpected fixture record")


async def attempt(pair,stage):
    import aiocoap
    row=dict(pair=pair,owners={},packets=[],sessions=[],exits={},distinct=None,app_idle=False,
             python_socket=False,hook=None,boundary="deadline",start=now(),issue=None)
    children={}
    addresses={}
    context=future=None
    phase="setup"
    with b.datagram_socket() as sock:
        sock.setblocking(False)
        port=sock.getsockname()[1]
        try:
            async with asyncio.timeout(POLICY["setup_ns"]/NS):
                for role,name in (("responder",pair[1]),("initiator",pair[0])):
                    if name==P:
                        if role=="responder":
                            context,addresses[P]=await mapping.python_server([])
                        else:
                            context=await aiocoap.Context.create_client_context(transports=["oscore","simple6"])
                            uri=f"coap://{HOST}:{port}/"
                            context.client_credentials[uri+"*"]=mapping.credentials(True)
                            message=aiocoap.Message(code=aiocoap.PUT,uri=uri+"provisioned",
                                                    content_format=42,payload=mapping.REQUEST)
                            future=context.request(message).response
                    else:
                        exe=(stage/("rust-edhoc-dev/rs-edhoc-locked.exe" if name==R else
                                    "edhoc-rs-1/edhoc_udp_peer.exe")).resolve(strict=True)
                        addresses[name]=await launch(exe,role,name,port,children,row)
            phase="relay"
            ids=await transport(row,sock,addresses)
            phase="receipt"
            async with asyncio.timeout(3):
                await consume(row,children,ids)
        except Exception as exc:
            row["issue"]=phase+"/"+type(exc).__name__
        finally:
            await live.h.stop(children)
            if future is not None:
                if future.done() and not future.cancelled():
                    future.exception()
                else:
                    future.cancel()
            if context is not None:
                try:
                    await asyncio.wait_for(context.shutdown(),3)
                except Exception as exc:
                    row["issue"]=row["issue"] or "shutdown/"+type(exc).__name__
            row["end"]=now()
    return row


async def capture(stage,out):
    require(not out.exists() and not out.is_relative_to(b.SUITE.parent),"new private receipt")
    logging.disable(logging.CRITICAL)
    data=dict(inputs=inputs(stage),started=datetime.now(timezone.utc).isoformat(),rows=[])
    for pair in POLICY["order"]:
        row=await attempt(pair,stage)
        data["rows"].append(row)
        print(pair,row["boundary"],row["issue"],row["sessions"],
              [(e["number"],e["code"],e["format"]) for e in row["packets"]],flush=True)
    data["finished"]=datetime.now(timezone.utc).isoformat()
    require(data["inputs"]==inputs(stage),"changed environment")
    body=rs.encode(data)
    require(len(body)<=96*1024,"record size")
    with out.open("xb") as f:
        f.write(body)
    print(sha256(body).hexdigest(),len(body))


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage",type=Path)
    parser.add_argument("output",type=Path)
    args=parser.parse_args()
    asyncio.run(capture(args.stage.resolve(),args.output.resolve()))
