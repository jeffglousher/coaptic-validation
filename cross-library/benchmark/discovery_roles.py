"""Pinned native discovery GETs and unicast href controls. IPv4 loopback only."""
import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import select
import subprocess
import sys
from time import perf_counter_ns as clock

import benchmark as b
import discovery
import go_block_loss as original
import query_build
from replay import require
import wire

STACKS=("coaptic","libcoap","go-coap","coap-rs","aiocoap")
DIRECTORY=".well-known/core"
FILTERS=("href=/nested/test","href=/nested*","href=/nested")
EXPECTED=(b"</nested/test>",b"</nested/test>",b"")
NATIVE="coaptic-discovery.exe"
BUILD=dict(core="d8ed1d9a53f07e30c8ec862e2e281a8fe5a497d2",
           suite="19239964240b680d0f2aacb4bf534a91d4a17179",
           binary="0950cba237a90b22705dbf0e60a4b53cd3eeaf8d0d53b575ee701edbef99a71f",
           log="381c9954fd8942c6dccf134b41ebf158fc78e11feae8108f49efaa3a94454766",
           lock="d2b89d22fe04192d5a08c6cc0e518c822fe172a522defb03dc31d3408c1bdbe6",
           compiler="rustc 1.99.1 (58cf8f9c3 2026-10-13) x86_64-pc-windows-msvc",
           command="cargo build --locked --offline --message-format=json-render-diagnostics "
                   "-p coaptic-udp --example coaptic-discovery",
           profile="dev opt-level 0, std + oscore, defaults off, Constrained, Blockwise off")
DRIVER="4b8c3912806b3c1591ba3cb403bff77ad309c3fe5756f87c20b7a6f8f0174262"
POLICY=dict(
    rfc=["6690#section-2","6690#section-4","6690#section-4.1","7252#section-5.3.1",
         "7252#section-5.8.1","7252#section-5.10.1","7252#section-5.10.3","7252#section-5.10.4","7959#section-2.4","7959#section-4"],
    obligation="Compact unicast GET fixture. Filtering is optional. A server without it must "
               "ignore the unicast query and return the complete resource.",
    profile="Unprotected IPv4 UDP on Windows loopback, ephemeral ports. Fresh native processes "
            "per pair. The five reference controls each reuse one server and one socket.",
    procedure="Two-socket observer relays one GET /.well-known/core across all 20 distinct pairs. "
              "Five observer clients issue baseline, exact href, prefix, near miss and repeat baseline. "
              "The separate Coaptic discovery client also sends all three filtered GETs to each peer.",
    expected="Piggybacked 2.05 ACK, matching MID and token, complete application/link-format, "
             "identical bytes exposed at the client. Coherent filtered or ignored queries. "
             "Allow absent Content-Format only on an empty match set.",
    oracle="Independent compact directory parser, per-process UDP owners, both relay legs, exact "
           "client result and a search set derived from the server's own directory.",
    limits="No endpoint Link Format parser, default-port, multicast, protected or speed grade. "
           "Go and coap-rs use application directories. Only the Coaptic client is a new build. "
           "Its original CLI refused the discovery route before sending. Server revisions are unchanged.",
    seed="Reference IDs 0x4200 + 16*server + step, tokens 0x7100 + offset. Native MID and token policies.",
    budget="32 relay attempts, five sequences of five reference reads. No retries by the observer. "
           "30 seconds per trial and one MiB retained. Live socket timeouts only, "
           "2 s per server reply, 3 s for client send. Verify a final 50 ms quiet period. "
           "Process markers bind observations, not independent proof of OS ownership.")
PAIRS=tuple((a,b_) for a in STACKS for b_ in STACKS if a!=b_)
PLAN=[("reference",k,"") for k in STACKS]+[(a,k,"") for a,k in PAIRS]+[
    ("coaptic",k,q) for k in STACKS[1:] for q in FILTERS]


# The first release is immutable. Replay its recorded collector identity,
# while new campaigns always snapshot the actual source at acquisition.
FIRST_SUITE="00f549e4f681ca0a06bb74d4b1988ad652200d02"
FIRST_COLLECTOR="e8aeaecf7dbbea44067ab753be1ede4f78091dcc268717021b5c0e02ba9b1e40"
QUERY_BUILD="d1aedcabaa6e64533577c002e2a76660546184bd1e564404e8ac5ce87df4d79f"
QUERY_PLAN=[("reference",k,"") for k in STACKS]+[(a,k,q) for a,k in PAIRS for q in FILTERS]
QUERY_POLICY=dict(POLICY,
    procedure="Repeat the five reference sequences, then issue exact href, prefix and near miss "
              "queries from each native client to the other four servers through a two-socket relay.",
    limits="Unicast directory delivery only. Query options use three dedicated stock C, Go and Rust "
           "client adapters plus the earlier Coaptic discovery client and original Python CLI. "
           "No parser, multicast, default port, protection, timing or CPU conclusion. "
           "Go and coap-rs serve application directories.",
    budget="60 relay attempts, five sequences of five reference reads. No observer retries. "
           "30 seconds per trial, one MiB retained. Live socket timeouts only, 2 s per server reply, 3 s for client send. "
           "Check 50 ms final silence. Replay cannot independently establish OS ownership.")


def same(a,expected,reason):
    def encode(x):
        return json.dumps(x,sort_keys=True,separators=(",",":"),allow_nan=False)
    require(encode(a)==encode(expected),reason)


def metadata(base,suite,diagnostic=False):
    saved=original.expected(base)
    for key in ("policy","sources"):
        del saved[key]
    files=[Path(__file__),b.PEERS/"coaptic-udp/examples/coaptic-discovery.rs",
           b.PEERS/"coaptic-udp/Cargo.toml",b.SUITE/"Cargo.toml",b.SUITE/"Cargo.lock",
           *(b.HERE/(name+".py") for name in
             ("wire","benchmark","replay","discovery","go_block_loss","observe_peer"))]
    return dict(original_cli=dict(actor="coaptic",path=DIRECTORY,exit=2,
                                  diagnostic="unsupported fixture path .well-known/core",
                                  packets=0,quiet_ms=50,scope="adapter only"),
                schema="discovery-roles/1",suite=suite,diagnostic=diagnostic,policy=POLICY,
                driver=DRIVER,python="3.14.4",psutil="7.2.2",windows=26300,original=saved,
                client_build=BUILD,sources={p.relative_to(b.SUITE).as_posix():original.o.digest(p) for p in files})


def query_metadata(base,suite,diagnostic,preparation):
    frozen=(json.dumps(preparation,indent=2,sort_keys=True)+"\n").encode()
    require(sha256(frozen).hexdigest()==QUERY_BUILD,"query preparation changed")
    same(preparation["sources"],query_build.sources(),"different query adapters")
    doc=metadata(base,suite,diagnostic)
    doc.update(schema="discovery-queries/1",policy=QUERY_POLICY,query_build=preparation)
    return doc


def reference(server,step):
    offset=STACKS.index(server)*16+step
    option=b""
    if 1<=step<=3:
        value=FILTERS[step-1].encode()
        size=len(value)
        option=(bytes([64+size]) if size<13 else bytes([77,size-13]))+value
    return wire.request(DIRECTORY,mid=(0x4200+offset).to_bytes(2,"big"),
                        token=(0x7100+offset).to_bytes(2,"big"),extra_options=option)


def links(reply):
    discovery.check_discovery(reply)
    return sorted(reply.body.split(b","))


def classify(messages,baseline):
    modes=set()
    for msg,expected in zip(messages,EXPECTED,strict=True):
        wire.check(msg.code==69,"wrong discovery code")
        formats=[int.from_bytes(v,"big") for k,v in msg.options if k==12]
        wire.check(formats==[40] or (not msg.body and not formats),"wrong discovery format")
        if msg.body==expected:
            modes.add("filtered")
        else:
            wire.check(links(msg)==baseline,"different unfiltered directory")
            modes.add("ignored")
    wire.check(len(modes)==1,"inconsistent query behavior")
    return modes.pop()


def answer(request,raw):
    reply=wire.decode(raw)
    wire.check(reply.type==wire.ACK and reply.mid==request.mid and reply.token==request.token,
               "reply correlation")
    wire.check(reply.code==69,"discovery response code")
    b.single_block(reply)
    wire.check(all(k in (4,12,14,23,28) for k,_ in reply.options),
               "outside compact directory response profile")
    for key,value in reply.options:
        if key==28:
            wire.check(int.from_bytes(value,"big")==len(reply.body),"inconsistent representation size")
    if request.block2_fields:
        wire.check(reply.block2_fields is not None and
                   reply.block2_fields[2]<=request.block2_fields[2],"block preference ignored")
    if reply.block2_fields:
        wire.check(len(reply.body)<=16<<reply.block2_fields[2],"oversized discovery block")
    return reply


def emitted(raw,port,query):
    msg=wire.decode(raw)
    wire.check(msg.type==wire.CON and msg.code==1 and not msg.body,"expected CON GET")
    expected=[(11,b".well-known"),(11,b"core")]
    if query:
        expected.append((15,query.encode()))
    wire.check([(k,v) for k,v in msg.options if k in (11,15)]==expected,"wrong discovery URI")
    for k,v in msg.options:
        wire.check(k in (3,7,11,15,17,23,292),"unexpected request option")
        if k==3:
            wire.check(v==b.LOOPBACK.encode(),"host")
        if k in (7,17):
            wire.check(int.from_bytes(v,"big")== (port if k==7 else 40),"port or Accept")
    b.single_block(msg)
    return msg


def evidence(frame,direction,local,remote):
    raw=bytes.fromhex(frame["hex"])
    require(4<=len(raw)<=1472,"discovery frame length")
    same(frame,dict(direction=direction,hex=raw.hex(),local_port=local,peer_port=remote),
         "frame identity or endpoint mismatch")
    return raw


def trial_result(row,directory=None):
    """Grade one fully acquired trial. Evidence defects abort instead of becoming product losses."""
    src,dst,q=row["spec"]
    packets=row["packets"]
    port=row["server"]["port"]
    is_ref=src=="reference"
    require(len(packets)==(10 if is_ref else 4),"missing or extra packet")
    up=packets[0 if is_ref else 1]["local_port"]
    ports=[up,port]
    if not is_ref:
        down=packets[0]["local_port"]
        peer=row["client"]["port"]
        ports.extend((down,peer))
    require(all(type(v) is int and 0<v<=65535 for v in ports) and len(set(ports))==len(ports),
            "invalid port roster")
    try:
        if is_ref:
            replies=[]
            for step in range(5):
                tx=evidence(packets[step*2],"probe",up,port)
                require(tx==reference(dst,step),"different scheduled query")
                rx=evidence(packets[step*2+1],"response",up,port)
                replies.append(answer(wire.decode(tx),rx))
            baseline=links(replies[0])
            wire.check(links(replies[-1])==baseline,"unfiltered reuse failed")
            mode=classify(replies[1:-1],baseline)
            return dict(status="PASS",mode=mode,links=[v.decode("ascii") for v in baseline],
                        bytes=[len(m.body) for m in replies])
        tx=evidence(packets[0],"client-to-relay",down,peer)
        require(evidence(packets[1],"relay-to-server",up,port)==tx,"request changed in relay")
        rx=evidence(packets[2],"server-to-relay",up,port)
        require(evidence(packets[3],"relay-to-client",down,peer)==rx,"response changed in relay")
        reply=answer(emitted(tx,down,q),rx)
        wire.check(type(row["exit"]) is int and row["exit"]==0 and
                   row["result"]==("RESULT 69 "+reply.body.hex()).rstrip(),"client receipt differs")
        require(directory is not None,"missing directory control")
        if directory["status"]!="PASS":
            return dict(status="PARTIAL",reason="The reference directory control failed.")
        if q and directory["mode"]=="filtered":
            wire.check(reply.body==EXPECTED[FILTERS.index(q)],"wrong filtered delivery")
            fmt=[int.from_bytes(v,"big") for k,v in reply.options if k==12]
            wire.check(fmt==[40] or (not reply.body and not fmt),"wrong query format")
        else:
            wire.check([v.decode("ascii") for v in links(reply)]==directory["links"],"directory drift")
        return dict(status="PASS",mode=directory["mode"] if q else "full",bytes=len(reply.body))
    except wire.Mismatch as exc:
        return dict(status="FAIL",reason=str(exc))


def binding(role,marker):
    values=[role,marker["port"],marker["image"],marker["owner"],marker["at"]]
    return sha256(json.dumps(values,separators=(",",":")).encode()).hexdigest()


def verify(doc,suite,base,*,diagnostic=False):
    expected=metadata(base,suite,diagnostic)
    if suite==FIRST_SUITE and not diagnostic:
        expected["sources"]["benchmark/discovery_roles.py"]=FIRST_COLLECTOR
    clients=dict(expected["original"]["binaries"],coaptic=BUILD["binary"])
    return verify_campaign(doc,expected,PLAN,clients)


def verify_queries(doc,suite,base,*,diagnostic=False):
    expected=query_metadata(base,suite,diagnostic,doc["query_build"])
    clients=dict(expected["original"]["binaries"],coaptic=BUILD["binary"])
    clients.update(expected["query_build"]["images"])
    return verify_campaign(doc,expected,QUERY_PLAN,clients)


def verify_campaign(doc,expected,plan,clients):
    same({k:v for k,v in doc.items() if k not in ("rows","finished","cli_checks")},expected,
         "different discovery setup")
    require(datetime.fromisoformat(doc["finished"]).tzinfo==timezone.utc,"discovery date")
    require(set(doc["cli_checks"])=={"before","after"},"original adapter checks")
    for phase in ("before","after"):
        begin,end=doc["cli_checks"][phase]
        require(type(begin) is type(end) is int and 0<begin<=end-50_000_000,
                "short adapter guard")
    require(doc["cli_checks"]["before"][1]<doc["rows"][0]["start"] and
            doc["rows"][-1]["end"]<doc["cli_checks"]["after"][0],"adapter check chronology")
    owners=set()
    observations=set()
    directories={}
    previous=0
    for spec,row in zip(plan,doc["rows"],strict=True):
        source,target,query=spec
        same(row["spec"],spec,"wrong direction")
        keys={"spec","server","packets","start","end","verdict","marks","quiet","final_server","stderr_empty"}
        actors={"server":doc["original"]["binaries"][target]}
        if source!="reference":
            keys |= {"client","result","exit"}
            actors["client"]=clients[source]
            require(type(row["exit"]) is int and
                    re.fullmatch(r"RESULT [0-9]{1,3}(?: (?:[0-9a-f]{2}){1,1472})?",row["result"]),
                    "invalid receipt")
        require(set(row)==keys and type(row["start"]) is type(row["end"]) is int
                and previous<row["start"]<row["end"]<=row["start"]+30_000_000_000,"trial envelope")
        previous=row["end"]
        for role,image in actors.items():
            marker=row[role]
            require(set(marker)=={"port","image","owner","at","binding"} and marker["image"]==image
                    and re.fullmatch("[a-f0-9]{64}",marker["owner"]) and marker["owner"] not in owners
                    and marker["owner"]!="0"*64 and marker["binding"]==binding(role,marker)
                    and type(marker["at"]) is int and row["start"]<marker["at"]<row["end"],"owner")
            owners.add(marker["owner"])
        marks=row["marks"]
        require(len(marks)==len(row["packets"]) and all(type(t) is int for t in marks) and
                row["server"]["at"]<marks[0] and all(a<b_ for a,b_ in zip(marks,marks[1:])),
                "missing or disordered datagrams")
        if "client" in row:
            require(marks[0]<row["client"]["at"]<marks[1],"client owner observation")
        begin,end=row["quiet"]
        last=row["final_server"]
        require(row["stderr_empty"] is True and type(begin) is type(end) is type(last["at"]) is int
                and marks[-1]<begin<end<last["at"]<row["end"] and end-begin>=50_000_000,
                "missing final quiet period or diagnostic")
        same(last,dict(row["server"],at=last["at"],binding=binding("server",last)),
             "server did not retain ownership")
        # Multiple implementations use deterministic tokens. Detect full
        # copied socket traces instead of rejecting repeated request bytes.
        proof=json.dumps(row["packets"],sort_keys=True)
        require(proof not in observations,"reused socket trace")
        observations.add(proof)
        outcome=trial_result(row,directories.get(target))
        same(outcome,row["verdict"],"changed discovery result")
        if source=="reference":
            directories[target]=outcome
    return directories


def owner(pid,port,command,role):
    import psutil
    proc=psutil.Process(pid)
    exe=Path(proc.exe())
    require(proc.ppid()==os.getpid() and exe.samefile(command[0])
            and proc.cmdline()[1:]==list(map(str,command[1:])),"unexpected discovery process")
    sockets=proc.net_connections(kind="udp4")
    require(len(sockets)==1 and sockets[0].laddr.port==port and sockets[0].laddr.ip in
            ([b.LOOPBACK] if role=="server" else [b.LOOPBACK,"0.0.0.0"]),"unexpected binding")
    image=b.digest(exe)
    require(proc.is_running(),"peer exited")
    marker=dict(owner=sha256(f"{pid}/{proc.create_time()}".encode()).hexdigest(),
                image=image,port=port,at=clock())
    return dict(marker,binding=binding(role,marker))


class Trace(list):
    def __init__(self):
        super().__init__()
        self.marks=[]

    def append(self,item):
        self.marks.append(clock())
        super().append(item)


def quiet(sockets):
    start=clock()
    # Windows select returned after 41.94 ms in a 51 ms pilot. Re-arm on
    # early wakeups and check the monotonic deadline after every return.
    end=start
    for _ in range(16):
        remaining=50_000_000-(end-start)
        require(not select.select(sockets,[],[],max(0.002,remaining/1e9))[0],
                "unexpected follow-up datagram")
        end=clock()
        if end-start>=50_000_000:
            return [start,end]
    raise ValueError("quiet timer repeatedly woke early")


def collect(row,clients,servers):
    src,dst,q=row["spec"]
    trace=Trace()
    row.update(packets=trace,marks=trace.marks)
    obs=dict(datagrams=trace)
    with b.server(servers[dst],obs,include_pid=True) as (port,pid), b.datagram_socket() as up:
        addr=(b.LOOPBACK,port)
        row["server"]=owner(pid,port,servers[dst]+["benchmark-serve"],"server")
        if src=="reference":
            for i in range(5):
                b.send(up,obs,"probe",reference(dst,i),addr)
                _,source=b.receive(up,obs,2,"response")
                require(source==addr,"foreign response")
            row["quiet"]=quiet([up])
        else:
            with b.datagram_socket() as down:
                native_get(row,obs,up,down,addr,clients[src],q)
                row["quiet"]=quiet([up,down])
        row["final_server"]=owner(pid,port,servers[dst]+["benchmark-serve"],"server")
    require("server_stderr" not in obs,"unexpected server diagnostic")
    row["stderr_empty"]=True


def native_get(row,obs,up,down,addr,command,q):
    path=DIRECTORY+("?"+q if q else "")
    dest=down.getsockname()[1]
    with b.client(command,dest,path) as proc:
        tx,peer=b.receive(down,obs,3,"client-to-relay")
        require(peer[0]==b.LOOPBACK,"foreign client")
        argv=command+["benchmark-get",f"{b.LOOPBACK}:{dest}",path]
        row["client"]=owner(proc.pid,peer[1],argv,"client")
        b.send(up,obs,"relay-to-server",tx,addr)
        rx,source=b.receive(up,obs,2,"server-to-relay")
        require(source==addr,"foreign response")
        b.send(down,obs,"relay-to-client",rx,peer)
        stdout,stderr=proc.communicate(timeout=8)
        require(not stderr and len(stdout)<3200 and len(stdout.strip().splitlines())==1,
                "unexpected client output")
        row.update(result=stdout.strip(),exit=proc.returncode)


def inputs(stage,client,python,doc,phase,queries=None):
    import psutil
    require(b.digest(Path(sys.executable))==DRIVER and sys.version_info[:3]==(3,14,4)
            and sys.getwindowsversion().build==26300 and psutil.__version__=="7.2.2","wrong host")
    require(b.git(b.SUITE,"rev-parse","HEAD")==doc["suite"] and
            b.git(b.SUITE.parent/"coaptic","rev-parse","HEAD")==BUILD["core"] and
            b.git(b.SUITE.parent/"coaptic","status","--porcelain")=="" and
            (b.SUITE.parent/"coaptic-benchmark-source").samefile(b.SUITE.parent/"coaptic") and
            b.git(b.SUITE,"diff","--name-only",BUILD["suite"],"HEAD","--",
                      "Cargo.lock","Cargo.toml","peers/coaptic-udp")=="" and
            (doc["diagnostic"] or b.git(b.SUITE,"status","--porcelain")==""),"checkout changed")
    servers={k:[stage/(p+".exe")] for k,p in original.PROGRAMS.items()}
    servers["aiocoap"]=[python,"-I","-B",b.PEERS/"aiocoap_peer.py"]
    info=doc["original"]
    require({k:b.digest(v[0]) for k,v in servers.items()}==info["binaries"] and
            b.digest(servers["aiocoap"][-1])==info["adapter"],"old executable mismatch")
    home=Path(b.capture([python,"-I","-B","-c","import aiocoap; print(aiocoap.__file__)"])).parent
    files={p.relative_to(home).as_posix():original.o.digest(p) for p in sorted(home.rglob("*.py"))}
    require(sha256(json.dumps(files,sort_keys=True).encode()).hexdigest()==info["package_sha256"] and
            b.capture(servers["aiocoap"]+["version"])==info["versions"]["aiocoap"],"Python drift")
    with b.datagram_socket() as guard:
        rejected=subprocess.run(servers["coaptic"]+["benchmark-get",
              f"{b.LOOPBACK}:{guard.getsockname()[1]}",DIRECTORY],capture_output=True,timeout=3)
        require(rejected.returncode==2 and rejected.stdout==b"" and
                rejected.stderr.strip()==b"unsupported fixture path .well-known/core","old adapter changed")
        doc["cli_checks"][phase]=quiet([guard])
    log=client.with_name("build-1.log")
    require(b.digest(client)==BUILD["binary"] and b.digest(log)==BUILD["log"] and
            b.digest(b.SUITE/"Cargo.lock")==BUILD["lock"],"new client mismatch")
    artifacts=[]
    for line in log.read_text().splitlines():
        if line.startswith("{"):
            event=json.loads(line)
            if event.get("reason")=="compiler-artifact" and event["target"]["name"] in ("coaptic","coaptic-discovery"):
                artifacts.append([event["target"]["name"],event["features"],event["fresh"],event["profile"]["opt_level"]])
    same(artifacts,[["coaptic",["oscore","std"],False,"0"],["coaptic-discovery",[],False,"0"]],"cached build")
    clients=dict(servers,coaptic=[client])
    if queries:
        manifest=doc["query_build"]
        require(b.digest(queries/"prepared.json")==QUERY_BUILD,"preparation changed")
        same(query_build.sources(),manifest["sources"],"query source drift")
        same(query_build.images(queries),manifest["images"],"query binary drift")
        for name,digest in manifest["logs"].items():
            require(b.digest(queries/name)==digest,"query build log changed")
        clients.update({name:[queries/path] for name,path in query_build.IMAGES.items()})
        require(b.capture(clients["go-coap"]+["version"])=="3.6.0","wrong Go library")
    return clients,servers


def capture(stage,client,out,diagnostic,queries=None):
    base=original.load_archive()
    suite=b.git(b.SUITE,"rev-parse","HEAD")
    if queries:
        doc=query_metadata(base,suite,diagnostic,json.loads((queries/"prepared.json").read_bytes()))
        plan,check=QUERY_PLAN,verify_queries
    else:
        doc=metadata(base,suite,diagnostic)
        plan,check=PLAN,verify
    doc["cli_checks"]={}
    pending=out.with_suffix(".incomplete.json")
    require(not out.exists() and not pending.exists() and not out.is_relative_to(b.SUITE.parent),
            "choose new private output")
    commands=inputs(stage,client,Path(sys._base_executable),doc,"before",queries)
    doc["rows"]=[]
    directories={}
    try:
        for spec in plan:
            row=dict(spec=list(spec),start=clock(),packets=[])
            doc["rows"].append(row)
            collect(row,*commands)
            row["end"]=clock()
            row["verdict"]=trial_result(row,directories.get(spec[1]))
            if spec[0]=="reference":
                directories[spec[1]]=row["verdict"]
            print(*spec,row["verdict"]["status"],row["verdict"].get("mode"),flush=True)
        inputs(stage,client,Path(sys._base_executable),doc,"after",queries)
        doc["finished"]=datetime.now(timezone.utc).isoformat()
        check(doc,suite,base,diagnostic=diagnostic)
        data=(json.dumps(doc,indent=2,sort_keys=True)+"\n").encode()
        require(len(data)<=1024**2,"discovery evidence budget")
        with out.open("xb") as file:
            file.write(data)
        print(sha256(data).hexdigest())
    except Exception:
        with pending.open("x",encoding="utf8") as file:
            json.dump(doc,file)
        raise


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage",type=Path)
    parser.add_argument("client",type=Path)
    parser.add_argument("output",type=Path)
    parser.add_argument("--diagnostic",action="store_true")
    parser.add_argument("--queries",type=Path,help="Verified three-client query build stage")
    args=parser.parse_args()
    capture(args.stage.resolve(),args.client.resolve(),args.output.resolve(),args.diagnostic,args.queries and args.queries.resolve())
