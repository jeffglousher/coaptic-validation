"""Separate, untimed native-client OSCORE control. No benchmark samples.

Acquire with independently pinned native binaries. Keep a digest of the result
outside the proof. Replay checks the public transcript and recorded inner
observations. Re-authentication requires a fresh acquisition, as neither the
ephemeral context material nor decrypted Echo values are retained.
"""
from base64 import b64decode, b64encode
from contextlib import ExitStack
from hashlib import sha256
from importlib import metadata, util
import json
from pathlib import Path
import re
import secrets
import select
import socket
import subprocess
import sys
import tempfile
import time

import benchmark as b
from replay import require

ROOT = b.SUITE.parent
TOOLS = ROOT / "tools/benchmark"
sys.path.insert(0, str(TOOLS))
import native_diagnostic as native

ARMS = ("coaptic-async", "libcoap")
SIZES = (64, 4096)
OPS, WARMUP, RATE = 32, 4, 400
NS = 1_000_000_000
DRAIN = NS // 10
SHAPE = "separate-con"
LOOP = "127.0.0.1"
POLICY = dict(
    case="OSCORE-CON-WIRE",
    scope="Structural control only. Windows IPv4 loopback relay. No timing, CPU or memory eligibility.",
    rfc=["7252#section-4.2","7252#section-5.2.2","7959#section-2.4",
         "8613#section-8.2","8613#section-8.4","8613#appendix-B.1.2"],
    profile="One native CON client, spin, NSTART=1. OSCORE AES-CCM-16-64-128, HKDF SHA-256. "
            "GET /bench, bytes i modulo 251, Content-Format 42, ETag fixture. "
            "One 64-byte body or four 1024-byte blocks per read.",
    procedure="Fresh context per arm and size. Request PIVs start at zero and increment. "
              "Only the Echo challenge uses a response PIV (zero). One complete bootstrap read, one additional "
              "authenticated piggybacked Echo challenge and retry for stock libcoap only. "
              "Four unpaced warmups then 32 reads at 400/s. Native deadline 1000 ms. "
              "Each ordinary block requires CON request, matching empty ACK, matching protected "
              "CON response, matching empty ACK. 100 ms quiet before run and after client exit.",
    oracle="Passive aiocoap decrypts requests and responses using fresh ephemeral context material. "
           "Native client independently checks completed bodies. Replay checks exact relay bytes, "
           "per-sender MIDs, tokens, OSCORE options, inner receipts, body digests and native counts.",
    limits="No credentials or plaintext Echo retained. Offline replay cannot independently repeat "
           "authentication. Pin the complete proof externally. This control cannot establish the "
           "packet sequence of a separate performance run.")
SCHEMA = "secure-wire/2"
# Frozen Windows oracle profile, separate from the server and driver binaries.
PYTHON = "3.14.4"
LAUNCHER = "4b8c3912806b3c1591ba3cb403bff77ad309c3fe5756f87c20b7a6f8f0174262"
INTERPRETER = "7ca24f26d6e3f463419ee4f537ddd3acd312c38fe45e678cce08572f26a8bd1a"
DEPS = dict(aiocoap="0.4.16", cryptography="49.0.0", cbor2="5.8.0", psutil="7.2.2")


def same(a, b_, label):
    def canonical(v):
        return json.dumps(v, sort_keys=True, allow_nan=False, separators=(",", ":"))
    require(canonical(a) == canonical(b_), label)


def digest(raw):
    return sha256(raw).hexdigest()


def sources():
    paths = ("native_diagnostic.py", "udp_readiness.py", "native_profiles.py", "protected/context.py",
             "protected/load.py", "peers/libcoap/server.c",
             "native/servers/src/bin/bench-native-client.rs")
    paths = {name: TOOLS/name for name in paths}
    paths.update({p.name: p for p in (Path(__file__), b.HERE/"benchmark.py", b.HERE/"replay.py",
                                           b.HERE/"observe_peer.py")})
    return {name: digest(path.read_bytes().replace(b"\r\n", b"\n")) for name,path in paths.items()}


def runtime():
    from observe_peer import identity
    import aiocoap, cbor2, cryptography, psutil
    info = identity()
    for package in (aiocoap,cbor2,cryptography,psutil):
        name=package.__name__
        target=metadata.distribution(name).locate_file(name+"/__init__.py")
        require(Path(package.__file__).samefile(target),"shadowed oracle package")
    return dict(interpreter_sha256=native.digest(sys._base_executable),python=info["python"].split()[0], python_sha256=info["executable_sha256"],
                package_sha256=info["package_sha256"],
                versions={k: metadata.version(k) for k in ("aiocoap","cryptography","cbor2","psutil")})


def load_oracle():
    # Load exactly the suite's existing context and fixture oracle. Do not
    # depend on sys.path resolution of their generic module names.
    def load(name):
        spec = util.spec_from_file_location("_secure_wire_"+name, TOOLS/"protected"/(name+".py"))
        module = util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    previous = sys.modules.get("context")
    try:
        sys.modules["context"] = load("context")
        return load("load")
    finally:
        if previous is None:
            del sys.modules["context"]
        else:
            sys.modules["context"] = previous


def expectation(kind,size,ops=OPS,warmup=WARMUP):
    """Expected native client counts include the Echo request only in lifetime totals."""
    require(kind in ARMS and size in SIZES, "unexpected native profile")
    measured = native.matched_packets(kind, "oscore", SHAPE, size, ops, warmup,
                                      concurrency=1, message_type="con", profile="host-control")
    requests = (ops + warmup + 1) * ((size+1023)//1024)
    echo = int(kind == "libcoap")
    return dict(schema="coaptic-native-complete/1", bytes=size, requested_operations=ops,
                attempted=ops, completed=ops, failed=0, failure=None, unattempted=0,
                warmup=warmup, message_type="con", concurrency=1, peak_pending=1,
                scheduled_rate_ops_per_second=RATE, operation_deadline_ms=1000, policy="spin",
                cancelled_inflight=0, pacing_dropped_operations=0,
                security="oscore", bootstrap_echo_retries=echo, sent_datagrams=measured,
                received_datagrams=measured, total_sent_datagrams=2*requests+echo,
                minimum_planned_datagrams=requests, outbound_datagram_limit=60000)


def counters(report,kind,size,ops=OPS,warmup=WARMUP):
    expected = expectation(kind,size,ops,warmup)
    observed = {k:report[k] for k in expected}
    same(observed, expected, "native bootstrap, body or transport counters")
    return observed


def plans(kind,size):
    if kind == "libcoap":
        yield "echo", 0
    for phase, count in (("bootstrap",1),("warmup",WARMUP),("measured",OPS)):
        for _ in range(count):
            for block in range((size+1023)//1024):
                yield phase,block


def body(size, block):
    return bytes(i % 251 for i in range(block*1024, min(size, (block+1)*1024)))


def empty(mid):
    return b"\x60\x00"+mid


def outer(packet,request,challenge=False):
    # The native fixture uses exactly one OSCORE option (9) and no proxy
    # or Observe options. ACK is permitted only on the initial Echo reply.
    require(14 <= len(packet) <= 1472, "protected packet length")
    token_size = packet[0] & 15
    header = 0x60 if challenge and not request else 0x40
    require(1 <= token_size <= 8 and packet[0] == header + token_size and
            packet[1] == (2 if request else 68), "protected CON or Echo ACK")
    off = 4 + token_size
    require(off < len(packet) and 0x90 <= packet[off] <= 0x97, "missing or extra outer option")
    end = off + 1 + (packet[off] & 15)
    require(end+10 <= len(packet) and packet[end] == 255, "OSCORE option or tag")
    option = packet[off+1:end]
    flags = option[0] if option else 0
    piv = flags & 7
    require(piv <= 5 and (flags & 0xf0)==0, "OSCORE flags")
    if request:
        require(piv and flags==8+piv and len(option)==1+piv, "wrong sender ID or request PIV")
    elif option:
        require(piv and (len(option)==1+piv if flags==piv else
                         len(option)==2+piv and option[-1]==1), "unexpected response sender ID")
    require(piv <= 1 or option[1]!=0, "noncanonical partial IV")
    seq = int.from_bytes(option[1:1+piv],"big") if piv else None
    return packet[2:4],packet[4:off],seq,len(packet)-end-1


def as_block(option):
    if option is None:
        return None
    return [int(option.block_number), bool(option.more), int(option.size_exponent)]


class Observer:
    """Mirror authenticated fixture traffic in independent aiocoap contexts."""
    def __init__(self,credentials):
        self.oracle = load_oracle()
        self.requests = self.oracle.Context(credentials,server=True)
        self.responses = self.oracle.Context(credentials)
        self.binding = None

    def plain(self,raw,request):
        try:
            message = self.oracle.aiocoap.Message.decode(raw)
            message.direction = self.oracle.Direction.INCOMING
            if request:
                inner,self.binding = self.requests.unprotect(message)
            else:
                inner,_ = self.responses.unprotect(message,self.binding)
                self.binding = None
            return inner
        except Exception:
            raise ValueError("independent OSCORE authentication failed") from None

    def inspect(self,request,response,size,phase,block):
        get = self.plain(request,True)
        answer = self.plain(response,False)
        opts = [int(o.number) for o in get.opt.option_list()]
        require(int(get.code)==1 and get.opt.uri_path==("bench",) and not get.payload
                and opts==sorted(set(opts)) and set(opts)<={11,23,252}, "authenticated GET options")
        data = dict(get_block=as_block(get.opt.block2), echo=None, code=int(answer.code))
        if phase=="echo":
            require([int(o.number) for o in answer.opt.option_list()]==[252]
                    and not answer.payload and len(answer.opt.echo)==8
                    and get.opt.echo is None, "malformed Echo challenge")
            data["echo"] = digest(answer.opt.echo)
        else:
            if get.opt.echo is not None:
                require(len(get.opt.echo)==8,"unexpected Echo length")
                data["echo"] = digest(get.opt.echo)
            requested = (block,False,6) if block else None
            self.oracle.check_body(answer,block*1024,size,(b"fixture",),requested,fixture=True)
            data.update(block=as_block(answer.opt.block2), size2=answer.opt.size2,
                        etag=answer.opt.etags[0].hex(), format=int(answer.opt.content_format),
                        body_bytes=len(answer.payload), body_sha256=digest(answer.payload))
        return data


def inner(data,phase,block,size,echo):
    if phase=="echo":
        require(re.fullmatch("[0-9a-f]{64}",data["echo"]), "Echo commitment")
        same(data,dict(get_block=None,echo=data["echo"],code=129),"authenticated Echo")
        return data["echo"]
    payload=body(size,block)
    require(data["size2"] is None or type(data["size2"]) is int and data["size2"]==size,
            "unexpected Size2")
    expected=dict(get_block=[block,False,6] if block else None,echo=echo,code=69,
                  block=[block,block<3,6] if size==4096 else None,
                  size2=data["size2"],etag=b"fixture".hex(),format=42,
                  body_bytes=len(payload),body_sha256=digest(payload))
    same(data,expected,"authenticated GET, Echo, Block2 or response body")
    return None


def ordered(*points):
    require(all(type(x) is int and x>0 for x in points)
            and all(x<y for x,y in zip(points,points[1:])),"causal order")


def unpack(event,ports,sender,after):
    require(set(event)=={"src","dst","ingress","egress","received","sent","wire","forwarded_sha256"},
            "event fields")
    route = (ports["client"],ports["server"]) if sender=="client" else (ports["server"],ports["client"])
    same([event["src"],event["dst"]],route,"wrong relay route")
    same([event["ingress"],event["egress"]],[ports["relay"]]*2,"wrong relay socket")
    ordered(after,event["received"],event["sent"])
    raw=b64decode(event["wire"],validate=True)
    require(b64encode(raw).decode("ascii")==event["wire"] and 4<=len(raw)<=1472
            and digest(raw)==event["forwarded_sha256"],"changed relay bytes")
    return raw


def grade(row,kind,size):
    require(set(row)=={"server","size","ports","bindings","start","ready","run","measured",
                       "quiet_started","end","exit","events","report","observations","ledger","result"},
            "wire row fields")
    same([row["server"],row["size"],row["exit"]],[kind,size,0],"row profile or exit")
    ports=row["ports"]
    require(set(ports)=={"client","relay","server"} and len(set(ports.values()))==3 and
            all(type(p) is int and 1<=p<=65535 for p in ports.values()),"socket identity")
    require(set(row["bindings"])=={"server","client"} and
            row["bindings"]["client"]["pid"]!=row["bindings"]["server"]["pid"],"worker identity")
    for role,bind in row["bindings"].items():
        require(type(bind["pid"]) is int and 0<bind["pid"]<2**32,"invalid PID")
        same(bind,dict(pid=bind["pid"],port=ports[role],image=bind["image"]),"running endpoint")
    if kind=="libcoap":
        native.validate_c_handler(row["ledger"],kind,size,"oscore",SHAPE)
    else:
        same(row["ledger"],dict(schema="coaptic-native-server-resources/2",server_kind=kind,
                                 udp_scratch_bytes=2049),"wrong server ledger")
    same(row["report"],expectation(kind,size),"measured, warmup or Echo counters")
    ordered(row["start"],row["ready"],row["run"],row["measured"],row["quiet_started"],row["end"])
    require(row["run"]-row["ready"]>=DRAIN and row["end"]-row["quiet_started"]>=DRAIN,
            "truncated quiet period")
    plan=list(plans(kind,size))
    require(len(row["observations"])==len(plan) and
            len(row["events"])==4*len(plan)-2*int(kind=="libcoap"),"missing or extra datagrams")
    events=iter(row["events"])
    requests,responses,tokens=set(),set(),set()
    ciphertexts=set()
    previous=row["start"]
    echo,req_seq=None,-1
    started=False
    read_index=0
    for (phase,block),observation in zip(plan,row["observations"],strict=True):
        if phase=="measured" and not started:
            ordered(previous,row["ready"],row["run"])
            previous=row["run"]
            started=True
        challenge=phase=="echo"
        directions=("client","server") if challenge else ("client","server","server","client")
        packets=[]
        for sender in directions:
            event=next(events)
            packets.append(unpack(event,ports,sender,previous))
            if block==0 and len(packets)==1:
                if phase!="bootstrap" or echo is None:
                    first=event["received"]
                if phase=="measured":
                    require(first>=row["run"]+read_index*NS//RATE,"read before scheduled release")
                    read_index+=1
            if len(packets)==3 and (block+1)*1024>=size:
                require(event["received"]-first<NS,"wire span exceeds native deadline")
            previous=event["sent"]
        mid,token,seq,n=outer(packets[0],True)
        require(mid not in requests and seq==req_seq+1,"request MID or sequence")
        requests.add(mid)
        req_seq=seq
        if block==0:
            require(token not in tokens,"stale read token")
            tokens.add(token)
            read_token=token
        else:
            require(token==read_token,"changed Block2 token")
        response_mid,got,rseq,m=outer(packets[-1 if challenge else 2],False,challenge)
        require(got==token,"response token")
        for payload in (packets[0][-n:],packets[-1 if challenge else 2][-m:]):
            require(payload not in ciphertexts,"duplicated protected payload")
            ciphertexts.add(payload)
        require(rseq==(0 if challenge else None),"unexpected response sequence")
        if challenge:
            require(mid==response_mid and m==19 and n==15,"piggybacked Echo shape")
            echo=inner(observation,phase,block,size,None)
        else:
            require(response_mid not in responses and packets[1]==empty(mid)
                    and packets[3]==empty(response_mid),"separate CON or matching ACKs")
            responses.add(response_mid)
            expected_echo=echo if phase=="bootstrap" else None
            inner(observation,phase,block,size,expected_echo)
            require(n==15+2*int(block>0)+10*int(expected_echo is not None),
                    "protected GET length")
            require(m==20+observation["body_bytes"]+2*int(size>1024)+
                    3*int(observation["size2"] is not None),"protected representation length")
    ordered(previous,row["measured"],row["end"])
    measured=OPS*((size+1023)//1024)
    return dict(verified_reads=OPS,verified_bytes=OPS*size,bootstrap_echo_challenges=int(kind=="libcoap"),
                measured_wire=dict(data_requests=measured,received_datagrams=2*measured,
                                   matching_empty_acks=measured,sent_response_acks=measured,
                                   separate_con_responses=measured,separate_non_responses=0,
                                   piggybacked_responses=0))


def verify(proof,server_hashes,client_sha256,suite,*,diagnostic=False):
    require(set(proof)=={"schema","suite","diagnostic","sources","policy","runtime",
                         "server_hashes","client_sha256","rows"} and proof["schema"]==SCHEMA
            and proof["suite"]==suite and re.fullmatch("[0-9a-f]{40}",suite)
            and proof["diagnostic"] is diagnostic and type(diagnostic) is bool,"wire proof identity")
    require(set(server_hashes)==set(ARMS) and len(set(server_hashes.values())|{client_sha256})==3
            and all(re.fullmatch("[a-f0-9]{64}",v) for v in (*server_hashes.values(),client_sha256))
            and proof["server_hashes"]==server_hashes and proof["client_sha256"]==client_sha256,
            "wire proof binary mismatch")
    expected=sources()
    if suite=="7b06e036689d1bb1ae6c030b2f0a3c81dc67e982":
        # The original relay waited on the resource ledger. Its diagnostic
        # dependency predates passive socket readiness for timed windows.
        del expected["udp_readiness.py"]
        expected["native_diagnostic.py"]="a74eb232670033b9bab8fc413abeea34c22452c6b481e2cd0e9fd83c0de9d197"
        expected["secure_wire.py"]="2b2d9e55a4fb18c3d04144ee90e2e64a163ce1314cc420a32a9447361a10dbd2"
    same(proof["sources"],expected,"wire oracle sources")
    same(proof["policy"],POLICY,"wire policy")
    from observe_peer import PACKAGE_SHA256
    same(proof["runtime"],dict(python=PYTHON,python_sha256=LAUNCHER,interpreter_sha256=INTERPRETER,
                               package_sha256=PACKAGE_SHA256,versions=DEPS),"oracle identity")
    require(len(proof["rows"])==4,"missing or extra control")
    results=[]
    previous=1
    plan=[(kind,size) for size in SIZES for kind in ARMS]
    for row,(kind,size) in zip(proof["rows"],plan,strict=True):
        ordered(previous,row["start"],row["end"])
        previous=row["end"]
        require(row["bindings"]["server"]["image"]==server_hashes[kind]
                and row["bindings"]["client"]["image"]==client_sha256,"running binary mismatch")
        actual=grade(row,kind,size)
        same(row["result"],actual,"wire verdict mismatch")
        results.append(actual)
    return results


def process_binding(proc,port,path):
    worker=native.psutil.Process(proc.pid)
    require(proc.poll() is None and worker.is_running() and
            [(s.laddr.ip,s.laddr.port) for s in worker.net_connections(kind="udp4")]==[(LOOP,port)],
            "wrong endpoint owner")
    image=native.digest(Path(worker.exe()))
    require(image==native.digest(path),"wrong running executable")
    return dict(port=port,image=image,pid=proc.pid)


def quiet(relay,duration):
    deadline=time.perf_counter_ns()+duration
    while (remaining:=deadline-time.perf_counter_ns())>0:
        require(not select.select([relay],[],[],remaining/NS)[0],"unexpected datagram")


def gate(child,command):
    child.stdin.write(command+"\n")
    child.stdin.flush()


def route(relay,row,client,path,sender):
    ingress=relay.getsockname()
    require(ingress==(LOOP,row["ports"]["relay"]),"wrong relay binding")
    raw,addr=relay.recvfrom(1473)
    at=time.perf_counter_ns()
    ports=row["ports"]
    if "client" not in ports:
        require(sender=="client" and addr[0]==LOOP and addr[1] not in ports.values(),"first request")
        ports["client"]=addr[1]
        row["bindings"]["client"]=process_binding(client,addr[1],path)
    require(addr==(LOOP,ports[sender]) and 4<=len(raw)<=1472,"unexpected endpoint or length")
    dst=ports["client" if sender=="server" else "server"]
    require(relay.sendto(raw,(LOOP,dst))==len(raw),"short forward")
    sent=time.perf_counter_ns()
    egress=relay.getsockname()
    require(egress==ingress,"relay binding changed")
    row["events"].append(dict(src=addr[1],dst=dst,ingress=ingress[1],egress=egress[1],received=at,sent=sent,
                              wire=b64encode(raw).decode("ascii"),forwarded_sha256=digest(raw)))
    return raw


def trial(kind,size,server,client):
    row=dict(server=kind,size=size,start=time.perf_counter_ns(),ports={},bindings={},events=[],
             observations=[],result=None)
    with tempfile.TemporaryDirectory(prefix="coap-wire-") as folder,ExitStack() as stack:
        credentials=Path(folder)/"context"
        credentials.write_bytes(secrets.token_bytes(24))
        observer=Observer(credentials)
        relay=stack.enter_context(socket.socket(socket.AF_INET,socket.SOCK_DGRAM))
        relay.bind((LOOP,0))
        relay.settimeout(2)
        row["ports"]["relay"]=relay.getsockname()[1]
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as reserve:
            reserve.bind((LOOP,0))
            port=reserve.getsockname()[1]
        row["ports"]["server"]=port
        if kind=="libcoap":
            command=[str(server),LOOP,str(port),str(size),"oscore",str(credentials),"--fixture-etag"]
        else:
            command=[str(server),kind,LOOP,str(port),str(size),"1472",str(credentials),"--separate-con"]
        log=Path(folder)/"startup"
        output=stack.enter_context(log.open("wb"))
        sut=stack.enter_context(subprocess.Popen(command,stdin=subprocess.DEVNULL,
                                                 stdout=output,stderr=subprocess.STDOUT))
        stack.callback(b.stop,sut)
        ledger=native.server_resources(log,kind,deadline=time.monotonic()+5,server=sut,
                                       size=size,security="oscore",exchange=SHAPE)
        row["ledger"]=ledger if kind=="libcoap" else {
            k:ledger[k] for k in ("schema","server_kind","udp_scratch_bytes")}
        row["bindings"]["server"]=process_binding(sut,port,server)
        command=[str(client),str(row["ports"]["relay"]),str(size),str(OPS),str(WARMUP),"1000",
                 "spin","oscore",str(credentials),"--peer-bootstrap","--rate",str(RATE),
                 "--concurrency","1","--message-type","con","--cpu-gated"]
        child=stack.enter_context(subprocess.Popen(command,stdin=subprocess.PIPE,
                                                   stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True))
        stack.callback(b.stop,child)
        for phase,block in plans(kind,size):
            if phase=="measured" and "run" not in row:
                require(native.control_line(child.stderr,5)=="ready","native initialization")
                row["ready"]=time.perf_counter_ns()
                quiet(relay,DRAIN)
                row["run"]=time.perf_counter_ns()
                gate(child,"run")
            directions=("client","server") if phase=="echo" else ("client","server","server","client")
            packets=[route(relay,row,child,client,sender) for sender in directions]
            try:
                observed=observer.inspect(packets[0],packets[1 if phase=="echo" else 2],size,phase,block)
            except Exception as cause:
                raise ValueError(f"authentication or plaintext mismatch at {kind} {size} {phase} {block}") from cause
            row["observations"].append(observed)
        require(native.control_line(child.stderr,5)=="measured","native measurement gate")
        row["measured"]=time.perf_counter_ns()
        gate(child,"report")
        report=json.loads(native.control_line(child.stdout,5,1<<20),object_pairs_hook=native.unique_startup_fields)
        native.validate_report(report,size,OPS,"spin","oscore",RATE)
        row["report"]=counters(report,kind,size)
        for role,proc,path in (("client",child,client),("server",sut,server)):
            same(row["bindings"][role],process_binding(proc,row["ports"][role],path),
                 "changed native process binding")
        gate(child,"exit")
        row["exit"]=child.wait(timeout=5)
        require(not child.stdout.read(1) and not child.stderr.read(1),"extra native output")
        row["quiet_started"]=time.perf_counter_ns()
        quiet(relay,DRAIN)
        require(sut.poll() is None,"server stopped early")
        row["end"]=time.perf_counter_ns()
        row["result"]=grade(row,kind,size)
    return row


def acquire(servers,client,suite,*,diagnostic=False):
    """Run the separate structural control. Does not persist output or start any timed runs."""
    require(set(servers)==set(ARMS) and type(diagnostic) is bool,"server set")
    paths={k:Path(p).resolve(strict=True) for k,p in servers.items()}
    driver=Path(client).resolve(strict=True)
    def identity():
        require(b.git(ROOT,"rev-parse","HEAD")==suite and
                (diagnostic or (Path(__file__).resolve().parent==b.HERE
                                and b.git(ROOT,"status","--porcelain")=="")),
                "dirty, private or different suite")
        return dict(schema=SCHEMA,suite=suite,diagnostic=diagnostic,sources=sources(),
                    policy=POLICY,runtime=runtime(),client_sha256=native.digest(driver),
                    server_hashes={k:native.digest(path) for k,path in paths.items()})
    info=identity()
    from observe_peer import PACKAGE_SHA256
    same(info["runtime"],dict(python=PYTHON,python_sha256=LAUNCHER,interpreter_sha256=INTERPRETER,
                              package_sha256=PACKAGE_SHA256,versions=DEPS),"oracle identity")
    rows=[trial(kind,size,paths[kind],driver) for size in SIZES for kind in ARMS]
    same(identity(),info,"changed control inputs")
    proof=dict(**info,rows=rows)
    verify(proof,info["server_hashes"],info["client_sha256"],suite,diagnostic=diagnostic)
    return proof
