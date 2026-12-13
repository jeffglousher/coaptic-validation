"""Six protected supplement directions and two separately scoped wire controls."""
import argparse
import asyncio
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from hashlib import sha256
from importlib.metadata import version
import json
from pathlib import Path
import platform
import re
import secrets
import select
import socket
import subprocess
import sys
from time import monotonic_ns as now

import aiocoap
import benchmark as b
import protected_pairs as pairs
from protected_pairs import aiocoap_client_state as pyclient, aiocoap_state as pyserver
from protected_pairs import process_audit as audit, run, oscore_qblock1 as oracle
from replay import require

HERE = Path(__file__).resolve().parent
ROOT = b.SUITE.parent
GO = "aq-oscore"
PY = "aiocoap"
C = "libcoap"
APP = "coaptic"
ADAPTER = b.PEERS / GO if HERE == b.HERE else HERE
SOURCES = ("main.go", "main_test.go", "go.mod", "go.sum")
REFERENCE = b.HERE / "evidence/windows-20261211/extended/protected-1.json"
REFERENCE_HASH = "eda036d14d5830f5d261038ff74f731cb27507f9d543e29235759ced43c752fc"
BUILD_HASH = "9baaf0c1cacf201966d08eb7cb1d180b36264e3446d2018e3e4ed7d283c0365e"
BINARY = {GO: "6960dfaf6087abf7ebb18ffd7da32ca7e1f2b707578e384ae250c2ff342ae4cc",
          APP: "d016df3c3d7b3e5610c67cce75ad3e4e23885e4442199982bfaa9ba4acf4eb8e",
          C: "574c5f8f9e4a1efb89675245daa401139fd579c55c81487440ca580b23ac3fec"}
STACK = {GO: "aquilliam/oscore v1.0.2 + plgd/go-coap v3.6.0 codec",
         APP: "coaptic OSCORE", C: "libcoap 4.3.5b", PY: "aiocoap 0.4.16"}
DIRECTIONS = [d for peer in (APP, C, PY) for d in (GO+"->"+peer, peer+"->"+GO)]
ORDER = (0, 1, 2, 3, -1, 4)
NS = 1_000_000_000
QUIET = 30_000_000
# Fixed verification allowance for one coarse Windows interval. This is
# a consistency bound only, never a correction to a latency measurement.
GO_TOLERANCE = 16_000_000
ADDRESS = "127.0.0.1"
POLICY = dict(
    case="S-OSCORE-INTEROP", controls="S-OSCORE-REPLAY", rfc=pairs.POLICY["rfc"]+["8613#appendix-B.1.2"],
    requirement=pairs.POLICY["requirement"], procedure=pairs.POLICY["procedure"],
    expected=pairs.POLICY["expected"], directions=DIRECTIONS,
    profile="Windows x64 IPv4 UDP loopback. Public C.1, AES-CCM-16-64-128, HKDF-SHA256. "
            "One live server per direction. The Go adapter supplies UDP and resources, "
            "plgd supplies a codec and aquilliam supplies OSCORE. One volatile 64-entry replay "
            "window, 1152-byte datagrams, 64-byte methods value, one authenticated Echo retry. "
            "No loss injection, persistence, native plgd OSCORE, retransmission or performance claim.",
    refusal="Unprotected diagnostics are never authenticated successes. Go clients ignore them "
            "until the 1.5 s timeout. libcoap exposes the Go diagnostic as 4.00, aiocoap reports "
            "NotAProtectedMessage. Verify protected readbacks and Go write counts independently.",
    server_control="Separate aiocoap wire driver. PUT alpha, replay under fresh MID/token, "
                   "flip last tag bit on beta, read alpha, send intact delayed beta with same PIV, "
                   "replay alpha, read beta. Require exactly two committed updates.",
    client_control="Separate aiocoap wire driver. Flip response tag, then deliver the intact "
                   "response to the same Go Call after 30 ms. Require one rejected reply, one receipt.",
    limits="One lifecycle per direction. The independent wire driver shares aiocoap with Python. "
           "The controls grade the Go adapter only. No product attribution from the provider "
           "to plgd itself. No stale-state, setup or link-performance inference.",
    budget="Python/native 5/6 s per positive exchange, 1.5 s negative. Relay drain >=30 ms. "
           "Wire controls 2 s per datagram. Host envelope up to 10 s (5.5 s wrong-key). "
           "Full acquisition <=120 s.",
    go_timing="Host monotonic process start, first stdout arrival and process exit bracket the relay. "
              "Go time.Since is retained as a coarse diagnostic. Zero-tick deltas are possible. "
              "Require the wire minimum and receipt maximum within 16 ms. No comparative timing claim.",
    oracle="provider_oscore.verify and the retained aiocoap request/response decryptor. "
           "Verify relay identities, exact options, sequence, callback state, receipts and budgets.",
)
DEPS = {"aiocoap": "0.4.16", "cbor2": "5.8.0", "cryptography": "49.0.0"}
PUBLIC = b"core-test-payload"
BAD = b"Decryption failed"
REPLAY = b"Replay detected"
PLAIN = {APP: (bytes.fromhex("c2010120"), bytes.fromhex("a2206c556e617574686f72697a6564231881")),
         C: (b"", b"Unauthorized"), PY: (b"", b""), GO: (b"\xd0\x01", b"")}


def equal(actual, expected, label):
    require(json.dumps(actual, sort_keys=True, allow_nan=False) ==
            json.dumps(expected, sort_keys=True, allow_nan=False), label)


def digest(path):
    return sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def sources():
    return {**pairs.sources(),
            **{"cross-library/benchmark/"+p.name: digest(p) for p in
               (Path(__file__), b.HERE/"benchmark.py", b.HERE/"replay.py")},
            **{"cross-library/peers/aq-oscore/"+p: digest(ADAPTER/p) for p in SOURCES}}


def manifest():
    require(digest(REFERENCE) == REFERENCE_HASH, "reference digest")
    original = b.load(REFERENCE)
    equal(original["hashes"], {k:BINARY[k] for k in (APP,C)}, "changed protected-1 reference")
    equal(original["dependencies"], DEPS, "reference Python versions")
    return dict(reference=REFERENCE_HASH, core=original["core"], rust_build=original["build"],
                rust_lock=original["lock"], rust_flags=original["flags"], stacks=STACK,
                binaries=BINARY, dependencies=DEPS, go_log=BUILD_HASH, go="go1.26.9 windows/amd64",
                flags="go build -mod=readonly -trimpath -buildvcs=false -ldflags=-s -o aq-oscore.exe .",
                cgo=False, policy=POLICY, sources=sources())


def verify_build(text):
    require(sha256(text.encode()).hexdigest()==BUILD_HASH, "wrong build log")
    info = json.loads(text)
    equal(info["sources"], {f:digest(ADAPTER/f) for f in SOURCES}, "wrong Go inputs")
    require(info["executable"] == BINARY[GO] and len(info["tests"])==2, "unverified build")


def identity(stage, diagnostic, root):
    paths = {GO:root/"aq-oscore.exe", APP:stage/"upload-rust/protected/peer-coaptic.exe",
             C:b.SUITE/"target/interop-stock/Release/peer-libcoap.exe"}
    suite = b.git(ROOT, "rev-parse", "HEAD")
    require(suite and sys.platform=="win32" and (diagnostic or
            (HERE == b.HERE and b.git(ROOT, "status", "--porcelain") == "")), "clean installed suite")
    equal({k:b.digest(p) for k,p in paths.items()}, BINARY, "unrecognized executable")
    require(b.digest(root/"rebuild.json") == BUILD_HASH, "wrong Go build")
    log = (root/"rebuild.json").read_text(encoding="utf8")
    verify_build(log)
    require(b.capture([str(paths[GO]),"version"]) == STACK[GO], "wrong Go provider")
    equal({k:version(k) for k in DEPS}, DEPS, "wrong Python dependencies")
    return paths, dict(suite=suite, diagnostic=diagnostic, manifest=manifest(), build_log=log,
                       python=sys.version, system=platform.platform(),
                       python_sha256=b.digest(Path(sys.executable)))


def ready(name, port):
    d = dict(schema="coaptic-peer/2", peer=name, stack=STACK[name], transport="oscore",
             event="ready", port=port)
    if name == C:
        d["libcoap_patch_sha256"] = "none"
    return d


def callback(service):
    require(service.stdout_after_ready_complete and not service.stdout_after_ready_truncated
            and service.stdout_after_ready_error is None, "lost server output")
    return [json.loads(line) for line in service.stdout_after_ready.splitlines()]


def go_event(command, timeout):
    # Go 1.26.9 runtime/sys_windows_amd64.s nanotime1 reads _INTERRUPT_TIME.
    # For a short exchange it can return the same tick twice. Observe the
    # complete stdout line independently in the relay's monotonic clock domain.
    start = now()
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          stdin=subprocess.DEVNULL, bufsize=0) as proc, ThreadPoolExecutor(1) as reader:
        def receive():
            line = proc.stdout.readline(65537)
            return line, now()
        try:
            line, at = reader.submit(receive).result(timeout/1000+4)
            exit_code = proc.wait(timeout=2)
            stop = now()
            require(len(line)<=65536 and line.endswith(b"\n") and not proc.stdout.read(1),
                    "incomplete or extra application data")
        finally:
            if proc.poll() is None:
                proc.kill()
    result = run.decode(line)
    result.update(host_start=start, host_receipt=at, host_exit=stop, exit_code=exit_code,
                  host_total_ns=stop-start,host_total_us=(stop-start)/1000)
    return result


def call(exe, port, index):
    if index == -1:
        args = dict(method="PUT",path="methods",payload=b"poison")
    else:
        method,path,body,code,_ = audit.STEPS[index]
        args = dict(method="GET" if method==1 else "PUT",path=path,payload=body,sequence=index*100,
                    timeout=6000 if code else 1500,key="sesame" if code else "incorrect")
    transport = "udp" if index==-1 else "oscore"
    if exe.name=="aq-oscore.exe":
        return go_event(run.command(exe,"client",transport,port,**args),args.get("timeout",6000))
    return run.request(exe,transport,port,**args)


def go_clock(event,start,wire_start,wire_end,finish):
    times(start,event["host_start"],wire_start)
    times(wire_end,event["host_receipt"],event["host_exit"],finish)
    require(event["host_total_ns"]==event["host_exit"]-event["host_start"] and
            wire_start<=wire_end,"wrong process clock")
    elapsed = event["elapsed_ns"]
    require(type(elapsed) is int and max(0, wire_end-wire_start-GO_TOLERANCE) <= elapsed
            <= event["host_receipt"]-event["host_start"]+GO_TOLERANCE, "Go clock outside host envelope")
    if event["event"]=="error":
        require(event["host_receipt"]-event["host_start"]>=1_500_000_000 and
                event["host_receipt"]-wire_start>=1_450_000_000,"early timeout")


async def capture_direction(row, paths, client, server):
    row.update(start=now(), exchanges=[])
    if server == PY:
        port = run.port()
        site, updates = pyserver.Site(), []
        site.add_resource(("test",),pyserver.Value(PUBLIC, updates))
        site.add_resource(("methods",),pyserver.Value(b"", updates))
        credentials = pyserver.CredentialsMap()
        context = oracle.FixtureContext(server=True)
        context.authenticated_claims = ["public-fixture"]
        credentials["public-fixture"] = context
        service = await aiocoap.Context.create_server_context(
            pyserver.OscoreSiteWrapper(site, credentials), bind=(ADDRESS, port),
            transports=["simplesocketserver"])
        row.update(server=ready(PY,port), updates=updates)
    else:
        service = run.Server(paths[server], "oscore")
        port = service.number
        row.update(server=service.ready)
    try:
        for index in ORDER:
            with run.Proxy(port, "dtls-reconnect") as relay:
                entry = dict(start=now(), trace=relay.trace)
                row["exchanges"].append(entry)
                if client == PY:
                    entry["event"] = await pyclient.exchange(relay.number,index)
                else:
                    entry["event"] = await asyncio.to_thread(call, paths[client], relay.number, index)
                entry["finish"] = now()
                await asyncio.sleep(QUIET/NS)
            entry["closed"] = now()
        if server != PY:
            require(service.proc.poll() is None, "server stopped")
    finally:
        if server == PY:
            await service.shutdown()
        else:
            service.close()
            if server == GO:
                row["callbacks"] = callback(service)
    row["end"] = now()


def datagram(packet):
    raw = bytes.fromhex(packet)
    require(raw.hex()==packet and 4<=len(raw)<=1152, "noncanonical packet")
    return raw


def response_error(raw, req, code, options, payload):
    expected = bytes([0x60|len(req.token), code])+req.mid.to_bytes(2,"big")+req.token+options
    if payload:
        expected += b"\xff"+payload
    require(raw==expected, "changed plaintext response")


def token_check(token, client):
    require(0<len(token)<=8 and (client==PY or
            (token==b"\x01" if client==C else len(token)==8)), "wrong token profile")


def exchange(trace, client, server, i):
    packets = iter(trace)

    def packet(direction, kind, code):
        p = next(packets,None)
        require(p and p["direction"]==direction, "packet sequence")
        raw = datagram(p["hex"])
        m = oracle.incoming(raw)
        require((int(m.mtype),int(m.code))==(kind,code), "wrong CoAP envelope")
        if code in (2,68):
            require([int(o.number) for o in m.opt.option_list()]==[9], "wrong outer options")
        return raw,m

    if i == -1:
        raw, first = packet("request",0,3)
        token_check(first.token,client)
        audit.fixture_options(first,client,True)
        require(first.opt.uri_path==("methods",) and first.payload==b"poison", "plaintext overwrite")
        response_error(packet("response",2,129)[0],first,129,*PLAIN[server])
        code, body = 129, PLAIN[server][1]
    else:
        method,path,payload,code,body = audit.STEPS[i]
        echo = first = None
        for attempt in range(1+int(i==0 and server==C)):
            req, outer = packet("request",0,2)
            token_check(outer.token,client)
            if first is None:
                first = outer
            else:
                require(outer.mid!=first.mid and outer.token!=first.token, "reused Echo identity")
            seq = (100*i+attempt).to_bytes(1 if i<3 else 2,"big")
            require(outer.opt.oscore == bytes([8+len(seq)])+seq, "wrong sequence")
            plain,_ = oracle.request_plain(req,wrong_key=i==2)
            audit.fixture_options(plain,client,bool(payload),echo is not None)
            require((int(plain.code),plain.opt.uri_path,plain.payload,plain.opt.echo)==
                    (method,(path,),payload,echo), "wrong protected operation")
            if i==2:
                try:
                    oracle.request_plain(req)
                except AssertionError:
                    pass
                else:
                    raise ValueError("negative control authenticated")
                if server!=APP:
                    response_error(packet("response",2,128)[0],outer,128,
                                   b"" if server==PY else b"\xd0\x01",BAD)
                break
            challenge = server==C and i==attempt==0
            separate = server==C and not challenge
            if separate:
                ack,_ = packet("response",2,0)
                require(ack==b"\x60\0"+req[2:4], "missing empty ACK")
            raw, response = packet("response",0 if separate else 2,68)
            require(response.token==outer.token and (separate or response.mid==outer.mid)
                    and response.opt.oscore==(b"\x01\0" if challenge else b""), "response binding")
            if separate:
                require(packet("request",2,0)[0]==b"\x60\0"+raw[2:4], "separate ACK owner")
            inner = oracle.response_plain(raw,req)
            if challenge:
                echo = inner.opt.echo
                require(echo and len(echo)==8 and int(inner.code)==129 and not inner.payload
                        and inner.opt.encode()==b"\xd8\xef"+echo, "wrong Echo challenge")
            else:
                require(inner.opt.encode()==(bytes.fromhex("c12a213c") if echo else b"")
                        and (int(inner.code),inner.payload)==(code,body), "wrong protected response")
    require(next(packets,None) is None, "extra datagram")
    return first,code,body


def receipt(event, client, code, body, span, budget, *, retry=0, rejected=0, transport="oscore"):
    elapsed = event.get("elapsed_ns")
    expected = dict(event="response",code=code,payload_hex=body.hex()) if code is not None else dict(
        event="error",message="NotAProtectedMessage" if client==PY else "request timed out")
    if client!=PY:
        host = event["host_total_ns"]
        require(type(host) is int and 0 <= span <= host <= budget, "process span")
        if code is None:
            require(1_500_000_000<=host<=5_500_000_000, "timeout budget")
        expected.update(schema="coaptic-peer/2",exit_code=int(code is None),
                        host_total_ns=host, host_total_us=host/1000)
        budget = host
        if client==GO:
            expected.update(peer=GO, stack=STACK[GO], transport=transport,
                            host_start=event["host_start"],host_receipt=event["host_receipt"],
                            host_exit=event["host_exit"],echo_retries=retry, rejected_responses=rejected)
        if code is not None or client==GO:
            name = {GO:"time.Since",APP:"std::time::Duration",C:"QueryPerformanceCounter"}[client]
            expected["clock"] = dict(name=name, resolution_ns=100 if client==C else None)
        if client!=GO and code is not None:
            expected.update(elapsed_us=elapsed/1000)
            if client==APP:
                expected["echo_retries"] = retry
    if client==GO or client==PY or code is not None:
        require(type(elapsed) is int and (0 if client==GO else span)<=elapsed
                <=min(budget, (5 if client==PY else 6)*NS),
                "application span")
        if client==C and code==128:
            require(elapsed<=1_500_000_000, "late unprotected diagnostic")
        if code is None:
            require(elapsed<1_500_000_000 if client==PY else elapsed>=1_500_000_000, "negative timing")
        expected["elapsed_ns"] = elapsed
    equal(event,expected,"wrong application receipt")


def check_callback(event,n,req,outcome,writes,code):
    equal(event, dict(schema="coaptic-peer/2",event="handled",peer=GO,stack=STACK[GO],
                      transport="oscore",ordinal=n,mid=req.mid,token_hex=req.token.hex(),
                      outcome=outcome,updates=writes,code=code), "wrong provider callback")


def times(*values):
    require(all(type(t) is int and t>0 for t in values)
            and all(a<b for a,b in zip(values,values[1:])), "invalid chronology")


def verify_direction(row, client, server):
    extra = {"callbacks"} if server==GO else {"updates"} if server==PY else set()
    require(set(row)=={"start","end","server","exchanges"}|extra, "direction schema")
    port = audit.socket_port([ADDRESS,row["server"]["port"]])
    equal(row["server"],ready(server,port),"wrong server")
    entries = row["exchanges"]
    require(len(entries)==len(ORDER), "incomplete state sequence")
    if server==GO:
        require(len(row["callbacks"])==6, "missing callback")
    if server==PY:
        equal(row["updates"],[b"alpha".hex()],"unexpected Python writes")
    previous = row["start"]
    for n,(entry,i) in enumerate(zip(entries,ORDER),1):
        require(set(entry)=={"start","finish","closed","trace","event"}, "transaction schema")
        trace = entry["trace"]
        times(previous,entry["start"],entry["finish"],entry["closed"])
        require(entry["closed"]-entry["finish"]>=QUIET and
                entry["finish"]-entry["start"]<=(5_500_000_000 if i==2 else 10*NS),
                "short relay drain or late completion")
        previous = entry["closed"]
        ports = {"server":port}
        times(entry["start"],*(p["time_ns"] for p in trace),entry["closed"])
        for p in trace:
            require(set(p)=={"direction","action","source","destination","relay","hex",
                            "forwarded_hex","time_ns"} and p["action"]=="forward"
                    and p["hex"]==p["forwarded_hex"], "altered relay")
            roles = ("client","server") if p["direction"]=="request" else ("server","client")
            for role,key in zip((*roles,p["direction"]),("source","destination","relay")):
                value = audit.socket_port(p[key])
                require(ports.setdefault(role,value)==value, "relay endpoint changed")
        require(len(set(ports.values())) == len(ports), "aliased socket")
        first, code, body = exchange(trace, client, server, i)
        if server == GO:
            check_callback(row["callbacks"][n-1],n,first,
                           ("read","write","decrypt","read","plaintext","read")[n-1],
                           int(n>=2),128 if i==2 else code)
        if i==2 and client==C:
            # libcoap exposes this unprotected diagnostic. Never count it as protected.
            code,body = 128,BAD
        final = trace[-2] if server==C and i not in (-1,2) else trace[-1]
        require(final["time_ns"] < entry["finish"], "receipt before delivery")
        if i==2 and client not in (C,PY):
            require(entry["finish"]-trace[0]["time_ns"]>=1_450_000_000,"early negative result")
        if client==GO:
            go_clock(entry["event"],entry["start"],trace[0]["time_ns"],final["time_ns"],entry["finish"])
        receipt(entry["event"], client, code, body,
                final["time_ns"]-trace[0]["time_ns"],entry["finish"]-entry["start"],
                retry=int(server==C and i==0),rejected=int(i==2 and server!=APP),
                transport="udp" if i==-1 else "oscore")
    times(previous,row["end"])
    return dict(status="PASS", protected_gets=3, protected_puts=1, refusals=2,
                wrong_key=entries[2]["event"].get("message","unprotected 4.00"),
                datagrams=sum(len(e["trace"]) for e in entries))


def quiet(sock):
    deadline = now()+QUIET
    while (left:=deadline-now())>0:
        require(not select.select([sock],[],[],left/NS)[0], "unexpected datagram")


def flip(packet):
    return packet[:-1]+bytes([packet[-1]^1])


def protected_request(ctx, value):
    m = aiocoap.Message(code=aiocoap.PUT if value else aiocoap.GET,
                        uri_path=("methods",),payload=value)
    if value:
        m.opt.content_format = 42
    return ctx.protect(m)[0]


def capture_server_control(row, exe):
    row.update(start=now(), events=[])
    with run.Server(exe,"oscore") as service, socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
        sock.bind((ADDRESS,0))
        sock.settimeout(2)
        row.update(server=service.ready,local=sock.getsockname()[1])
        context = oracle.FixtureContext(server=False,sequence=10)
        alpha = protected_request(context,b"alpha")
        beta = protected_request(context,b"beta")
        operations = (alpha,alpha,beta,protected_request(context,b""),beta,alpha,protected_request(context,b""))
        for n,req in enumerate(operations,1):
            req.mid,req.token,req.mtype = 1200+n,n.to_bytes(3,"big"),aiocoap.CON
            raw = flip(req.encode()) if n==3 else req.encode()
            e = dict(start=now(),request=raw.hex())
            row["events"].append(e)
            require(sock.sendto(raw,(ADDRESS,service.number))==len(raw), "short write")
            e["sent"] = now()
            data,sender = sock.recvfrom(1153)
            e.update(received=now(),response=data.hex(),sender=list(sender))
            quiet(sock)
            e["closed"] = now()
        require(service.proc.poll() is None, "server stopped")
    row.update(end=now(),callbacks=callback(service))


def verify_server_control(row):
    require(set(row)=={"start","events","server","local","end","callbacks"}, "server control schema")
    port = audit.socket_port([ADDRESS,row["server"]["port"]])
    equal(row["server"],ready(GO,port),"control server")
    require(audit.socket_port([ADDRESS,row["local"]])!=port and
            len(row["events"])==len(row["callbacks"])==7,"control count or port")
    previous=row["start"]
    requests=[]
    for n,(e,ev) in enumerate(zip(row["events"],row["callbacks"]),1):
        require(set(e)=={"start","sent","received","closed","request","response","sender"},
                "control exchange schema")
        times(previous,e["start"],e["sent"],e["received"],e["closed"])
        require(e["received"]-e["start"]<=2*NS and e["closed"]-e["received"]>=QUIET, "server budget")
        previous=e["closed"]
        equal(e["sender"],[ADDRESS,port],"changed server")
        req,rep = datagram(e["request"]),datagram(e["response"])
        requests.append(req)
        outer = oracle.incoming(req)
        sequence = (10,10,11,12,11,10,13)[n-1]
        require(req[:7]==b"\x43\x02"+(1200+n).to_bytes(2,"big")+n.to_bytes(3,"big")
                and outer.opt.encode()==bytes([0x92,9,sequence]),"changed wire request")
        if n==3:
            try:
                oracle.request_plain(req)
            except AssertionError:
                pass
            else:
                raise ValueError("tampered request authenticated")
        inner,_ = oracle.request_plain(flip(req) if n==3 else req)
        value = (b"alpha",b"alpha",b"beta",b"",b"beta",b"alpha",b"")[n-1]
        audit.fixture_options(inner, PY, bool(value))
        require(inner.opt.uri_path==("methods",) and int(inner.code)==(3 if value else 1)
                and inner.payload==value,"changed control operation")
        code = (65,129,128,69,68,129,69)[n-1]
        action = ("write","replay","decrypt","read","write","replay","read")[n-1]
        check_callback(ev,n,outer,action,1+int(n>=5),code)
        if code>=128:
            response_error(rep,outer,code,b"\xd0\x01",BAD if n==3 else REPLAY)
        else:
            require(rep.startswith(b"\x63\x44"+req[2:7]+b"\x90\xff"),"wrong ACK")
            plain = oracle.response_plain(rep,req)
            expected = {4:b"alpha",7:b"beta"}.get(n,b"")
            require(int(plain.code)==code and plain.payload==expected and not plain.opt.encode(),
                    "wrong control readback")
    times(previous,row["end"])
    require(requests[0][7:]==requests[1][7:]==requests[5][7:]
            and requests[2][7:]==flip(requests[4])[7:],"wrong tamper or replay bytes")
    return dict(status="PASS", replays=2, bitflips=1, writes=2, readbacks=2)


def capture_client_control(row, exe):
    row.update(start=now(),challenge=secrets.token_hex(16))
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock, ThreadPoolExecutor(1) as pool:
        sock.bind((ADDRESS,0))
        sock.settimeout(2)
        row["local"] = sock.getsockname()[1]
        future = pool.submit(call,exe,row["local"],0)
        raw,sender = sock.recvfrom(1153)
        row.update(received=now(),request=raw.hex(),sender=list(sender))
        context = oracle.FixtureContext(server=True)
        peer = oracle.incoming(raw)
        _,binding = context.unprotect(peer)
        m = aiocoap.Message(code=aiocoap.CONTENT,payload=bytes.fromhex(row["challenge"]))
        reply,_ = context.protect(m,binding)
        reply.mtype,reply.mid,reply.token = aiocoap.ACK,peer.mid,peer.token
        intact = reply.encode()
        for name,packet in (("flipped",flip(intact)),("intact",intact)):
            row[name]=dict(start=now(),packet=packet.hex(),destination=list(sender))
            require(not future.done() and sock.sendto(packet,sender)==len(packet),"early client or short send")
            row[name]["sent"]=now()
            if name=="flipped":
                quiet(sock)
        row["event"] = future.result(timeout=2)
        row["finish"] = now()
        quiet(sock)
    row["end"] = now()


def verify_client_control(row):
    require(set(row)=={"start","challenge","local","received","request","sender","flipped",
                       "intact","event","finish","end"},"client control schema")
    require(audit.socket_port(row["sender"])!=audit.socket_port([ADDRESS,row["local"]])
            and re.fullmatch("[0-9a-f]{32}",row["challenge"]), "control address or challenge")
    bad,good = row["flipped"],row["intact"]
    for e in (bad,good):
        require(set(e)=={"start","packet","destination","sent"} and
                e["destination"]==row["sender"],"control destination")
    times(row["start"],row["received"],bad["start"],bad["sent"],good["start"],good["sent"],
          row["finish"],row["end"])
    require(row["received"]-row["start"]<=2*NS and row["finish"]-row["received"]<=2*NS
            and good["start"]-bad["sent"]>=QUIET and row["end"]-row["finish"]>=QUIET,
            "client control budget")
    req,valid,changed = map(datagram,(row["request"],good["packet"],bad["packet"]))
    require(req.startswith(b"\x48\x02") and req[12:16]==b"\x92\x09\0\xff" and
            valid.startswith(b"\x68\x44"+req[2:12]+b"\x90\xff") and changed==flip(valid),
            "wrong protected control datagrams")
    inner,_ = oracle.request_plain(req)
    audit.fixture_options(inner,GO,False)
    require(int(inner.code)==1 and inner.opt.uri_path==("test",) and not inner.payload,"control GET")
    try:
        oracle.response_plain(changed,req)
    except AssertionError:
        pass
    else:
        raise ValueError("tampered response authenticated")
    body = bytes.fromhex(row["challenge"])
    plain = oracle.response_plain(valid,req)
    require(int(plain.code)==69 and plain.payload==body and not plain.opt.encode(), "control challenge")
    go_clock(row["event"],row["start"],row["received"],good["start"],row["finish"])
    receipt(row["event"],GO,69,body,good["start"]-row["received"],row["finish"]-row["start"],rejected=1)
    return dict(status="PASS",bitflips=1,rejected_responses=1,readbacks=1)


def grade(doc):
    require(set(doc["rows"])==set(DIRECTIONS), "wrong directions")
    previous = doc["start"]
    results = {}
    for name in DIRECTIONS:
        row = doc["rows"][name]
        times(previous,row["start"])
        results[name] = verify_direction(row,*name.split("->"))
        previous = row["end"]
    server,client = doc["server_control"],doc["client_control"]
    times(previous,server["start"],server["end"],client["start"],client["end"],doc["end"])
    require(doc["end"]-doc["start"]<=120*NS,"acquisition deadline")
    results["server_control"] = verify_server_control(server)
    results["client_control"] = verify_client_control(client)
    return results


def verify(doc, suite, *, allow_diagnostic=False):
    require(set(doc)=={"suite","diagnostic","manifest","python","system","python_sha256","rows",
                       "server_control","client_control","start","end","finished","grades","build_log"},
            "acquisition schema")
    require(re.fullmatch("[0-9a-f]{40}",suite) and suite==doc["suite"]
            and type(doc["diagnostic"]) is bool and (allow_diagnostic or not doc["diagnostic"])
            and doc["system"].startswith("Windows-") and doc["python"].isprintable()
            and re.fullmatch("[0-9a-f]{64}",doc["python_sha256"])
            and datetime.fromisoformat(doc["finished"]).tzinfo==timezone.utc, "wrong acquisition")
    verify_build(doc["build_log"])
    equal(doc["manifest"],manifest(),"changed inputs")
    equal({k:version(k) for k in DEPS},DEPS,"different verifier dependencies")
    results = grade(doc)
    equal(doc["grades"],results,"changed verdict")
    return results


def save(path,doc):
    with path.open("x",encoding="utf8",newline="\n") as f:
        json.dump(doc,f,indent=2,allow_nan=False)
        f.write("\n")


def collect(stage,path,diagnostic,root):
    failed = path.with_suffix(".incomplete.json")
    require(not path.exists() and not failed.exists(),"choose a new path")
    paths,info = identity(stage.resolve(),diagnostic,root)
    doc = dict(**info,start=now(),rows={})
    try:
        for name in DIRECTIONS:
            doc["rows"][name] = {}
            asyncio.run(capture_direction(doc["rows"][name],paths,*name.split("->")))
        doc["server_control"] = {}
        capture_server_control(doc["server_control"],paths[GO])
        doc["client_control"] = {}
        capture_client_control(doc["client_control"],paths[GO])
        doc.update(end=now(),finished=datetime.now(timezone.utc).isoformat())
        equal(identity(stage.resolve(),diagnostic,root)[1],info,"changed acquisition inputs")
        doc["grades"] = grade(doc)
        verify(doc,doc["suite"],allow_diagnostic=diagnostic)
    except Exception as exc:
        save(failed,dict(doc,interruption=type(exc).__name__))
        raise
    save(path,doc)
    print(doc["suite"],digest(path),doc["grades"])


def pinned(path,suite,expected,*,allow_diagnostic=False):
    raw = path.read_bytes().replace(b"\r\n",b"\n")
    require(sha256(raw).hexdigest()==expected,"externally pinned digest required")
    return verify(json.loads(raw),suite,allow_diagnostic=allow_diagnostic)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("record",type=Path)
    p.add_argument("--capture",type=Path)
    p.add_argument("--go-stage",type=Path)
    p.add_argument("--diagnostic",action="store_true")
    p.add_argument("--suite")
    p.add_argument("--sha256")
    args=p.parse_args()
    if args.capture and args.go_stage and not(args.suite or args.sha256):
        collect(args.capture,args.record,args.diagnostic,args.go_stage.resolve())
    elif not args.capture and not args.go_stage and args.suite and args.sha256:
        print(pinned(args.record,args.suite,args.sha256,allow_diagnostic=args.diagnostic))
    else:
        p.error("capture with --capture STAGE --go-stage REBUILD_DIR or replay with --suite REV --sha256 HASH")
