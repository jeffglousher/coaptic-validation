"""A bounded transparent UDP relay and two independent controls for native token roles."""
from contextlib import ExitStack
from hashlib import sha256
import re
import secrets
import select
import subprocess
import tempfile
import threading
from time import perf_counter_ns as clock, sleep

import extended_profile as prior
from replay import require
import roles_token_server as srv
from roles_window import b, observe, verify_window
import wire

WIDE = prior.WIDE
FIXTURES = ("reference","challenge")
LENGTHS = {**dict.fromkeys(WIDE,prior.LENGTHS), "coap-rs":(8,9,12,13), "go-coap":(8,), "aiocoap":(None,)}
NS = 10**9
WATCHDOG = 5*NS
LIMIT = 16
GUARD = 25_000_000
BODY = b"qualification"


def schedule():
    # All previously scheduled client slots, including their fixed-body control.
    for client,server,n in prior.plan():
        yield client,server,"fixture" if server==prior.CONTROL else "wide",n
    for client,lengths in LENGTHS.items():
        if client not in WIDE:
            for n in lengths:
                yield client,"reference","fixture",n
        for n in (*lengths,*((8,) if client=="coap-rs" else ())):
            yield client,"challenge","fixture",n
        for server,profile in srv.SERVERS:
            if client==server or profile=="wide" and client in WIDE:
                continue
            for n in lengths:
                yield client,server,profile,n


SLOTS = list(schedule())
POLICY = dict(id="native-lengths-1",schedule=[list(t) for t in SLOTS],retained=prior.POLICY,
              reference=prior.CONTROL,challenge="SHA-256(nonce || request) first 16 bytes, one correct ACK only",
              discovery="libcoap initiates a 32-byte CON GET probe with If-None-Match before GET /test. "
              "Keep discovery separate from delivery. Do not simulate support for an actual peer.",
              expected="One CON GET /test and a full-token 2.05 ACK with the exact body, matching reader output "
              "and successful exit with empty diagnostics within 3 s. Observe client output during relay. Retain non-ACK exchanges for review.",
              traffic="Loopback only. No changes on the native path. Withhold malformed requests. Retain retries. "
              "No new attempt after failures. Drain sockets for 120 ms after process exit.",
              limits="Host stateful unprotected UDP. No grading stateless use, timing, equal capacity or the "
              "reason for refusal. Fixed-body control injects a wrong suffix before a correct ACK with the same MID. A missing result does not prove wrong-token acceptance. "
              "Reader time can lag emission. Fresh processes give no same-session recovery credit.",
              gaps={"coap-rs":"32 bytes exceed this stock setter's nibble bound",
                    "go-coap":"9, 12, 13 and 32 rejected locally by the pinned boundary client",
                    "aiocoap":"Context selects the token. No explicit length control in this adapter."},
              deadline_ns=3*NS,watchdog_ns=WATCHDOG,guard_ns=GUARD,cap=LIMIT,closing_ns=srv.window.SPAN,
              max_ns=600*NS,max_bytes=8*1024**2,rfc=srv.POLICY["rfc"])


def request(client,n,tx):
    """Recognize the exact invocation, independently of the recipient."""
    try:
        label,tail = srv.token(tx)
    except wire.Mismatch:
        return "invalid"
    if tx[:1] and tx[0]>>4==4 and tx[1]==1:
        if client=="libcoap" and tail==b"\x50" and len(label)==32:
            return "probe"
        if tail==b"\xb4test":
            if client=="aiocoap":
                return "get" if n is None and 0<len(label)<=8 else "invalid"
            if len(label)==n:
                if client in ("coap-rs","go-coap") and label!=bytes(range(1,n+1)):
                    return "invalid"
                if client=="libcoap" and label!=bytes(range(0xa0,0xa0+n)):
                    return "invalid"
                return "get"
    if tx[:2] in (b"\x60\x00",b"\x70\x00") and len(tx)==4:
        return "control"
    return "invalid"


def body(row,tx):
    if row["server"]=="challenge":
        return sha256(bytes.fromhex(row["nonce"])+tx).digest()[:16]
    return BODY


def stimulus(row,tx,kind):
    if kind=="probe":
        return None,prior.reference(tx[:-1],discovery=True)
    if kind=="get":
        head = tx[:-5]
        wrong = prior.reference(head,wrong=True) if row["server"]=="reference" else None
        return wrong,prior.reference(head)[:-len(BODY)]+body(row,tx)
    return None,None


def invocation(row,cmd,port):
    n = row["length"]
    if row["client"] in ("coap-rs","go-coap"):
        return cmd+[str(port),str(n)]
    return cmd+["benchmark-get",f"{b.LOOPBACK}:{port}","test"]+([] if n is None else [str(n)])


def trial(row,client_cmd,server_cmd):
    row.update(nonce=secrets.token_hex(16),events=[],killed=False)
    channels = {}
    with ExitStack() as stack:
        relay = stack.enter_context(b.datagram_socket())
        channels["client"] = (relay,None)
        if server_cmd:
            port = stack.enter_context(b.server(server_cmd,{}))
            origin = stack.enter_context(b.datagram_socket())
            origin.connect((b.LOOPBACK,port))
            channels["server"] = (origin,port)
        sockets = {s:k for k,(s,_) in channels.items()}
        args = invocation(row,client_cmd,relay.getsockname()[1])
        errors = stack.enter_context(tempfile.TemporaryFile())
        start = clock()
        proc = stack.enter_context(subprocess.Popen(args,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=errors))
        output = row["output"] = dict(first=None)
        def collect():
            first = proc.stdout.read(1)
            if first:
                output["first"] = clock()-start
            raw = first+proc.stdout.read(512)
            output.update(eof=clock()-start,stdout=raw.decode("ascii","replace").replace("\r\n","\n"))
        reader = threading.Thread(target=collect,daemon=True)
        reader.start()
        stack.callback(reader.join,1)
        stack.callback(b.stop,proc)
        peer = None
        while proc.poll() is None:
            if clock()-start>=WATCHDOG or len(row["events"])==LIMIT:
                row["killed"] = True
                b.stop(proc)
                break
            ready = select.select(list(sockets),[],[],0.01)[0]
            if not ready:
                continue
            sock = ready[0]
            packet,addr = sock.recvfrom(65535)
            at = clock()-start
            side = sockets[sock]
            event = dict(side=side,at=at,packet=packet.hex(),wrong=None,guard=None,write=None,sent=None)
            row["events"].append(event)
            dest = None
            if side=="client":
                peer = peer or addr
                require(addr==peer and addr[0]==b.LOOPBACK,"unexpected client")
                channels["client"] = (relay,addr[1])
                kind = request(row["client"],row["length"],packet)
                if server_cmd:
                    data = None if kind=="invalid" else packet
                    dest = origin.send
                else:
                    wrong,data = stimulus(row,packet,kind)
                    if wrong:
                        require(relay.sendto(wrong,peer)==len(wrong),"short control")
                        event.update(wrong=wrong.hex(),guard=clock()-start)
                        sleep(GUARD/NS)
            else:
                require(peer and addr==(b.LOOPBACK,port),"unexpected server")
                data = packet
            if data is not None:
                event["write"] = clock()-start
                size = dest(data) if dest else relay.sendto(data,peer)
                require(size==len(data),"short relay")
                event["sent"] = data.hex()
            event["end"] = clock()-start
        proc.wait(timeout=1)
        reader.join(1)
        require(not reader.is_alive() and "eof" in output,"incomplete reader")
        row.update(ns=clock()-start,exit=proc.returncode)
        errors.seek(0)
        output["stderr"] = sha256(errors.read()).hexdigest()
        row["window"] = observe(channels)


def check_timing(row,native):
    out = row["output"]
    packets = row["events"]
    require(type(row["ns"]) is type(row["exit"]) is int and row["ns"]>0 and type(row["killed"]) is bool
            and re.fullmatch("[0-9a-f]{32}",row["nonce"]) and len(packets)<=LIMIT,"trial evidence")
    require(not row["killed"] or len(packets)==LIMIT or row["ns"]>=WATCHDOG,"early termination")
    require(set(out)=={"first","eof","stdout","stderr"} and type(out["eof"]) is int
            and 0<out["eof"]<=row["ns"] and type(out["stdout"]) is str and len(out["stdout"])<=512
            and re.fullmatch("[0-9a-f]{64}",out["stderr"]),"bad reader evidence")
    require((not out["stdout"] and out["first"] is None) or
            (out["stdout"] and type(out["first"]) is int and 0<out["first"]<=out["eof"]),"output timeline")
    names = ["client","server"] if native else ["client"]
    extra = verify_window(row["window"],names,missing_client=not packets)
    ports = row["window"]["ports"]
    if native:
        require(ports["client"][1]!=ports["server"][1],"same endpoint")
    require(packets or ports["client"][1] is None or any(
        e["channel"]=="client" for e in row["window"]["extra"]),"unexplained client")
    return extra


def exchanges(row,native):
    """Check every forward and control even when the client failed."""
    frames = []
    end = 0
    for e in row["events"]:
        require(set(e)=={"side","packet","sent","at","end","wrong","guard","write"}
                and type(e["at"]) is type(e["end"]) is int and end<e["at"]<=e["end"]<=row["ns"]
                and len(e["packet"])<=2*65507,"invalid relay timeline")
        raw = bytes.fromhex(e["packet"])
        require(raw.hex()==e["packet"],"noncanonical UDP")
        end = e["end"]
        wrong = None
        if e["side"]=="client":
            kind = request(row["client"],row["length"],raw)
            if native:
                sent = None if kind=="invalid" else raw
            else:
                wrong,sent = stimulus(row,raw,kind)
        else:
            require(native and frames and e["side"]=="server","unsolicited traffic")
            kind,sent = "reply",raw
        require(e["sent"]==(None if sent is None else sent.hex()) and
                e["wrong"]==(None if wrong is None else wrong.hex()),"changed relay or fixture")
        write = e["write"]
        require((sent is None and write is None) or
                (sent is not None and type(write) is int and e["at"]<=write<=end),"unverified write")
        require((wrong is None and e["guard"] is None) or
                (wrong is not None and type(e["guard"]) is int and e["at"]<=e["guard"]<=write-GUARD),
                "missing wrong-suffix wait")
        frames.append((kind,raw,e["at"],end))
        if not native and sent is not None:
            frames.append(("reply",sent,write,end))
        elif kind=="reply":
            frames[-1] = (kind,raw,write,end)
    return frames


def verified(row):
    client,server,profile,n = (row[k] for k in ("client","server","profile","length"))
    require((client,server,profile,n) in SLOTS and (n is None or type(n) is int),"unscheduled direction")
    native = profile!="fixture"
    extra = check_timing(row,native)
    frames = exchanges(row,native)
    kinds = [kind for kind,*_ in frames]
    facts = dict(sent=kinds.count("get"),probes=kinds.count("probe"),replies=kinds.count("reply"),
                 recognized=False,useful=False,discovery=None,response=None,receipt=False,
                 closing=len(row["window"]["extra"]),retained=None)
    def result(status,reason):
        return dict(facts,status=status,reason=reason)
    if "invalid" in kinds:
        return result("FAIL","Request outside the specified encoding or resource. Withheld by relay")
    if not frames:
        return result("BLOCKED","No request observed during process")
    # A pair must have exactly one GET. Retries are retained, without awarding
    # a clean exchange or attributing the failure to either endpoint.
    pending = None
    responses = []
    requests = {}
    ambiguous = False
    for kind,packet,at,end in frames:
        if kind=="control":
            ambiguous = True
        elif kind!="reply":
            if pending or kind in requests:
                ambiguous = True
            if kind in requests and packet!=requests[kind]:
                return result("FAIL","Request changed within one exchange")
            if kind not in requests and packet[2:4] in {x[2:4] for x in requests.values()}:
                return result("FAIL","Message ID reused across exchanges")
            requests[kind] = packet
            pending = (kind,packet,at)
        elif not pending:
            ambiguous = True
        else:
            name,tx,begin = pending
            pending = None
            outcome,code = srv.classify(tx,packet)
            if name=="probe":
                facts["discovery"] = outcome
                facts["recognized"] = code is not None
            else:
                facts["response"] = outcome
                expected = body(row,tx)
                if server=="challenge":
                    require(packet==stimulus(row,tx,name)[1],"wrong challenge")
                    facts["response"] = "echo"
                if packet[:1] and packet[0]>>4==6 and facts["response"]=="echo" and not facts["useful"]:
                    facts["useful"] = True
                    receipt = "RESULT 69 "+expected.hex()+"\n"
                    output = row["output"]
                    if output["stdout"]==receipt and output["first"]<at:
                        return result("FAIL","Completion observed before matching response")
                    facts["receipt"] = (output["stdout"]==receipt and row["exit"]==0 and not row["killed"])
            if packet and packet[0]>>4 in (4,5):
                ambiguous = True
            responses.append((name,tx,packet,end-begin))
    if server=="reference" and row["output"]["stdout"]=="RESULT 69 "+b"wrong".hex()+"\n":
        return result("FAIL","Client returned the wrong-suffix control body")
    if extra:
        return result("PARTIAL","Additional traffic in the closing window")
    if "malformed" in (facts["discovery"],facts["response"]) or "unmatched" in (facts["discovery"],facts["response"]):
        return result("FAIL","Malformed or uncorrelated response")
    if client=="libcoap" and kinds[0]!="probe":
        return result("FAIL","Missing configured discovery")
    if facts["probes"] and not facts["recognized"]:
        return result("PARTIAL","Discovery did not establish token recognition")
    if not facts["sent"]:
        return result("PARTIAL","Application GET not observed")
    if not facts["useful"]:
        if facts["response"]=="other response" and not ambiguous:
            return result("FAIL","Response outside expected 2.05 body and option profile")
        return result("PARTIAL","No matching 2.05 ACK with the expected body")
    if not facts["receipt"] or row["ns"]>POLICY["deadline_ns"]:
        if server=="reference":
            return result("FAIL","No timely completion of the two-ACK control. Token acceptance undetermined")
        return result("FAIL","Matching reply relayed without successful client completion by deadline")
    target = (["probe","reply"] if client=="libcoap" else [])+["get","reply"]
    if ambiguous or kinds!=target:
        return result("PARTIAL","Additional or out-of-order traffic requires review")
    if row["output"]["stderr"]!=sha256(b"").hexdigest():
        return result("PARTIAL","Unexpected process diagnostics require review")
    if (client,server,n) in prior.plan() and profile!="common":
        events = []
        for name,tx,rx,ns in responses:
            e = dict(tx=tx.hex(),rx=rx.hex(),ns=ns)
            if native:
                e.update(forwarded=e["tx"],returned=e["rx"])
            elif name=="get":
                raw = row["events"][-1]
                e.update(wrong=raw["wrong"],guard_ns=raw["write"]-raw["guard"])
            events.append(e)
        status,reason = prior.result(dict(row,events=events,stop="complete",stdout=row["output"]["stdout"].rstrip("\n")))
        require(status=="PASS","disagreement with retained reader: "+reason)
        facts["retained"] = status
    return result("PASS","Full token and body matched with verified client completion")
