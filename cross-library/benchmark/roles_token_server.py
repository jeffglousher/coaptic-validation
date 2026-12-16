"""UDP token-length boundaries on unchanged stock profiles and two 32-byte configurations."""
from time import perf_counter_ns as clock

from replay import require
import retained_cases as base
import roles_window as window
import upload_matrix as u
import wire

WIDE=("coaptic","libcoap")
SERVERS=[(name,"common") for name in u.STACKS]+[(name,"wide") for name in WIDE]
LENGTHS=base.TOKEN["lengths"]+[32,33,268,269,32,8]
DISCOVERY=6
WAIT=2_000_000_000
POLICY=dict(schedule=[list(t) for t in SERVERS],lengths=LENGTHS,discovery_index=DISCOVERY,
            base=base.TOKEN,deadline_ns=WAIT,closing_ns=window.SPAN,cap=window.CAP,
            procedure="One process and connected loopback socket per profile. Replay the original six GETs. "
            "Discover with CON GET and only If-None-Match at 32. Exercise 33, 268, 269 then recheck 32 and 8. "
            "Wait two seconds per transaction and sample the same socket for 120 ms before proceeding.",
            expected="Matched ACKs with full token, 2.05 and qualification for /test. A correlated response "
            "to discovery demonstrates recognition, including an error. For the 32-byte configuration, "
            "over-limit requests must not be rejected as a format error. Prefer 4.00 for a permanent limit. "
            "A response to a larger token need not imply useful support at that length.",
            baseline="A default endpoint may lack this extension. Reset alone gives no positive support. "
            "A subsequent Reset after a full extension echo fails the profile. Review its cause separately.",
            limits="Stateful unprotected IPv4 UDP loopback only. Single attempt. No retransmission or proxy. "
            "Record unobserved replies, ambiguous traffic and temporary refusals separately. No memory, "
            "stateless-client, cache-lifetime, protected operation or transport-performance credit.",
            rfc=["8974/2.1","8974/2.2.2","7252/4.2","7252/5.3.2"])


def encode(n):
    require(type(n) is int and 0<=n<=65804,"token outside wire representation")
    if n<13:
        return n,b""
    if n<269:
        return 13,bytes([n-13])
    return 14,(n-269).to_bytes(2,"big")


def token(raw):
    wire.check(len(raw)>=4 and raw[0]>>6==1,"short header or wrong version")
    tkl=raw[0]&15
    wire.check(tkl!=15,"reserved length")
    width=1 if tkl==13 else 2 if tkl==14 else 0
    pos=4+width
    size=(269 if width==2 else 13 if width else tkl)+int.from_bytes(raw[4:pos],"big")
    wire.check(pos+size<=len(raw),"short token")
    return raw[pos:pos+size],raw[pos+size:]


def packet(i):
    n=LENGTHS[i]
    nibble,suffix=encode(n)
    content=bytes((i+j+1)%256 for j in range(n))
    tx=bytes((0x40|nibble,1,0x13,i))+suffix+content+(b"\x50" if i==DISCOVERY else b"\xb4test")
    if i<len(base.TOKEN["lengths"]):
        require(tx==base.packet(i),"changed retained stimulus")
    return tx


def classify(tx,raw):
    """Verify the full label before using the independent base option reader."""
    if raw is None:
        return "timeout",None
    if raw==b"\x70\x00"+tx[2:4]:
        return "reset",None
    if raw==b"\x60\x00"+tx[2:4]:
        return "empty ACK",None
    try:
        tok,tail=token(raw)
        expected,_=token(tx)
        if raw[0]>>4!=6 or raw[2:4]!=tx[2:4] or tok!=expected:
            return "unmatched",None
        msg=wire.decode(b"\x60"+raw[1:4]+tail)
        if msg.code>>5 not in (2,4,5):
            return "malformed",None
        if msg.code==69 and msg.body==b"qualification" and msg.options in ([],[(12,b"")],[(12,b"*")]):
            return "echo",69
        if msg.code in (128,163):
            return "refused",msg.code
        return "other response",msg.code
    except wire.Mismatch:
        return "malformed",None


def decision(i,profile,outcome,code,extra):
    n=LENGTHS[i]
    if outcome in ("malformed","unmatched"):
        return "FAIL","Unexpected response to this transaction"
    if extra or outcome in ("empty ACK","late","timeout"):
        return "PARTIAL","Additional traffic requires review" if extra else "Incomplete or late response"
    if outcome=="reset":
        if n>8 and profile=="common":
            return "PARTIAL","Reset. No positive support evidence from this exchange"
        return "FAIL","Reset on a supported profile or ordinary control"
    if i==DISCOVERY:
        return "PASS","Discovery token returned. Application service untested by this probe"
    if outcome=="echo" and profile=="wide" and n>32:
        return "PARTIAL","Useful GET beyond declared limit. Reconcile the configuration before credit"
    if outcome=="echo":
        return "PASS","Full token and application payload returned"
    if profile=="wide" and n>32 and code==128:
        return "PASS","4.00 with complete token for the configured permanent limit"
    if n>8 and (code==163 or (profile=="common" and code==128)):
        return "PARTIAL","Token returned with a refusal. Useful completion unverified"
    return "FAIL","Response outside the selected GET or limit contract"


def check_event(i,profile,event):
    require(set(event)=={"tx","rx","ns","window"} and type(event["ns"]) is int and event["ns"]>0
            and event["tx"]==packet(i).hex(),"wrong probe or time")
    require(event["rx"] is None or (type(event["rx"]) is str and len(event["rx"])<=2*65507),
            "outside IPv4 UDP datagram limit")
    packet_bytes=bytes.fromhex(event["rx"]) if event["rx"] is not None else None
    require((packet_bytes is None and event["ns"]>=WAIT)
            or (packet_bytes is not None and packet_bytes.hex()==event["rx"]),"short wait or wire recoding")
    extra=window.verify_window(event["window"],["server"])
    outcome,code=classify(packet(i),packet_bytes)
    if packet_bytes is not None and event["ns"]>WAIT:
        outcome="late"
    verdict,reason=decision(i,profile,outcome,code,extra)
    return dict(index=i,length=LENGTHS[i],discovery=i==DISCOVERY,outcome=outcome,code=code,
                verdict=verdict,reason=reason)


def review(row):
    events=row["events"]
    require(len(events)==len(LENGTHS) and (row["actor"],row["profile"]) in SERVERS,
            "missing token server probe or profile")
    require(all(e["window"]["ports"]==events[0]["window"]["ports"] for e in events),"changed socket pair")
    results=[check_event(i,row["profile"],e) for i,e in enumerate(events)]
    for i,event in enumerate(events):
        require(all(event["window"]!=prior["window"] for prior in events[:i]),
                "repeated identical closing window")
    require(sum(e["ns"]+e["window"]["ns"] for e in events)<=row["ns"],"impossible token timing")
    initial=base.token_result(dict(events=events[:6]))
    # Preserve the first reader's categories as well as the fuller parsing.
    # An Empty ACK, for instance, had been reported as an unmatched token.
    differences=[i for i,(v,original) in enumerate(zip(results[:6],initial["observations"],strict=True))
                 if v["outcome"]!=original]
    # Discovery applies to this socket and process only. A prior full
    # extension echo changes the interpretation of a subsequent Reset.
    confirmed=False
    for v in results:
        if confirmed and v["outcome"]=="reset" and v["length"]>8:
            v.update(verdict="FAIL",reason="Reset after earlier extended-token recognition on the same endpoint")
        confirmed |= (v["length"]>8 and v["code"] is not None and not events[v["index"]]["window"]["extra"]
                      and v["outcome"]!="late")
    return dict(initial=initial,differences=differences,results=results)


def trial(row,cmd):
    start=clock()
    row["events"]=[]
    with window.b.server(cmd,{}) as port,window.b.datagram_socket() as sock:
        sock.connect((window.b.LOOPBACK,port))
        for i in range(len(LENGTHS)):
            tx=packet(i)
            begin=clock()
            require(sock.send(tx)==len(tx),"short request")
            rx=None
            while (left:=WAIT-(clock()-begin))>0:
                sock.settimeout(left/1e9)
                try:
                    rx=sock.recv(65535).hex()
                    break
                except TimeoutError:
                    continue
            event=dict(tx=tx.hex(),rx=rx,ns=clock()-begin)
            row["events"].append(event)
            event["window"]=window.observe({"server":(sock,port)})
    row["ns"]=clock()-start
