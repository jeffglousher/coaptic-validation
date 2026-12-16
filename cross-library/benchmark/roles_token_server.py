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
            exchange="Accept a piggybacked reply or a token-correlated separate CON or NON and Empty ACK in "
            "either order within the original deadline. Acknowledge matching separate CON. Extra packets need review.",
            expected="Matched response with full token, 2.05 and qualification for /test. A correlated response "
            "to discovery demonstrates recognition, including an error. For the 32-byte configuration, "
            "over-limit requests must not be rejected as a format error. Prefer 4.00 for a permanent limit. "
            "A response to a larger token need not imply useful support at that length.",
            baseline="A default endpoint may lack this extension. Reset alone gives no positive support. "
            "A subsequent Reset after a full extension echo fails the profile. Review its cause separately.",
            limits="Stateful unprotected IPv4 UDP loopback only. Single attempt. No retransmission or proxy. "
            "Record unobserved replies, ambiguous traffic and temporary refusals separately. No memory, "
            "stateless-client, cache-lifetime, protected operation or transport-performance credit.",
            rfc=["8974/2.1","8974/2.2.2","7252/4.2","7252/5.2.2","7252/5.2.3","7252/5.3.2"])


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
        if raw[0]>>4 not in (4,5,6) or (raw[0]>>4==6 and raw[2:4]!=tx[2:4]) or tok!=expected:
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


def reaction(tx,raw):
    if len(raw)>=4 and raw[0]>>4==4:
        # Separate CON carries a response with the request token. A
        # different or malformed message cannot earn a successful ACK.
        return (b"\x60\x00" if classify(tx,raw)[1] is not None else b"\x70\x00")+raw[2:4]
    return None


def needs_companion(tx,raw):
    return raw==b"\x60\x00"+tx[2:4] or (len(raw)>=4 and raw[0]>>4 in (4,5)
                                       and classify(tx,raw)[1] is not None)


def check_event(i,profile,event):
    tx=packet(i)
    require(set(event)=={"tx","rx","ns","series","span_ns","window"}
            and event["tx"]==tx.hex(),"wrong probe")
    series,span=event["series"],event["span_ns"]
    require(type(event["ns"]) is type(span) is int and span>=event["ns"]>0 and len(series)<=2,
            "missing or impossible transaction duration")
    frames=[]
    previous=0
    for e in series:
        require(set(e)=={"packet","at","action","end"} and type(e["at"]) is type(e["end"]) is int
                and previous<=e["at"]<=e["end"]<=span and type(e["packet"]) is str
                and len(e["packet"])<=2*65507,"outside IPv4 UDP datagram or timeline limit")
        raw=bytes.fromhex(e["packet"])
        action=reaction(tx,raw)
        require(raw.hex()==e["packet"] and e["action"]==(action.hex() if action else None),
                "changed wire or separate response acknowledgement")
        frames.append(raw)
        previous=e["end"]
    if series:
        require(event["rx"]==series[0]["packet"] and event["ns"]==series[0]["at"],"different first reply")
        companion=needs_companion(tx,frames[0])
        require((len(series)==2 and companion) or (len(series)==1 and (not companion or span>=WAIT)),
                "missing wait or unexpected response")
    else:
        require(event["rx"] is None and event["ns"]==span and span>=WAIT,"short wait or missing reply")
    extra=window.verify_window(event["window"],["server"])
    empty=b"\x60\x00"+tx[2:4]
    payloads=[raw for raw in frames if raw!=empty]
    separate=bool(payloads and len(payloads[0])>=4 and payloads[0][0]>>4 in (4,5))
    outcome,code=classify(tx,payloads[0] if payloads else empty if frames else None)
    if len(series)==2 and (frames.count(empty)!=1 or not separate):
        return dict(index=i,length=LENGTHS[i],discovery=i==DISCOVERY,outcome="ambiguous",code=None,
                    verdict="PARTIAL",reason="Unexpected response sequence. Review both packets")
    if series and series[-1]["end"]>WAIT:
        outcome="late"
    verdict,reason=decision(i,profile,outcome,code,extra)
    if separate and empty not in frames and verdict=="PASS":
        verdict,reason="PARTIAL","Separate reply seen without original Empty ACK within the window"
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
    require(sum(e["span_ns"]+e["window"]["ns"] for e in events)<=row["ns"],"impossible token timing")
    initial=base.token_result(dict(events=events[:6]))
    # Preserve the first reader's categories as well as the fuller parsing.
    # An Empty ACK, for instance, had been reported as an unmatched token.
    differences=[i for i,(v,original) in enumerate(zip(results[:6],initial["observations"],strict=True))
                 if v["outcome"]!=original]
    # Discovery applies to this socket and process only. A prior full
    # extension echo changes the interpretation of a subsequent Reset.
    require(type(row["ns"]) is int and 0<row["ns"]<247_000_000_000,
            "outside the default exchange lifetime")
    confirmed=False
    generated={}
    for v,event in zip(results,events,strict=True):
        # Only the server's CON/NON responses allocate sender MIDs.
        # An ACK or Reset echoes the other direction's MID. A duplicate
        # in one exchange is different from reuse for another token.
        for e in event["series"]:
            raw=bytes.fromhex(e["packet"])
            if len(raw)<4 or raw[0]>>4 not in (4,5) or classify(packet(v["index"]),raw)[1] is None:
                continue
            first=generated.setdefault(raw[2:4],v["index"])
            if first!=v["index"]:
                v.update(verdict="FAIL",reason="Separate response MID reused across exchanges")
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
            series=[]
            while len(series)<2 and (left:=WAIT-(clock()-begin))>0:
                sock.settimeout(left/1e9)
                try:
                    raw=sock.recv(65535)
                except TimeoutError:
                    continue
                at=clock()-begin
                action=reaction(tx,raw)
                if action:
                    require(sock.send(action)==len(action),"short acknowledgement")
                series.append(dict(packet=raw.hex(),at=at,action=action.hex() if action else None,end=clock()-begin))
                if not needs_companion(tx,raw):
                    break
            span=clock()-begin
            event=dict(tx=tx.hex(),rx=series[0]["packet"] if series else None,
                       ns=series[0]["at"] if series else span,series=series,span_ns=span)
            row["events"].append(event)
            event["window"]=window.observe({"server":(sock,port)})
    row["ns"]=clock()-start
