"""Predeclared discovery queries against the same five clean server images."""
from replay import require
import discovery
import wire

SERVERS = ("coaptic","libcoap","go-coap","coap-rs","aiocoap")
# "all" and "none" describe target sets for a filtering server.
QUERIES = {
    "start":("","all"),
    "exact":("href=/nested/test","one"),
    "prefix":("href=/nested*","one"),
    "equal-prefix":("href=/nested/test*","one"),
    "near":("href=/nested","none"),
    "case":("href=/Nested/test","none"),
    "any":("href=*","all"),
    "type":("rt=*","none"),
    "size":("sz=*","none"),
    "recovery":("","all"),
}
PREFS = (None,64,16)
ONE = b"</nested/test>"
MAX_BODY = len(b'</test>,</nested/test>,</large>,</.well-known/core>;ct="40"')
NS = 1_000_000_000
WINDOW = 120_000_000
POLICY = dict(id="compact-block2-1",queries={k:list(v) for k,v in QUERIES.items()},preferences=list(PREFS),
    topology="Unprotected IPv4 UDP loopback. New server per pass and client socket per transfer. Ephemeral ports.",
    workload="GET /.well-known/core with no size proposal, Block2 64 and Block2 16. "
             "Each proposed size is checked against the independent no-query directory. "
             "No caching or concurrency at the reference client.",
    order="All five actors then reverse. Rotate size order by server and reverse it on pass two. "
          "Reverse the eight interior cases for pass two. Bracket each size with two complete directories.",
    expected="One piggybacked 2.05 ACK per request with matching token and MID. "
             "Complete static link set, format 40 or absent on zero bytes, consistent entity tags, "
             "explicit Block2 when requested, size at most the proposed size and stable within the train.",
    selection="For each href query accept its exact match set or a complete directory. Require one consistent "
              "mode for the five discriminating href controls across sizes in a pass. If the server demonstrates "
              "selection on the same attribute, flag conflicting full replies for review. "
              "Keep correct selected results. Empty prefix href=* "
              "cannot distinguish fallback. Report absent rt and sz controls separately. Full unicast "
              "delivery is fallback evidence only. A partial directory is never a complete fallback.",
    observation="One outstanding GET. Retain up to four arrivals per exchange and a final bounded drain of "
                "each transfer socket before the owner recheck. ACK matching separate CON responses. Late or "
                "separate traffic requires review. Later traffic outside these windows remains unobserved.",
    estimates="Size2 on Block2 is an estimate. Record signed error in bytes against the final body. "
              "Size2 outside Block2 requires review. Use M and offset for assembly.",
    limits="Server stderr is retained as diagnostic context only. A successful short representation without an explicit requested Block2 is inconclusive for this "
           "profile. Separate responses and legal changes of final SZX require review. No default-port, "
           "parser, authenticated, multicast, native client, timing or product qualification credit. "
           "Go and coap-rs use application directories. One endpoint failing to reply is inconclusive. "
           "An incomplete baseline or recovery keeps dependent passes partial. Retain visible failures.",
    oracle="directory_oracle.grade and discovery.check_discovery",
    rfc=["7252/5.2.2","6690/2","6690/4","6690/4.1","7252/5.4.5","7252/7.1","7959/2.4","7959/4"],
    seed="Fresh four-byte job challenge, two-byte transfer index and two-byte request index. "
         "MIDs start at 0x3400 with four reserved per transfer.",
    max_body=MAX_BODY,max_blocks=4,max_arrivals=4,max_wire=2048,quiet_ns=WINDOW,wait_ns=2*NS,
    max_event_ns=5*NS,max_job_ns=900*NS,max_bytes=3*1024**2)


def schedule():
    result = []
    cases = list(QUERIES)
    for turn,actors in enumerate((SERVERS,SERVERS[::-1])):
        for actor in actors:
            offset = SERVERS.index(actor)%3
            pref = PREFS[offset:]+PREFS[:offset]
            names = cases if not turn else ["start",*cases[-2:0:-1],"recovery"]
            order = [[size,k] for size in (pref if not turn else pref[::-1]) for k in names]
            result.append(dict(actor=actor,turn=turn+1,index=len(result),order=order))
    return result


def request(nonce,index,step,query,size,offset=None):
    require(0<=index<300 and 0<=step<4 and size in (None,16,32,64),"out of plan")
    token = bytes.fromhex(nonce)+index.to_bytes(2,"big")+step.to_bytes(2,"big")
    require(len(token)==8,"nonce width")
    mid = (0x3400+4*index+step).to_bytes(2,"big")
    opts = b""
    if query:
        text = query.encode("ascii")
        opts = (bytes([64+len(text)]) if len(text)<13 else bytes([77,len(text)-13]))+text
    if size:
        require(offset is None or offset%size==0,"unaligned continuation")
        number = step if offset is None else offset//size
        opts += wire.block2_option(number,False,{16:0,32:1,64:2}[size],15 if query else 11)
    return wire.request(".well-known/core",mid=mid,token=token,extra_options=opts)


def answer(sent,raw,step,offer,offset,late_negotiation=False):
    """Return one checked fragment. A missing train or option never earns a pass."""
    req = wire.decode(sent)
    msg = wire.decode(raw)
    wire.check((msg.type,msg.mid,msg.token)==(wire.ACK,req.mid,req.token),"response association or type")
    wire.check(msg.code==69,f"expected 2.05, received {msg.code//32}.{msg.code%32:02}")
    opts = dict(msg.options)
    wire.check(opts.keys()<={4,12,14,23,28},"response options outside fixture")
    wire.check((not msg.body and 12 not in opts) or
               (12 in opts and int.from_bytes(opts[12],"big")==40),"content format")
    block = msg.block2_fields
    size = 16<<block[2] if block else None
    if block:
        wire.check(block[0]*size==offset and len(msg.body)<=size and (step==0 or msg.body),"offset or length")
        wire.check(not step or late_negotiation or not block[1] or size==offer,"changed non-final block size")
        wire.check(offset+len(msg.body)+int(block[1])<=MAX_BODY,"directory exceeds compact fixture")
        wire.check(not offer or size<=offer,"increased block size")
    else:
        wire.check(not step and (not offer or len(msg.body)<=offer),"missing or oversized fragment")
    return dict(size=size,more=bool(block and block[1]),body=msg.body.hex(),
                etag=opts[4].hex() if 4 in opts else None,
                size2=int.from_bytes(opts[28],"big") if 28 in opts else None)


def complete(name,body):
    # Membership is order-independent. Split only after validation against
    # the compact frozen grammar, which contains no embedded comma.
    if name not in ("start","any","recovery"):
        target = ONE if QUERIES[name][1]=="one" else b""
        if body==target:
            return "Selected",None
    msg = wire.Message(wire.ACK,69,b"\0\0",b"",[(12,b"(")],body,None)
    discovery.check_discovery(msg)
    return {"start":"Baseline","any":"All targets","recovery":"Recovery"}.get(name,"Full"),sorted(
        part.decode("ascii").replace('ct="40"','ct=40') for part in body.split(b","))


def separate(raw,tx):
    if raw==wire.header(wire.ACK,0,tx[2:4]):
        return True
    try:
        msg = wire.decode(raw)
    except wire.Mismatch:
        return False
    return msg.type in (wire.CON,wire.NON) and msg.token==tx[4:12] and msg.code>>5 in (2,4,5)


def inconsistent_ack(events,extra=()):
    packets = [bytes.fromhex(p["data"]) for e in events for p in e["rx"]]
    packets.extend(bytes.fromhex(p["data"]) for p in extra)
    for e in events:
        tx = bytes.fromhex(e["tx"])
        if wire.header(wire.ACK,0,tx[2:4]) not in packets:
            continue
        if any(len(raw)>=4 and raw[0]>>4==6 and raw[1] and raw[2:4]==tx[2:4] for raw in packets):
            return True
    return False


def operation(spec,pos,nonce,events):
    offer,name = spec["order"][pos]
    query = QUERIES[name][0]
    index = 30*spec["index"]+pos
    require(1<=len(events)<=4,"missing or excessive exchanges")
    size = offer
    offset = 0
    blocks = []
    outcome = dict(case=name,query=query,offer=offer,mode="Unresolved",links=None,body=None,blocks=blocks,estimate_errors=[])
    def result(verdict,reason):
        return dict(**outcome,verdict=verdict,reason=reason)
    for step,event in enumerate(events):
        tx = request(nonce,index,step,query,size,offset)
        require(event["tx"]==tx.hex(),"different challenge, order or offset")
        last = step==len(events)-1
        packets = [bytes.fromhex(item["data"]) for item in event["rx"]]
        if inconsistent_ack([event]):
            require(last,"continued after conflicting acknowledgments")
            return result("FAIL","Both Empty and piggybacked ACK for one request")
        if any(separate(raw,bytes.fromhex(prev["tx"])) for prev in events[:step+1] for raw in packets):
            require(last,"continued after separate exchange")
            return result("PARTIAL","Separate exchange requires review")
        if len(packets)!=1:
            require(last,"continued after missing or extra traffic")
            return result("FAIL","Extra traffic in exchange window") if packets else result("PARTIAL","No response observed")
        raw = packets[0]
        try:
            part = answer(tx,raw,step,size,offset,offer is None and step==1)
        except wire.Mismatch as exc:
            require(last,"continued after rejected reply")
            return result("FAIL",str(exc))
        offset += len(part["body"])//2
        blocks.append(part)
        if not last:
            require(part["more"],"continued past final block")
        elif part["more"]:
            require(len(events)==4,"omitted continuation")
            return result("FAIL","Compact directory exceeds four blocks")
        size = part["size"]
    body = b"".join(bytes.fromhex(p["body"]) for p in blocks)
    outcome["body"] = body.hex()
    outcome["estimate_errors"] = [p["size2"]-len(body) for p in blocks if p["size2"] is not None]
    if len({p["etag"] for p in blocks if p["etag"] is not None})>1:
        return result("FAIL","Different ETags in one body")
    try:
        outcome["mode"],outcome["links"] = complete(name,body)
    except wire.Mismatch as exc:
        return result("FAIL",str(exc))
    if size is None and outcome["estimate_errors"]:
        return result("PARTIAL","Size2 without Block2 requires review")
    if offer and size is None:
        return result("PARTIAL","Complete result without explicit requested Block2")
    if len({p["size"] for p in blocks})>1:
        if offer is None and blocks[0]["size"]!=blocks[1]["size"]:
            return result("PARTIAL","Late block-size negotiation requires review")
        return result("PARTIAL","Changed final SZX requires review")
    return result("PASS","Matched compact discovery profile")


def grade(spec,nonce,trials,late=None):
    require(len(trials)==len(spec["order"])==30,"missing scheduled discovery operation")
    rows = [operation(spec,i,nonce,events) for i,events in enumerate(trials)]
    if late is not None:
        for row,events,extra in zip(rows,trials,late,strict=True):
            if inconsistent_ack(events,extra):
                row.update(verdict="FAIL",reason="Both Empty and piggybacked ACK for one request")
            elif extra and row["verdict"]=="PASS":
                row.update(verdict="PARTIAL",reason="Late traffic on this transfer socket requires review")
    for row in rows:
        row["mixed"] = False
    baseline = next(r for r in rows if r["case"]=="start" and r["offer"] is None)
    for row in rows:
        if row["links"] and baseline["links"] and row["links"]!=baseline["links"]:
            row.update(verdict="FAIL",reason="Full directory differs from unblocked baseline")
    href = {"exact","prefix","equal-prefix","near","case"}
    for group in (href,{"type"},{"size"}):
        visible = [r for r in rows if r["case"] in group and r["mode"] in ("Selected","Full")]
        if len({r["mode"] for r in visible})>1:
            for r in visible:
                r["mixed"] = True
                if r["mode"]=="Full" and r["verdict"]=="PASS":
                    r.update(verdict="PARTIAL",reason="Inconsistent selection within this search attribute")
    for row in rows:
        if row["case"] in ("start","recovery") or row["verdict"]!="PASS":
            continue
        controls = [r for r in rows if r["offer"] in (None,row["offer"]) and r["case"] in ("start","recovery")]
        if any(r["verdict"]!="PASS" for r in controls):
            row.update(verdict="PARTIAL",reason="Missing successful directory or recovery control")
    return rows
