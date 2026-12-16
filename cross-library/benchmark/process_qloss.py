"""Independent replay of the retained Windows Q-Block loss schedules."""
import process_cap as cap
import qblock_campaign as q
import wire
from replay import require

LABEL="Q-Block loss"
UPLOAD="qblock1_con_loss"
CON="qblock2_con_loss"
NON="qblock2_ipv6_loss"
SINGLE="qblock2_missing"
MODES=("recovery","partial_refusal","fresh_recovery")
RUN_BLOBS={"process_campaign":"a4161f7cbbc869f55e3c8990534a4f362fbf8b0d",
           "candidate_process":"ec6084a4edf0dd6a0647d6bebedc4ece2cd4d8b1"}
PAIR="coaptic->libcoap"
GAPS={"qblock2-missing:"+pair for pair in (PAIR,"coaptic->coaptic","libcoap->coaptic")}
PLAN={**{key:SINGLE for key in GAPS},"ipv6-qblock2-loss:"+PAIR:NON,
      **{prefix+case+":"+PAIR:fn for prefix in ("","ipv6-") for case,fn in
         (("con-qblock1-loss",UPLOAD),("con-qblock2-loss",CON))}}


def profile(p):
    name=p["id"]
    fn=PLAN[name]
    v6=name.startswith("ipv6-")
    pair=name.split(":")[1]
    require(pair==p["client"]+"->"+p["server"] and p["executable"]=="tools/interop/run.py:"+fn
            and p["address_family"]==("ipv6-loopback" if v6 else "ipv4-loopback")
            and (p["transport"],p["security"],p["requires"])==("udp","none",[]),"wrong loss profile")
    return fn,v6


def capture(raw,v6,probe):
    """Check all four sockets even for dropped inputs and discovery traffic."""
    require(type(raw) is list and 4<=len(raw)<=31,"missing or unbounded Q trace")
    owner=cap.separate.topology(raw,v6)
    events=[]
    previous=0
    for row in raw:
        direction=row["direction"]
        a,b,r=("client","server","back") if direction=="request" else ("server","client","front")
        require(set(row)==cap.FIELDS and direction in ("request","response")
                and cap.same([row[k] for k in ("source","destination","relay")],[owner[a],owner[b],owner[r]])
                and type(row["time_ns"]) is int and row["time_ns"]>previous,"Q socket or timestamp mismatch")
        previous=row["time_ns"]
        require(all(isinstance(s,str) and 8<=len(s)<=2944 and bytes.fromhex(s).hex()==s
                    for s in (row["hex"],row["forwarded_hex"])),"malformed Q packet encoding")
        events.append(dict(direction=direction,action=row["action"],ns=previous-raw[0]["time_ns"],
                           wire=row["hex"],relay=row["forwarded_hex"],step="Discovery"))
    tokens,used=set(),set()
    if probe:
        # This archive has a complete 229-byte link-format response preceding /large.
        step=dict(trace=raw[:19],front=owner["front"],back=owner["back"])
        discovery=q.Exchange(step,owner["server"][1],0)
        tokens=q.discovery(discovery)
        require(not discovery.items,"unused discovery traffic")
        used=discovery.ids
    return owner,events,tokens,used


class Trace:
    def __init__(self,events,tokens,used):
        self.events=events
        self.pos=0
        self.probes=tokens
        self.used=used

    def take(self,step,direction,kind,code,*,drop=False,rewrite=False,retry=False):
        require(self.pos<len(self.events),"missing "+step)
        event=self.events[self.pos]
        self.pos+=1
        event["step"]=step
        require(event["direction"]==direction and event["action"]==("drop" if drop else "forward"),
                "wrong Q-Block loss or direction")
        raw=bytes.fromhex(event["wire"])
        msg=q.decode(raw)
        require((msg.type,msg.code)==(kind,code) and bool(msg.token)==bool(code) and msg.token not in self.probes,
                "wrong Q header or discovery token")
        transformed=raw
        if rewrite:
            # Path /large followed by Q-Block2 0/1/1024. Preserve any Request-Tag.
            prefix=b"\xb5large\xd1\x07\x0e"
            pos=4+len(msg.token)+len(prefix)
            require(raw[4+len(msg.token):pos]==prefix,"unexpected original Q-Block2 request")
            transformed=raw[:pos-1]+b"\x0c"+raw[pos:]
        require(event["relay"]==transformed.hex(),"unapproved change to Q datagram")
        if retry:
            require(self.pos>=2 and event["wire"]==self.events[self.pos-2]["wire"],"changed lost CON")
        elif kind!=wire.ACK:
            key=(direction,msg.mid)
            require(key not in self.used,"reused Q message ID")
            self.used.add(key)
        return msg

    def ack(self,msg,direction,code=0):
        reply=self.take("2.01 Created" if code else "Empty ACK",direction,wire.ACK,code)
        require(reply.mid==msg.mid and reply.token==(msg.token if code else b"") and not reply.options
                and not reply.body,"wrong Q ACK")

    def finish(self):
        require(self.pos==len(self.events),"extra Q traffic")


def upload(x,complete):
    def post(n,drop=False,retry=False):
        msg=x.take("POST block "+str(n)+(" retry" if retry else ""),"request",wire.CON,2,drop=drop,retry=retry)
        opts={11:[b"upload"],12:[b"*"],19:[b"\x0e" if n==0 else b"\x16"],60:[b"\x07\xd0"],292:[b"upload-1"]}
        require(len(msg.token)==8 and msg.options==opts and msg.body==q.BODY[n*1024:(n+1)*1024],"wrong Q upload")
        return msg
    first=post(0)
    x.ack(first,"response")
    later=post(1,drop=True)
    require(later.token==first.token,"changed Q upload token")
    post(1,drop=not complete,retry=True)
    if complete:
        x.ack(later,"response",65)
    return dict(tag=b"upload-1".hex(),etag="",delay_ns=x.events[3]["ns"]-x.events[2]["ns"],
                forwarded_body_bytes=2000 if complete else 1024)


def get(x,kind,c_client,first=None):
    initial=first is None
    msg=x.take("GET /large" if initial else "Request missing block 1","request",kind,1,rewrite=initial)
    opts={11:[b"large"],31:[b"\x0e" if initial else b"\x14"]}
    if c_client:
        tag=q.tag(msg) if initial else first.options[292]
        require(len(tag[0])==4,"wrong libcoap Request-Tag")
        opts[292]=tag
    require(not msg.body and msg.options==opts and len(msg.token)==((1 if initial else 7) if c_client else 8)
            and (initial or (msg.token!=first.token)==c_client),"wrong Q GET option or token")
    return msg


def response(x,req,n,kind,entity,c_server,*,drop=False,retry=False,gap=False):
    step=f"Block {n}"+(" retransmission" if retry else " repair" if gap else "")
    msg=x.take(step,"response",kind,69,drop=drop,retry=retry)
    tag=entity or q.etag(msg)
    opts={4:tag,28:[b"\x07\xd0"],31:[bytes([n<<4 | (12 if n<7 else 4)])]}
    if c_server:
        opts.update({12:[b"*"],14:[b"\x38" if gap else b"\x3c"]})
    require(msg.options==opts and msg.body==q.BODY[256*n:256*(n+1)] and msg.token==req.token
            and (kind!=wire.ACK or msg.mid==req.mid),"inconsistent Q-Block2 response")
    return msg,tag


def download(x,con,complete,c_client,c_server):
    first=get(x,wire.CON if con or not c_server else wire.NON,c_client)
    entity=None
    if not con and not c_server:
        x.ack(first,"response")
    for n in range(8):
        kind=wire.NON if not con else wire.CON if n else wire.ACK
        msg,entity=response(x,first,n,kind,entity,c_server,drop=n==1)
        if con and n:
            if n==1:
                response(x,first,n,kind,entity,c_server,drop=not complete,retry=True)
                if not complete:
                    break
            x.ack(msg,"request")
    if con:
        delay=x.events[3]["ns"]-x.events[2]["ns"]
    else:
        last=x.events[x.pos-1]["ns"]
        repair=get(x,wire.NON,c_client,first)
        delay=x.events[x.pos-1]["ns"]-last
        response(x,repair,1,wire.NON,entity,c_server,gap=True,drop=not complete)
    return dict(tag=first.options[292][0].hex() if c_client else "",etag=entity[0].hex(),delay_ns=delay,
                forwarded_body_bytes=2000 if complete else 256 if con else 1744)


def check_receipts(run,fn,complete,mode,elapsed,seen):
    budget=6000 if not complete else 12000 if fn==UPLOAD else 20000
    require(elapsed<budget*1_000_000,"late Q capture")
    if fn==SINGLE:
        return budget
    result=run["result"]
    require(type(run["deadline_ms"]) is int and run["deadline_ms"]==budget,"changed Q budget")
    if complete:
        code,body=(65,b"") if fn==UPLOAD else (69,q.BODY)
        cap.relay.response(result,"coaptic",code,body,budget)
        require(elapsed<=result["elapsed_ns"]<=budget*1_000_000,"Q receipt time inconsistent with capture")
    else:
        cap.relay.process_time(result,budget)
        require(set(result)=={"schema","event","message","exit_code","host_total_ns","host_total_us"}
                and result["event"]=="error" and result["schema"]=="coaptic-peer/2"
                and type(result["exit_code"]) is int and result["exit_code"]==1
                and result["message"]=="request timed out" and budget*1_000_000<=result["host_total_ns"],
                "missing Q partial timeout")
    if fn==UPLOAD:
        before=0 if mode=="recovery" else 1
        for key,n in (("before",before),("after",before+int(complete))):
            cap.relay.response(run[key],"coaptic",69,f"{n}:{n}".encode())
            require(run[key]["elapsed_ns"]<=6_000_000_000,"late counter response")
    for field in ("result","before","after"):
        if field in run:
            digest=cap.methods.old.digest(run[field])
            require(digest not in seen,"repeated Q process receipt")
            seen.add(digest)
    return budget


def check_proof(run,fn,v6,mode,owner,stats):
    proof=run["proof"]
    complete=mode!="partial_refusal"
    drops=1 if complete else 2
    endpoints={k:owner[k] for k in ("front","back","server")}
    if v6:
        endpoints.update(family="AF_INET6",v6only=[1,1])
    fields={"proof","result","deadline_ms"}
    if fn in (CON,UPLOAD):
        expected=dict(complete=complete,delivered_bytes=stats["forwarded_body_bytes"],drops=drops,
                      retransmissions=1,endpoints=endpoints)
        if fn==UPLOAD:
            fields.update(("before","after"))
            before=0 if mode=="recovery" else 1
            expected.update(accepted_before=before,accepted_after=before+int(complete),
                            handler_calls_after=before+int(complete),first_retry_interval_ns=stats["delay_ns"],
                            initial_rto_ns=[2000000000,3000000000],capture_tolerance_ns=[50000000,1000000000])
        else:
            expected.update(nstart=1,blocks=8 if complete else 1,family="ipv6" if v6 else "ipv4")
    else:
        if fn==SINGLE:
            fields={"proof"}
        else:
            fields.update(("endpoints","ownership"))
            require(cap.same([run["endpoints"],run["ownership"]],[endpoints,owner]),"wrong NON relay endpoints")
        expected=dict(missing=1,drops=drops,blocks=8 if complete else 7,szx=4)
        if complete:
            expected["length"]=2000
        else:
            expected.update(complete=False,partial_bytes=stats["forwarded_body_bytes"])
    require(set(run)==fields and cap.same(expected,{k:v for k,v in proof.items() if k!="trace"}),
            "inconsistent Q-Block proof")
    return drops


def campaign(p,e,seen):
    fn,v6=profile(p)
    if fn==SINGLE:
        schedules={"missing":{"proof":e}}
    else:
        expected={"probe","schedules"} if fn==NON else {"probe","schedules","family"}
        require(set(e)==expected and set(e["schedules"])==set(MODES)
                and (fn==NON or e["family"]==("ipv6" if v6 else "ipv4")),"missing Q schedule or wrong family")
        schedules={k:e["schedules"][k] for k in MODES}
    prior=available=0
    server=None
    used=set()
    cases=[]
    for mode,run in schedules.items():
        complete=mode!="partial_refusal"
        raw=run["proof"]["trace"]
        probe=p["client"]=="libcoap"
        try:
            owner,events,tokens,ids=capture(raw,v6,probe)
            x=Trace(events[19:] if probe else events,tokens,ids)
            stats=(upload(x,complete) if fn==UPLOAD else
                   download(x,fn==CON,complete,probe,p["server"]=="libcoap"))
            x.finish()
        except wire.Mismatch as exc:
            raise ValueError("malformed Q option") from exc
        if server is None:
            server=owner["server"]
        sockets={owner[k][1] for k in ("client","front","back")}
        require(server==owner["server"] and not sockets.intersection(used),"different server or reused Q sockets")
        used.update(sockets)
        # Archive consistency gates only. NON delay starts at the last payload of the first set.
        lower,upper=(1950000000,4000000000) if fn in (CON,UPLOAD) else (3950000000,5000000000)
        require(lower<=stats["delay_ns"]<=upper and raw[0]["time_ns"]>=prior,"inconsistent Q schedule times")
        times=tuple(t["ns"] for t in events)
        require(times not in seen,"repeated Q timing history")
        seen.add(times)
        drops=check_proof(run,fn,v6,mode,owner,stats)
        budget=check_receipts(run,fn,complete,mode,events[-1]["ns"],seen)
        if fn!=SINGLE:
            total=run["result"]["host_total_ns"]
            prior=raw[0]["time_ns"]+total
            # Counter reads are synchronous and outside the relay window.
            # Bound the earliest possible end without assuming how process
            # overhead splits before the first and after the last packet.
            start=available+(run["before"]["host_total_ns"] if fn==UPLOAD else 0)
            require(start<=raw[0]["time_ns"],"Q readbacks cannot fit between transfers")
            available=max(start+total,raw[-1]["time_ns"])
            if fn==UPLOAD:
                available+=run["after"]["host_total_ns"]
        cases.append(dict(mode=mode,budget_ms=budget,events=events,discovery=19 if probe else 0,
                          drops=drops,result=run.get("result"),before=run.get("before"),after=run.get("after"),**stats))
    if fn!=SINGLE:
        expected=dict(sender=server,request_hex="410176608db474657374",
                      response_hex="614576608dc12a213cff"+cap.SMALL.hex()) if v6 else None
        require(cap.same(expected,e["probe"]),"different Q IPv6 probe")
    return cases


def review(data,records):
    require({k:b["suite"] for k,b in data["builds"].items()}==cap.RUNNERS,"wrong Q collectors")
    rows=[]
    seen=set()
    for i,r in enumerate(data["rows"]):
        p=data["manifest"]["cases"][r["schedule"]]
        if p["id"] not in PLAN:
            continue
        item=records[r["archive"]]["capture"]["cases"][r["executed"]]
        require(r["name"]==p["id"]==item["name"] and r["review"]=="Roster only" and not r["linked"]
                and r["matches"]==[i] and r["sha256"]==cap.methods.old.digest(item["evidence"]),
                "wrong Q-Block workflow")
        rows.append(dict(process=i,archive=r["archive"],name=r["name"],cases=campaign(p,item["evidence"],seen)))
    expected={(a,name) for a in cap.RUNNERS for name in PLAN}
    require(len(rows)==len(expected)==16 and {(r["archive"],r["name"]) for r in rows}==expected
            and len(seen)==36+30+24,"missing Q-Block evidence")
    return rows
