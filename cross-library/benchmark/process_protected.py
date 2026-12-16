"""Recheck archived public RFC 8613 C.1 fixtures without running any endpoints."""
from hashlib import sha256

import oscore_qblock1 as oracle
import process_audit as state
import process_cap as cap
from replay import require

BLOCK="OSCORE transfer"
STATE="OSCORE state"
Q="Protected Q-Block1"
FAULT="OSCORE counter"
MODES=("dtls-reconnect","drop-reply","duplicate-request")
PAIRS=("coaptic->coaptic","coaptic->libcoap","libcoap->coaptic")
SIZE=len(cap.LARGE)
BODY_DIGEST=sha256(cap.LARGE).hexdigest()


def error(result,budget,seen):
    cap.relay.process_time(result,budget)
    require(set(result)=={"event","message","schema","exit_code","host_total_ns","host_total_us"}
            and result["schema"]=="coaptic-peer/2" and result["event"]=="error"
            and type(result["exit_code"]) is int and result["exit_code"]==1
            and result["message"]=="request timed out" and result["host_total_ns"]>=budget*1_000_000,
            "wrong error or insufficient host time")
    unique(result,seen)


def unique(result,seen):
    key=cap.methods.old.digest(result)
    require(key not in seen,"copied application receipt")
    seen.add(key)


def response(result,peer,code,body,budget,seen,span=0,echo=0):
    cap.relay.response(result,peer,code,body,budget,echo_retries=echo)
    require(span<=result["elapsed_ns"]<=budget*1_000_000,"wrong protected exchange duration")
    unique(result,seen)


def actions(c_server,mode):
    if c_server:
        # A duplicated request is followed by a separate protected response
        # and an additional unprotected 4.01, both visible before the client ACK.
        first=["request0","empty0","reply0","ack0"]
        if mode=="duplicate-request":
            first.insert(3,"extra")
        return [first+["request1","empty1","reply1","ack1"]]
    base=["request0","reply0","request1","reply1"]
    if mode=="duplicate-request":
        return [base[:pos]+["again"]+base[pos:] for pos in (2,3)]
    if mode=="drop-reply":
        return [base[:2]+["retry","again"]+base[2:]]
    return [base]


def inner_request(raw,post,c_client,n,tag):
    m=oracle.incoming(raw)
    first=101 if post and not c_client else 100
    require(int(m.mtype)==0 and int(m.code)==2 and len(m.token)==((1 if not n else 7) if c_client else 8)
            and m.opt.oscore==bytes([9,first+n]) and [int(o.number) for o in m.opt.option_list()]==[9],
            "wrong protected request header")
    inner,_=oracle.request_plain(raw)
    opts=([11,12,27,60] if post else [11,23] if n else [11])+([292] if c_client else [])
    values=list(inner.opt.option_list())
    require([int(o.number) for o in values]==opts and int(inner.code)==(2 if post else 1)
            and inner.opt.uri_path==("upload" if post else "large",),"different protected operation")
    if c_client:
        current=values[-1].value
        require(len(current)==4 and (not n or tag==current),"changed protected Request-Tag")
        tag=current
    if post:
        require(inner.opt.block1==(n,n==0,6) and inner.opt.size1==SIZE and int(inner.opt.content_format)==42
                and inner.payload==cap.LARGE[n*1024:(n+1)*1024],"different Block1 data")
    else:
        require((not n or inner.opt.block2==(1,False,6)) and not inner.payload,"different Block2 GET")
    return m,tag


def inner_response(raw,req,post,c_server,n,etag):
    m=oracle.incoming(raw)
    ref=oracle.incoming(req)
    require(int(m.mtype)==(0 if c_server else 2) and int(m.code)==68 and m.token==ref.token
            and (c_server or m.mid==ref.mid) and [int(o.number) for o in m.opt.option_list()]==[9]
            and m.opt.oscore==b"","different protected response")
    inner=oracle.response_plain(raw,req)
    opts=[int(o.number) for o in inner.opt.option_list()]
    if post:
        final_omitted=c_server and n==1
        require(int(inner.code)==(65 if n else 95) and not inner.payload
                and opts==([] if final_omitted else [27])
                and (final_omitted or inner.opt.block1==(n,n==0,6)),"wrong Block1 result")
    else:
        require(int(inner.code)==69 and inner.opt.block2==(n,n==0,6)
                and opts==([4,12,14,23,28] if c_server else [4,23])
                and inner.payload==cap.LARGE[n*1024:(n+1)*1024] and len(inner.opt.etag)==(1 if c_server else 4)
                and (not n or etag==inner.opt.etag),"changed Block2 representation")
        if c_server:
            require(inner.opt.size2==SIZE and int(inner.opt.content_format)==42 and inner.opt.max_age==60,
                    "wrong protected response metadata")
        etag=inner.opt.etag
    return m,etag


def layout(trace,c_server,mode):
    def event(step):
        sender="request" if step.startswith(("request","ack","retry")) else "response"
        edit="duplicate" if step=="request0" and mode=="duplicate-request" else (
            "drop" if mode=="drop-reply" and step==("empty0" if c_server else "reply0") else "forward")
        return sender,edit
    actual=[(r["direction"],r["action"]) for r in trace]
    candidates=[steps for steps in actions(c_server,mode) if actual==list(map(event,steps))]
    require(len(candidates)==1,"wrong protected fault layout")
    return candidates[0]


def wire_check(trace,c_client,c_server,post,mode,seen):
    require(type(trace) is list and 4<=len(trace)<=9,"wrong block trace length")
    steps=layout(trace,c_server,mode)
    owner=cap.separate.topology(trace,False)
    first=trace[0]["time_ns"]
    last=0
    raw={}
    parsed={}
    events=[]
    tag=etag=None
    for row,step in zip(trace,steps,strict=True):
        a,b,r=("client","server","back") if row["direction"]=="request" else ("server","client","front")
        require(set(row)==cap.FIELDS and cap.same([row[k] for k in ("source","destination","relay")],
                [owner[a],owner[b],owner[r]]) and type(row["time_ns"]) is int and row["time_ns"]>last
                and type(row["hex"]) is str and 8<=len(row["hex"])<=2944,"wrong encrypted trace custody")
        last=row["time_ns"]
        w=bytes.fromhex(row["hex"])
        require(w.hex()==row["hex"]==row["forwarded_hex"],"changed protected packet")
        raw[step]=w
        if step.startswith("request"):
            n=int(step[-1])
            parsed[step],tag=inner_request(w,post,c_client,n,tag)
            if n:
                prev=parsed["request0"]
                require(prev.mid!=parsed[step].mid and (prev.token!=parsed[step].token)==c_client,
                        "wrong continuation identity")
        elif step.startswith("reply"):
            n=int(step[-1])
            parsed[step],etag=inner_response(w,raw["request"+str(n)],post,c_server,n,etag)
            if n:
                require(parsed[step].mid!=parsed["reply0"].mid,"wrong response MID")
        elif step.startswith(("empty","ack")):
            peer=("request" if step.startswith("empty") else "reply")+step[-1]
            require(w==b"\x60\x00"+raw[peer][2:4],"mismatched Empty ACK")
        elif step=="extra":
            m=oracle.incoming(w)
            req=parsed["request0"]
            require(int(m.mtype)==2 and m.mid==req.mid and m.token==req.token and int(m.code)==129
                    and [int(o.number) for o in m.opt.option_list()]==[14] and m.opt.max_age==0
                    and m.payload==b"Replay detected","different extra unprotected response")
        else:
            require(w==raw["request0" if step=="retry" else "reply0"],"changed request or response retry")
        events.append(dict(step=step,direction=row["direction"],action=row["action"],length=len(w),
                           wire_sha256=sha256(w).hexdigest(),ns=last-first))
    times=tuple(t["ns"] for t in events)
    require(times not in seen,"repeated protected trace times")
    seen.add(times)
    return owner,events


def check_backoff(times):
    """Apply the protected Q-Block2 capture tolerances to this same UDP profile."""
    gaps=[b-a for a,b in zip(times,times[1:])]
    for i,gap in enumerate(gaps):
        scale=1<<i
        require(1_950_000_000*scale<=gap<=3_250_000_000*scale
                and abs(gap-gaps[0]*scale)<=25_000_000*scale+100_000_000,
                "protected retry outside observed backoff")
    return gaps


def q_layout(mode,trace):
    # The original public-fixture oracle authenticates the blocks. The
    # independent archive check also requires the exact scheduled flight.
    request=("request","forward",2)
    ack=("response","forward",0)
    created=("response","forward",68)
    lost=("response","drop",68)
    finish=("request","forward",0)
    base=[request,ack,request,ack]
    if mode=="wrong-key":
        expected=[request,("response","forward",128)]
    elif mode=="drop-permanent":
        require(len(trace) in (6,7),"unexpected Created retry count")
        expected=base+[lost]*(len(trace)-4)
    else:
        expected=([("request","drop",2)] if mode=="drop-request" else [])+base
        if mode=="drop-once":
            expected.append(lost)
        expected.extend((created,finish))
    require([(r["direction"],r["action"],int(r["hex"][2:4],16)) for r in trace]==expected,
            "different protected Q flight or extra packet after settlement")
    if mode=="drop-request":
        return check_backoff([r["time_ns"] for r in trace[:2]])
    return check_backoff([r["time_ns"] for r in trace if r["direction"]=="response" and r["hex"][2:4]=="44"])


def classic(p,e,seen):
    post=p["id"].startswith("oscore-upload-faults:")
    fn="oscore_upload_fault_workflow" if post else "oscore_block2_workflow"
    require(p["executable"]=="tools/interop/run.py:"+fn
            and set(e)=={"expected_length","expected_sha256","transfers"} and len(e["transfers"])==3
            and type(e["expected_length"]) is int and e["expected_length"]==SIZE
            and e["expected_sha256"]==BODY_DIGEST,"different protected transfer")
    c_client=p["client"]=="libcoap"
    c_server=p["server"]=="libcoap"
    first,last=("created","preserved") if post else ("result","recovered")
    cases=[]
    prior=0
    ports=set()
    for mode,t in zip(MODES,e["transfers"],strict=True):
        require(set(t)=={"mode","trace","wrong_key_refusal",first,last} and t["mode"]==mode,
                "missing protected schedule")
        trace=t["trace"]
        owner,events=wire_check(trace,c_client,c_server,post,mode,seen)
        retry_ns=check_backoff([ev["ns"] for ev in events if ev["step"] in ("request0","retry")])
        endpoints={s[1] for s in owner.values()}
        require(not endpoints.intersection(ports) and trace[0]["time_ns"]>=prior,
                "non-fresh protected sockets or overlapping transfers")
        ports.update(endpoints)
        response(t[first],p["client"],65 if post else 69,b"" if post else cap.LARGE,6500,seen,events[-1]["ns"])
        error(t["wrong_key_refusal"],500,seen)
        response(t[last],p["client"],69,b"1:1" if post else cap.LARGE,6000,seen)
        prior=max(trace[-1]["time_ns"],prior+t[first]["host_total_ns"])
        prior+=t["wrong_key_refusal"]["host_total_ns"]+t[last]["host_total_ns"]
        cases.append(dict(mode=mode,events=events,retry_ns=retry_ns,
                          trace_sha256=cap.methods.old.digest(trace),result_ns=t[first]["elapsed_ns"],
                          host_ns=[t[k]["host_total_ns"] for k in (first,"wrong_key_refusal",last)]))
    return cases


def server_metadata(ready,server):
    c=server=="libcoap"
    port=ready["port"]
    expected=dict(schema="coaptic-peer/2",peer=server,stack="libcoap 4.3.5b" if c else "coaptic OSCORE",
                  port=port,event="ready",transport="oscore")
    if c:
        expected["libcoap_patch_sha256"]="none"
    require(type(port) is int and 0<port<65536 and cap.same(expected,ready),"wrong OSCORE server")
    return ["127.0.0.1",port]


def sequence(trace,server,ports,seen):
    require(type(trace) is list and 1<=len(trace)<=12,"wrong protected exchange size")
    owner={"server":server}
    previous=0
    events=[]
    for r in trace:
        a,b,c=("client","server","back") if r["direction"]=="request" else ("server","client","front")
        require(set(r)==cap.FIELDS and r["direction"] in ("request","response")
                and type(r["time_ns"]) is int and r["time_ns"]>previous
                and type(r["hex"]) is str and 8<=len(r["hex"])<=2944,"wrong protected relay entry")
        data=bytes.fromhex(r["hex"])
        require(data.hex()==r["hex"]==r["forwarded_hex"],"altered protected datagram")
        for name,field in zip((a,b,c),("source","destination","relay"),strict=True):
            value=r[field]
            require(type(value) is list and len(value)==2 and state.socket_port(value)
                    and owner.setdefault(name,value)==value,"different protected endpoint")
        previous=r["time_ns"]
        events.append(dict(direction=r["direction"],action=r["action"],length=len(data),
                           wire_sha256=sha256(data).hexdigest(),ns=previous-trace[0]["time_ns"]))
    sockets={s[1] for s in owner.values() if s!=server}
    require(len(sockets)==len(owner)-1 and not sockets.intersection(ports),"reused protected socket")
    ports.update(sockets)
    if len(events)>1:
        times=tuple(v["ns"] for v in events)
        require(times not in seen,"copied protected relay intervals")
        seen.add(times)
    return owner,events


def state_readback(p,e,seen):
    require(set(e)=={"server","fixture_context","traces","results","plaintext_refusal"}
            and e["fixture_context"]=="RFC 8613 C.1; client sequences 0,100,200,300,400"
            and type(e["results"]) is list and type(e["traces"]) is list and len(e["traces"])==5,
            "wrong protected state fixture")
    name,client=p["server"],p["client"]
    server=server_metadata(e["server"],name)
    c=name=="libcoap"
    unprotected=e["plaintext_refusal"]
    body=b"Unauthorized" if c else bytes.fromhex("a2206c556e617574686f72697a6564231881")
    response(unprotected,client,129,body,6000,seen)
    ports=set()
    earliest=0
    steps=[]
    for j,(trace,r,step) in enumerate(zip(e["traces"],e["results"],state.STEPS,strict=True)):
        _,events=sequence(trace,server,ports,seen)
        if j==4:
            earliest+=unprotected["host_total_ns"]
        require(trace[0]["time_ns"]>=earliest,"protected state receipts overlap")
        span=events[-1]["ns"]
        if j==2:
            error(r,1500,seen)
            require(span<=r["host_total_ns"],"protected state control outside process")
        else:
            response(r,client,step[3],step[4],6000,seen,span,echo=int(j==0 and c))
        earliest=max(earliest+r["host_total_ns"],trace[-1]["time_ns"])
        steps.append(dict(events=events,trace_sha256=cap.methods.old.digest(trace),host_ns=r["host_total_ns"],
                          result_ns=r.get("elapsed_ns"),code=r.get("code"),echo=r.get("echo_retries")))
    state.verify_state(e,name,client)
    return [dict(mode="state",steps=steps,unprotected_host_ns=unprotected["host_total_ns"])]


def counter(p,e,seen):
    # Only two application receipts remain. Earlier effects and the
    # internal refusal mechanism cannot be attributed independently.
    require(set(e)=={"accepted_trace","accepted_source","replay_source","replayed_hex","replay_reply_hex",
                     "corrupted_trace","refused","final"},"different counter evidence fields")
    error(e["refused"],500,seen)
    response(e["final"],p["client"],69,b"2",6000,seen)
    first,last=e["accepted_trace"],e["corrupted_trace"]
    c=p["server"]=="libcoap"
    require(type(first) is list and type(last) is list and (len(first),len(last))==((6,2) if c else (2,1))
            and [r["action"] for r in first+last]==["forward"]*len(first)+["corrupt"]+["forward"]*(len(last)-1),
            "missing counter trace metadata")
    times=[r["time_ns"] for r in first+last]
    require(all(type(ns) is int and ns>0 for ns in times) and times==sorted(set(times))
            and times[-1]-last[0]["time_ns"]<=e["refused"]["host_total_ns"],"counter chronology")
    key=tuple(t-times[0] for t in times)
    require(key not in seen,"copied counter timing")
    seen.add(key)
    return [dict(mode="counter",retained_packets=[len(first),len(last)],timeout_ns=e["refused"]["host_total_ns"],
                 final_ns=e["final"]["host_total_ns"],result_ns=e["final"]["elapsed_ns"],value=2)]


def q_transfer(e,seen):
    require(set(e)=={"family","schedules","complete","limits","libcoap_source","server_ready",
                     "final_readback","proof"} and e["complete"] is True and e["family"]=="ipv4"
            and e["limits"]=="finite ipv4 loopback fixture; no enrollment or sustained availability"
            and e["libcoap_source"]=="851533c3cf63d16984d370ce39d586ecb3694971"
            and type(e["schedules"]) is list and len(e["schedules"])==6,"wrong protected Q fixture")
    server=server_metadata(e["server_ready"],"libcoap")
    cases=[]
    ports=set()
    earliest=0
    for i,(mode,t) in enumerate(zip(oracle.MODES,e["schedules"],strict=True)):
        require(set(t)=={"mode","sequence_start","before","endpoints","result","after","trace","proof"}
                and t["mode"]==mode,"wrong Q schedule")
        trace=t["trace"]
        owner,events=sequence(trace,server,ports,seen)
        require(cap.same(t["endpoints"],{k:owner[k] for k in ("front","back","server")}),
                "wrong protected Q relay")
        retry_ns=q_layout(mode,trace)
        before,after=((0,1),(1,2),(2,3),(3,4),(4,4),(4,5))[i]
        response(t["before"],"coaptic",69,f"{before}:{before}".encode(),6000,seen,echo=int(i==0))
        response(t["after"],"coaptic",69,f"{after}:{after}".encode(),6000,seen)
        r=t["result"]
        if i in (3,4):
            error(r,700 if i==4 else 6500,seen)
        else:
            response(r,"coaptic",65,b"",6500,seen,events[-1]["ns"])
        earliest+=t["before"]["host_total_ns"]
        require(trace[0]["time_ns"]>=earliest,"protected readbacks overlap upload")
        earliest=max(earliest+r["host_total_ns"],trace[-1]["time_ns"])+t["after"]["host_total_ns"]
        proof=t["proof"]
        cases.append(dict(mode=mode,events=events,retry_ns=retry_ns,trace_sha256=cap.methods.old.digest(trace),
                          result_ns=r.get("elapsed_ns"),host_ns=[t[k]["host_total_ns"] for k in ("before","result","after")],
                          before=before,after=after,body=proof["body_bytes_observed"],drops=proof["dropped_authenticated_created"],
                          request_repairs=proof["request_loss_retries"],response_repairs=proof["exact_response_retries"]))
    proof=oracle.campaign_review(e)
    require(cap.same(e["proof"],proof) and proof["distinct_request_pivs"]==11
            and proof["fresh_upload_bindings"]==[201,501,801,1101,1401,1701],"different protected Q transcript")
    response(e["final_readback"],"coaptic",69,b"5:5",6000,seen)
    cases[-1]["last_readback_ns"]=e["final_readback"]["host_total_ns"]
    return cases


PLAN={
    **{prefix+":"+pair:(label,fn)
       for pair in PAIRS for prefix,label,fn in (
         ("oscore-state",STATE,"main.oscore_state"),
         ("oscore-faults",FAULT,"oscore_fault_workflow"),
         ("oscore-block2",BLOCK,"oscore_block2_workflow"),
         ("oscore-upload-faults",BLOCK,"oscore_upload_fault_workflow"))},
    "oscore-qblock1-recovery:coaptic->libcoap":(Q,"workflow"),
    "oscore-qblock1-faults:coaptic":(None,"oscore_qblock1_faults"),
    "concurrent-oscore:coaptic":(None,"concurrent_oscore_servers"),
}


def summary(name,e):
    if name.startswith("oscore-qblock1-faults:"):
        expected=dict(transfers=[dict(mode=mode,requests=n) for mode,n in zip(MODES,(2,3,2),strict=True)])
        require(cap.same(expected,e),"wrong protected Q summary")
        return expected
    states=dict(sequence0="2.05,2.05",replay_sequence0="refused,refused",sequence1="2.05,2.05")
    require(cap.same({k:v for k,v in e.items() if k not in ("ports","pids")},states),"different process statuses")
    for field in ("ports","pids"):
        values=e[field]
        require(type(values) is list and len(values)==2 and all(type(x) is int and x>0 for x in values)
                and (field!="ports" or max(values)<=65535) and len(set(values))==2,"invalid process summary")
    return dict(distinct_ports=2,distinct_processes=2,**states)


def review(data,records):
    require({k:b["suite"] for k,b in data["builds"].items()}==cap.RUNNERS,"different protected runners")
    seen=set()
    checked=set()
    result=[]
    for i,row in enumerate(data["rows"]):
        p=data["manifest"]["cases"][row["schedule"]]
        name=p["id"]
        if name not in PLAN:
            continue
        label,fn=PLAN[name]
        pair=p["client"]+"->"+p["server"]
        fixture="oscore_qblock1.py" if label==Q else "run.py"
        require(name.split(":")[1]==(pair if label else "coaptic")
                and (label or pair=="coaptic->coaptic") and p["security"]=="oscore"
                and p["transport"]=="udp" and p["address_family"]=="ipv4-loopback"
                and p["requires"]==(["libcoap-oscore"] if "libcoap" in pair else [])
                and p["executable"]=="tools/interop/"+fixture+":"+fn,"wrong protected profile")
        item=records[row["archive"]]["capture"]["cases"][row["executed"]]
        e=item["evidence"]
        shared=fn=="oscore_qblock1_faults"
        require(name==row["name"]==item["name"] and not row["linked"] and row["review"]=="Roster only"
                and row["matches"]==([108,289] if shared else [i]) and row["sha256"]==cap.methods.old.digest(e),
                "wrong protected history")
        checked.add((row["archive"],name))
        if not label:
            row.update(review="Summary only",summary=summary(name,e))
            continue
        if label==Q:
            cases=q_transfer(e,seen)
        elif label==BLOCK:
            cases=classic(p,e,seen)
        elif label==STATE:
            cases=state_readback(p,e,seen)
        else:
            cases=counter(p,e,seen)
        row.update(review=label,linked=f"#/process/protected/{len(result)}")
        result.append(dict(process=i,name=name,archive=row["archive"],cases=cases))
    require(checked=={(a,n) for a in cap.RUNNERS for n in PLAN} and len(result)==26,"missing protected histories")
    return result
