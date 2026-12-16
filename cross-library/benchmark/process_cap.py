"""Exact UDP-wire checks for the two retained relay-capacity histories."""
import historical_methods as methods
import process_reliability as relay
import process_separate as separate
import wire
from replay import require

RUNNERS={"process_campaign":"03403bb63f8d9ba563e955c634c0b77ecec79781",
         "candidate_process":"fd13ceb2bf5ded8a5000068a523fcf1b84ae90e5"}
RUNNER_BLOB="6d61dc910cfe45eed1cd0774994bbda1a5ccdf7b"
LABEL="Datagram cap"
MODES=("baseline","control","refusal","recovery")
LARGE=bytes(i%251 for i in range(2000))
SMALL=b"core-test-payload"
CAP=256
BUDGET=6500
OPTIONS=[(12,b"\x2a"),(14,b"\x3c")]
FIELDS={"source","destination","relay","direction","action","time_ns","hex","forwarded_hex"}
DESCRIPTION=("Silent relay datagram cap, not IP MTU discovery or adaptive shrinking;"
             " recovery uses a fresh client/relay and the same server with the cap removed.")


def same(a,b):
    return methods.old.digest(a)==methods.old.digest(b)


def header(p,e):
    v6=p["id"].startswith("ipv6-")
    family="ipv6" if v6 else "ipv4"
    require(p["id"]==("ipv6-" if v6 else "")+"relay-cap-256:coaptic->libcoap"
            and p["executable"]=="tools/interop/relay_cap.py:workflow"
            and p["client"]=="coaptic" and p["server"]=="libcoap"
            and (p["address_family"],p["transport"],p["security"])==(family+"-loopback","udp","none")
            and p["features"]==["block2","relay-datagram-cap","bounded-timeout","fresh-client-recovery"]+(["ipv6"] if v6 else [])
            and not p["requires"],"different relay cap declaration")
    require(set(e)=={"family","transport","schedules","ipv6_probe","limitation"}
            and e["family"]==family and e["transport"]=="udp" and set(e["schedules"])==set(MODES)
            and e["limitation"]==DESCRIPTION,"missing or different relay-cap schedule")
    return v6


def packet(row,owner,request,previous,cap):
    a,b,r=("client","server","back") if request else ("server","client","front")
    require(set(row)==FIELDS and row["direction"]==("request" if request else "response")
            and same([row[k] for k in ("source","destination","relay")],[owner[a],owner[b],owner[r]]),
            "changed datagram owner")
    raw=bytes.fromhex(row["hex"])
    require(type(row["time_ns"]) is int and row["time_ns"]>previous
            and raw.hex()==row["hex"]==row["forwarded_hex"] and row["action"]==
            ("drop" if cap and len(raw)>CAP else "forward"),"inconsistent datagram cap, bytes or time")
    try:
        return wire.decode(raw),raw
    except wire.Mismatch as exc:
        raise ValueError("malformed cap datagram") from exc


def check_request(msg,raw,first,initial,small,block):
    expected=[(11,b"test" if small else b"large")]+([(23,b"\x16")] if block else [])
    require(msg.type==wire.CON and msg.code==1 and len(msg.token)==8 and msg.options==expected and not msg.body,
            "different cap GET")
    if first is not None:
        if block:
            require(first.mid!=msg.mid and first.token==msg.token,"different continuation")
        else:
            require(initial==raw,"different GET retry")


def check_reply(msg,get,small,block):
    require(msg.type==wire.ACK and msg.code==69 and msg.mid==get.mid and msg.token==get.token,
            "different cap response binding")
    if small:
        require(msg.body==SMALL and msg.options==OPTIONS,"different small control")
        return ""
    tag=msg.options[0][1] if msg.options else b""
    opts=[(4,tag),*OPTIONS,(23,b"\x16" if block else b"\x0e"),(28,b"\x07\xd0")]
    require(1<=len(tag)<=8 and msg.options==opts and msg.body==LARGE[1024*block:1024*(block+1)],
            "different response representation")
    return tag.hex()


def packets(trace,owner,mode):
    small=mode=="control"
    refuse=mode=="refusal"
    capped=small or refuse
    require(len(trace) in ((4,6) if refuse else (2,) if small else (4,)),"wrong number of relay events")
    first=initial=None
    events,tags,drops=[],[],[]
    previous=0
    for j,row in enumerate(trace):
        block=0 if refuse else j//2
        request=j%2==0
        msg,raw=packet(row,owner,request,previous,capped)
        previous=row["time_ns"]
        if request:
            check_request(msg,raw,first,initial,small,block)
            if first is None:
                first,initial=msg,raw
            get=msg
        else:
            tag=check_reply(msg,get,small,block)
            if tag:
                tags.append(tag)
            if row["action"]=="drop":
                drops.append(len(raw))
        events.append(dict(direction=row["direction"],action=row["action"],length=len(raw),wire=row["hex"],
                           ns=previous-trace[0]["time_ns"]))
    require((refuse and len(drops)==len(tags)) or (not refuse and not drops and len(set(tags))<=1),
            "missing loss or mixed delivered representations")
    attempts=[e["ns"] for e in events[::2]]
    intervals=[b-a for a,b in zip(attempts,attempts[1:])] if refuse else []
    if refuse:
        require(1_950_000_000<=intervals[0]<=4_000_000_000 and all(x>=1_950_000_000 for x in intervals[1:])
                and events[-1]["ns"]<BUDGET*1_000_000,"inconsistent retry timing")
    proof=dict(cap_bytes=CAP if capped else None,complete=not refuse,delivered_bytes=0 if refuse else
               len(SMALL if small else LARGE),drops=len(drops),requests=len(attempts),response_wire_lengths=drops,
               first_retry_interval_ns=intervals[0] if refuse else None)
    return events,proof,tags,intervals


def receipt(result,mode,last):
    if mode=="refusal":
        relay.process_time(result,BUDGET)
        require(set(result)=={"schema","event","message","exit_code","host_total_ns","host_total_us"}
                and result["event"]=="error" and result["schema"]=="coaptic-peer/2"
                and type(result["exit_code"]) is int and result["exit_code"]==1
                and result["message"]=="request timed out"
                and BUDGET*1_000_000<=result["host_total_ns"]<(BUDGET+4000)*1_000_000,
                "incomplete cap timeout evidence")
    else:
        relay.response(result,"coaptic",69,SMALL if mode=="control" else LARGE,BUDGET)
        require(last<=result["elapsed_ns"]<=BUDGET*1_000_000,"cap trace duration exceeds receipt")


def campaign(p,e,seen):
    v6=header(p,e)
    server=None
    used=set()
    prior=0
    cases=[]
    for mode in MODES:
        run=e["schedules"][mode]
        require(set(run)=={"proof","trace","result","endpoints","deadline_ms"}
                and type(run["deadline_ms"]) is int and run["deadline_ms"]==BUDGET,"changed cap campaign")
        trace=run["trace"]
        require(type(trace) is list and 2<=len(trace)<=6,"missing cap trace")
        owner=separate.topology(trace,v6)
        if server is None:
            server=owner["server"]
        require(server==owner["server"] and same(run["endpoints"],{k:owner[k] for k in ("front","back","server")}),
                "changed cap endpoints")
        sockets={owner[k][1] for k in ("client","front","back")}
        require(not used.intersection(sockets),"shared client or relay across cap schedules")
        used.update(sockets)
        events,proof,tags,intervals=packets(trace,owner,mode)
        require(same(proof,run["proof"]),"changed cap proof fields")
        receipt(run["result"],mode,events[-1]["ns"])
        # In this archive each next first request is separated by at least the
        # prior host duration. These are independent clocks, not process spans.
        require(trace[0]["time_ns"]>=prior,"overlapping cap schedules")
        prior=trace[0]["time_ns"]+run["result"]["host_total_ns"]
        identity=tuple(x["ns"] for x in events)
        require(identity not in seen,"repeated cap timing history")
        receipt_id=methods.old.digest(run["result"])
        require(receipt_id not in seen,"repeated cap process receipt")
        seen.update((receipt_id,identity))
        cases.append(dict(mode=mode,events=events,proof=proof,etags=tags,retries_ns=intervals,
                          result=run["result"],budget_ms=BUDGET))
    probe=dict(sender=server,request_hex="410176608db474657374",
               response_hex="614576608dc12a213cff"+SMALL.hex()) if v6 else None
    require(same(e["ipv6_probe"],probe),"wrong cap server probe")
    return cases


def review(data,records):
    require({k:b["suite"] for k,b in data["builds"].items()}==RUNNERS,"different cap collectors")
    seen=set()
    rows=[]
    for i,r in enumerate(data["rows"]):
        p=data["manifest"]["cases"][r["schedule"]]
        if p["executable"]!="tools/interop/relay_cap.py:workflow":
            continue
        item=records[r["archive"]]["capture"]["cases"][r["executed"]]
        require(p["id"]==item["name"]==r["name"] and r["review"]=="Roster only" and not r["linked"]
                and r["sha256"]==methods.old.digest(item["evidence"]) and r["matches"]==[i],
                "different cap schedule row")
        rows.append(dict(process=i,archive=r["archive"],name=r["name"],cases=campaign(p,item["evidence"],seen)))
    expected={(a,prefix+"relay-cap-256:coaptic->libcoap") for a in methods.ARCHIVES for prefix in ("","ipv6-")}
    require(len(seen)==32 and {(r["archive"],r["name"]) for r in rows}==expected,"incomplete cap history")
    return rows
