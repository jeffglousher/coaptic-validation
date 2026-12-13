"""Independent replay of the predeclared full-body refusal and reuse checks."""
from datetime import datetime
import gzip
from hashlib import sha256
import json
from pathlib import Path

import block1_refusal as fixture
import block1_slot_view as common
from block1_refusal import pair,wire,x,require
from block1_slot_view import digest

FILE="block1-return.json.gz"
FINISH="a4b21fdfcb23d22d38ad2f6815417ff89c5062ba1fb748ebc0238d43ca275767"
PACKED="b8686d18c12e65388061306037e66895fc67b659dc0828475e8acb66505d7a3d"
SUITE="451e3bebd56b354d402a124139eef192ec31388d"
LIMITS=("Control and candidate use identical capacities per mode. A 4.13 without a Block1 hint is "
        "the selected response to exhausted atomic storage. It is a permitted policy. "
        "Both one-slot versions fail the two-upload service. The return check starts a fresh operation "
        "on the competing sender port after release. Shared data gives only aggregate effect counts.")


def refusals(events):
    results=[]
    for event in events:
        req=bytes.fromhex(event[2])
        msg=wire.decode(bytes.fromhex(event[4]),block1_response=True)
        if msg.code<128:
            continue
        options=dict(msg.options)
        results.append(dict(lane=event[0],step=pair.u.request(req)[4],code=f"{msg.code>>5}.{msg.code&31:02d}",
                            echoed=27 in options,exact_echo=options.get(27)==pair.u.request(req)[3],
                            more=wire.decode_block2(options[27])[1] if 27 in options else None))
    return results


def overflow_verdict(over):
    if not (over["step"]==64 and over["answer"]=="4.13" and over["before"]==over["after"]==0
            and len(over["errors"])==1):
        return "FAIL"
    err=over["errors"][0]
    if err["echoed"] and (not err["exact_echo"] or err["more"]):
        return "FAIL"
    return "PASS"


def recovery(row,large):
    pos=0
    last=row["ready"]
    def exchange(lane,req,step):
        nonlocal pos,last
        require(pos<len(row["events"]),"truncated return")
        sender,sent,tx,received,ack=row["events"][pos]
        pos+=1
        require(type(sender) is int and sender==lane and tx==req.hex() and bytes.fromhex(ack).hex()==ack,
                "different sender or request")
        require(type(sent) is type(received) is int and last<=sent<received<=row["end"] and
                received-sent<=pair.LIMIT,"unreachable readback")
        last=received
        return fixture.response(req,bytes.fromhex(ack),step,received-sent,large)
    data=(fixture.overflow if large else fixture.program)(exchange)
    require(pos==len(row["events"]) and row["end"]-last>=120_000_000,"wrong return bounds")
    return data


def verify_builds(plan,previous):
    builds=plan["builds"]
    old,new=builds["old"],builds["new"]
    require(old==previous and digest(old)==fixture.control.BUILD and digest(new)==fixture.AFTER and
            old["sizes"]==new["sizes"] and new["control"]==fixture.control.BUILD and
            old["binary"]!=new["binary"] and new["binary"] in new["units"][fixture.build.NAME]["files"],
            "unexpected candidate identity or memory")
    for key,prior in old["units"].items():
        unit=new["units"][key]
        require(unit["fresh"] is False and prior["profile"]==unit["profile"] and
                prior["features"]==unit["features"] and prior["files"]!=unit["files"],"cached or unmatched")
    return {k:v["core"] for k,v in builds.items()}


def verify(doc,previous):
    plan,rows,end=doc["plan"],doc["windows"],doc["finish"]
    require(digest(end)==FINISH and end["plan"]==digest(plan) and end["hashes"]==[digest(r,True) for r in rows],
            "unrecognized return evidence")
    require(plan["suite"]==SUITE and plan["policy"]==fixture.POLICY and
            plan["order"]==list(map(list,fixture.order())) and len(rows)==26,"wrong release plan")
    builds=verify_builds(plan,previous)
    x.equal(plan["reference"],pair.retry.header(SUITE,False),"wrong peers")
    for path,sha in plan["sources"].items():
        source=x.BASE/"block1-refusal-451e3be.py.txt" if path=="block1_refusal.py" else Path(__file__).with_name(path)
        require(x.c.observe.digest(source)==sha,"changed trial source")
    seen=set()
    births=[]
    last=0
    summary={k:dict(actor=k,work=[],returned=[],overflow=None) for k in fixture.ARMS}
    for i,(row,(kind,arm)) in enumerate(zip(rows,fixture.order(),strict=True)):
        actor,inputs=fixture.target(plan,arm)
        worker=row["binding"]["worker"]
        key=(worker,row["born_us"])
        ports=row["ports"]
        require([row["kind"],row["actor"],row["index"]]==[kind,arm,i] and row["complete"] is True and
                row["start"]>last and key not in seen and row["driver"]==rows[0]["driver"] and worker!=row["driver"],
                "worker or order")
        ports_set=set(ports+[row["port"]])
        require(len(ports)==3 and len(ports_set)==4 and all(type(v) is int and 0<v<65536 for v in ports_set)
                and row["owned"]==row["owned_after"]==dict(driver=sorted(ports),server=[row["port"]]),"wrong ports")
        if actor=="coaptic":
            require(row["mode"]==arm.split("-")[1] and row["observed_worker"]==worker,"wrong process mode")
        image=inputs["python_image"] if actor=="aiocoap" else inputs["server"][actor]
        require(row["binding"]["image"]==image,"worker identity")
        last=row["end"]
        seen.add(key)
        result=summary[arm]
        errors=refusals(row["events"])
        if kind in ("forward","reverse"):
            work=common.window(row,actor,inputs)
            require(len(errors)==len(work["refusals"]),"error census")
            result["work"].append(dict(work,errors=errors))
            ready=row["end"]-row["idle_ns"]-row["elapsed_ns"]
        else:
            ready=row["ready"]
            require(row["start"]<ready<last,"wrong trial clock")
            data=recovery(row,kind=="overflow")
            if kind=="return":
                result.update(returned=data,return_errors=errors,return_index=i)
            else:
                result.update(overflow=dict(data,errors=errors,index=i))
        births.append((dict(start=row["start"],ready=ready),dict(birth_us=row["born_us"])))
    common.check_births(births)
    span=datetime.fromisoformat(end["finished"])-datetime.fromisoformat(plan["started"])
    require(0<=span.total_seconds()-(last-rows[0]["start"])/pair.NS<30,"elapsed")
    for r in summary.values():
        r["label"]={"libcoap":"libcoap 4.3.5","go-coap":"Go 3.6.0","coap-rs":"coap-rs 0.29.0",
                    "aiocoap":"aiocoap 0.4.16","old-one":"Old Coaptic · 1 slot","old-two":"Old Coaptic · 2 slots",
                    "new-one":"New Coaptic · 1 slot","new-two":"New Coaptic · 2 slots"}[r["actor"]]
        over=r["overflow"]
        if over:
            over["verdict"]=overflow_verdict(over)
        r["confirmed"]=sum(t["confirmed"] for t in r["work"])
        r["atomic"]=sum(t["atomic"] for t in r["work"])
        r["missed"]=sum(t["missed"] for t in r["work"])
        r["service"]="PASS" if r["atomic"]==36 else "FAIL"
        r["reuse"]="PASS" if all(t["preserved"] and t["returned"] for t in r["returned"]) else "FAIL"
        errors=[err for t in r["work"] for err in t["errors"]]+r["return_errors"]
        r["codes"]=sorted(set(err["code"] for err in errors))
        r["rejected"]=len(errors)
        r["echoed"]=sum(t["echoed"] for t in errors)
        r["handling"]="NOT APPLICABLE" if not errors else "PASS" if all(
            err["code"]=="4.13" and not err["echoed"] and err["step"]==0 for err in errors) else "FAIL"
    return dict(suite=SUITE,cores=builds,rows=list(summary.values()),file=FILE,sha256=PACKED,limits=LIMITS)


def load(root):
    path=root/FILE
    require(path.stat().st_size<=1024**2 and sha256(path.read_bytes()).hexdigest()==PACKED,"wrong return archive")
    with gzip.open(path,"rb") as stream:
        raw=stream.read(3*1024**2+1)
    require(len(raw)<=3*1024**2,"return archive too large")
    import block1_wait_view as wait
    source=root/wait.ARCHIVE
    require(sha256(source.read_bytes()).hexdigest()==wait.SHA,"wrong readiness controls")
    with gzip.open(source,"rb") as stream:
        previous=json.loads(stream.read(5*1024**2))["plan"]["build"]
    return verify(json.loads(raw),previous)


def lines(doc):
    lines=["## Storage refusal and reuse","",
           f"[Raw comparison]({FILE}) at validation {doc['suite']}. "
           f"Old Coaptic {doc['cores']['old']}. New Coaptic {doc['cores']['new']}.", "",
           LIMITS,"",
           "Two windows of 18 attempted uploads per arm. Reuse and overflow are separate. "
           "The refusal counts include both fresh return trials. Reuse requires the expected "
           "aggregate effect counts in both orders. A refusal policy grade applies only when "
           "the competing request is refused. Overflow requires a final 4.13 without an M=1 "
           "signal or an application effect on a 4,160-byte request. An optional Block1 response must "
           "match the requested block exactly. The old overflow reply echoed NUM 64, M=0, SZX 2. "
           "The new one omitted that option. No CPU or timing claim.","",
           "| Arm | Atomic service | Confirmed | Atomic | Refusal | Code | Refused | Echoed | Port reuse | Overflow |",
           "|---|---|---:|---:|---|---|---:|---:|---|---|"]
    for r in doc["rows"]:
        overflow=r["overflow"]
        lines.append(f"| {r['label']} | {r['service']} | {r['confirmed']}/36 | {r['atomic']}/36 | "
                     f"{r['handling']} | {', '.join(r['codes']) or '—'} | {r['rejected']} | {r['echoed']} | "
                     f"{r['reuse']} | {overflow['verdict'] if overflow else '—'} |")
    return lines+[""]
