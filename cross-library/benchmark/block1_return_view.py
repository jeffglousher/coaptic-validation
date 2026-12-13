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


LIMIT_SUITE="a790b3e4f5488c06f5ce1a922d555c96ef4c8879"
LIMIT_SHA="86af14bcb938b44b049049366994f30dc62af05ce9209f57ade23ea013eaac61"
LIMIT_FINISH="4891a69e0a155cd9577db3ffd8f556ebc7d039fcf28352b9702094270afe1e06"
LIMIT_FILE="block1-size1.json.gz"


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
        if 60 in options:
            results[-1]["size1"]=int.from_bytes(options[60],"big")
    return results


def size_verdict(over,maximum):
    if overflow_verdict(over)!="PASS":
        return "FAIL"
    err=over["errors"][0]
    return "PASS" if err.get("size1")==maximum and err["step"]==64 and err["code"]=="4.13" else "FAIL"


def overflow_verdict(over):
    if not (over["step"]==64 and over["answer"]=="4.13" and over["before"]==over["after"]==0
            and len(over["errors"])==1):
        return "FAIL"
    err=over["errors"][0]
    if err["step"]!=64 or err["code"]!="4.13" or err["lane"]!=0:
        return "FAIL"
    if err["echoed"] and (not err["exact_echo"] or err["more"]):
        return "FAIL"
    return "PASS"


def post_verdict(over,budget=None):
    if overflow_verdict(over)!="PASS":
        return "NOT TESTED"
    if over["post"]!=["continue"]*15+["stored"] or over["final"]!=1:
        return "FAIL"
    if budget is None or not (0<=over["from_counter_ns"]<=over["from_refusal_ns"]<=budget):
        return "PARTIAL"
    return "PASS"


def post_result(data,events,budget=None):
    # The first PUT after the counter must be on the other port in the
    # same process. recovery() verifies the entire request sequence.
    prefix=data["step"]+3
    sent=events[prefix][1]
    over=dict(data,errors=refusals(events[:prefix]),post_errors=refusals(events[prefix:]),
              from_refusal_ns=sent-events[prefix-2][3],from_counter_ns=sent-events[prefix-1][3])
    return dict(over,post_status=post_verdict(over,budget))


def recovery(row,large,limit=False):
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
    data=fixture.overflow(exchange,limit) if large else fixture.program(exchange)
    require(pos==len(row["events"]) and row["end"]-last>=120_000_000,"wrong return bounds")
    return data


REUSE_SUITE="e775493eb4b35f5fa70ea55cafbfe7fb3bc216ea"
REUSE_SHA="6b0f677f44b1469d0f7192801471382d88d0c80be9d000735a9f582026efcf04"
REUSE_FINISH="35f025cfac12ace920524dd919cf9ee269fceb49d5e6ca4a4b1cae8cf545073a"
REUSE_FILE="block1-reuse.json.gz"


def verify_builds(plan,previous,limit=False,reuse=False):
    builds=plan["builds"]
    old,new=builds["old"],builds["new"]
    if reuse:
        import block1_refusal_build as builder
        require(new["compiler_driver"]==x.c.observe.digest(Path(builder.__file__)) and
                new["suite"]=="7a02baf201350041c94ae2c3125f1cefde08e2d3" and
                old["core"]!=new["core"] and old["control"]==new["control"] and
                new["changed"].keys()-old["changed"].keys()=={"src/storage/engine.rs"} and
                {k for k,v in old["changed"].items() if new["changed"][k]!=v}=={"src/app/tests.rs"},
                "unexpected release build")
    elif limit:
        require(new["compiler_driver"]==x.c.observe.digest(x.BASE/"block1-refusal-build-206d864.py.txt") and
                new["suite"]=="206d8647d6afc2207411ce487df8cb3bc007cccf" and
                old["core"]!=new["core"] and old["control"]==new["control"] and
                set(new["changed"])=={"src/app/mod.rs","src/app/notification_scratch_tests.rs","src/app/tests.rs"},
                "wrong size comparison")
    expected=(fixture.AFTER,fixture.LIMIT_BUILD) if limit else (fixture.control.BUILD,fixture.AFTER)
    if reuse:
        expected=fixture.LIMIT_BUILD,fixture.REUSE_BUILD
    require(old==previous and (digest(old),digest(new))==expected and
            old["sizes"]==new["sizes"] and new["control"]==fixture.control.BUILD and
            old["binary"]!=new["binary"] and new["binary"] in new["units"][fixture.build.NAME]["files"],
            "unexpected candidate identity or memory")
    for key,prior in old["units"].items():
        unit=new["units"][key]
        require(unit["fresh"] is False and prior["profile"]==unit["profile"] and
                prior["features"]==unit["features"] and prior["files"]!=unit["files"],"cached or unmatched")
    return {k:v["core"] for k,v in builds.items()}


def verify(doc,previous,limit=False,reuse=False):
    suite,finish,file,packed,policy=(LIMIT_SUITE,LIMIT_FINISH,LIMIT_FILE,LIMIT_SHA,fixture.LIMIT_POLICY) if limit else (
        SUITE,FINISH,FILE,PACKED,fixture.POLICY)
    if reuse:
        limit=True
        suite,finish,file,packed,policy=REUSE_SUITE,REUSE_FINISH,REUSE_FILE,REUSE_SHA,fixture.REUSE_POLICY
    plan,rows,end=doc["plan"],doc["windows"],doc["finish"]
    require(digest(end)==finish and end["plan"]==digest(plan) and end["hashes"]==[digest(r,True) for r in rows],
            "unrecognized return evidence")
    require(plan["suite"]==suite and plan["policy"]==policy and
            plan["order"]==list(map(list,fixture.order())) and len(rows)==26,"wrong release plan")
    builds=verify_builds(plan,previous,limit,reuse)
    x.equal(plan["reference"],pair.retry.header(suite,False),"wrong peers")
    for path,sha in plan["sources"].items():
        source=Path(__file__).with_name(path)
        if not reuse and path=="block1_refusal.py":
            source=x.BASE/("block1-refusal-a790b3e.py.txt" if limit else "block1-refusal-451e3be.py.txt")
        if path=="block1_paired.py":
            source=x.BASE/("block1-paired-25e0f37.py.txt" if reuse else "block1-paired-dbdb6f9.py.txt")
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
            data=recovery(row,kind=="overflow",limit)
            if kind=="return":
                result.update(returned=data,return_errors=errors,return_index=i)
            else:
                over=post_result(data,row["events"],policy.get("post_max_ns")) if limit else dict(data,errors=errors)
                result.update(overflow=dict(over,index=i))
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
            if limit:
                over["limit_status"]=size_verdict(over,policy["expected_limit"])
                over["observed"]=over["errors"][0].get("size1") if len(over["errors"])==1 else None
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
    result=dict(suite=suite,cores=builds,rows=list(summary.values()),file=file,sha256=packed,limits=LIMITS)
    if limit:
        result.update(policy=policy,finish=finish,servers=plan["reference"]["inputs"]["server"])
        result["servers"]={k:v for k,v in result["servers"].items() if k!="coaptic"}
        result["images"]={k:b["binary"] for k,b in plan["builds"].items()}
    return result


def latest(root):
    import block1_wait_view as wait
    before=wait.read(root/LIMIT_FILE,LIMIT_SHA)
    trial=wait.read(root/REUSE_FILE,REUSE_SHA)
    x.equal(before["plan"]["reference"]["inputs"],trial["plan"]["reference"]["inputs"],"peer drift")
    return verify(trial,before["plan"]["builds"]["new"],reuse=True)


def load(root,limit=False):
    path=root/(LIMIT_FILE if limit else FILE)
    require(path.stat().st_size<=1024**2 and sha256(path.read_bytes()).hexdigest()==(LIMIT_SHA if limit else PACKED),"wrong return archive")
    with gzip.open(path,"rb") as stream:
        raw=stream.read(3*1024**2+1)
    require(len(raw)<=3*1024**2,"return archive too large")
    import block1_wait_view as wait
    if limit:
        before=wait.read(root/wait.NEW_ARCHIVE,wait.NEW_SHA)["plan"]["build"]
        return verify(json.loads(raw),before,True)
    source=root/wait.ARCHIVE
    require(sha256(source.read_bytes()).hexdigest()==wait.SHA,"wrong readiness controls")
    with gzip.open(source,"rb") as stream:
        previous=json.loads(stream.read(5*1024**2))["plan"]["build"]
    return verify(json.loads(raw),previous)


def lines(doc):
    newer="policy" in doc
    latest=doc["file"]==REUSE_FILE
    heading="Fixed byte limit and reuse" if newer else "Storage refusal and reuse"
    lines=["## "+("Recovery after overflow" if latest else heading),"",
           f"[Raw comparison]({doc['file']}) at validation {doc['suite']}. "
           f"Old Coaptic {doc['cores']['old']}. New Coaptic {doc['cores']['new']}.", "",
           LIMITS,"",
           "Two windows of 18 attempted uploads per arm. Reuse and overflow are separate. "
           "The refusal counts include both fresh return trials. Reuse requires the expected "
           "aggregate effect counts in both orders. A refusal policy grade applies only when "
           "the competing request is refused. Overflow requires a final 4.13 without an M=1 "
           "signal or an application effect on a 4,160-byte request. An optional Block1 response must "
           "match the requested block exactly. No CPU or timing claim.","",
           "| Arm | Atomic service | Confirmed | Atomic | Refusal | Code | Refused | Echoed | Port reuse | Overflow |",
           "|---|---|---:|---:|---|---|---:|---:|---|---|"]
    for r in doc["rows"]:
        overflow=r["overflow"]
        lines.append(f"| {r['label']} | {r['service']} | {r['confirmed']}/36 | {r['atomic']}/36 | "
                     f"{r['handling']} | {', '.join(r['codes']) or '—'} | {r['rejected']} | {r['echoed']} | "
                     f"{r['reuse']} | {overflow['verdict'] if overflow else '—'} |")
    if newer:
        policy=doc["policy"]
        lines+=["",policy["obligation"]+" "+policy["applicability"],"",policy["interpretation"],"",policy["post_overflow"],"",policy.get("start_bound","No upper bound on a successful restart was set in this first run."),"",
                "| Coaptic build | Expected bytes | Size1 bytes | Limit verdict | Next sender | Last response | Final count | From refusal ms | From counter ms | Raw trial |",
                "|---|---:|---:|---|---|---|---:|---:|---:|---:|"]
        for r in doc["rows"]:
            over=r["overflow"]
            if over:
                observed=over["observed"]
                core=doc["cores"][r["actor"].split("-")[0]]
                lines.append(f"| {core} | {policy['expected_limit']} | {observed if observed is not None else 'Absent'} | "
                             f"{over['limit_status']} | {over['post_status']} | {over['post'][-1]} | {over['final']} | "
                             f"{over['from_refusal_ns']/1e6:.4f} | {over['from_counter_ns']/1e6:.4f} | {over['index']} |")
    else:
        lines+=["","The old overflow reply echoed NUM 64, M=0, SZX 2. The new one omitted that option."]
    return lines+[""]
