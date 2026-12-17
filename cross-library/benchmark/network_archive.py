"""Replay two historical loopback loss schedules and six process-server uploads."""
from collections import Counter
from hashlib import sha256
import json

import block1_server as atomic
import check_link
from edhoc_archive import ARCHIVE
import link_schedule as driver
import network_sources as source
import process_inventory
from replay import require


LABEL="Loopback loss and recovery"
ATOMIC="Earlier atomic uploads"
KEYS=("initial_link_schedule","link_schedule")
CASES=tuple(driver.POLICY["cases"])
NAMES=("First","Repeat")
MODES={"gap":"R-BLOCK1-GAP","reduce":"P-BLOCK1-REDUCE"}
PEERS=driver.STACKS


def digest(row):
    return sha256(json.dumps(row,sort_keys=True,allow_nan=False).encode()).hexdigest()


def peers(common):
    for name in PEERS:
        actor=common["implementations"][name]
        path,newlines,stamp=source.ADAPTERS[name]
        require(actor["bundled_adapter"] is True and actor["receipt_control"]["status"]=="PASS",
                "unverified adapter")
        yield name,dict(version=actor["observed_version"],image=actor["executable_sha256"],
                        adapter=actor["bundled_adapter_source_sha256"],git_sha256=stamp,path=path,
                        newlines=newlines,configuration=actor["configuration"])


def action(case,n,leg):
    if leg=="fresh":
        return "fresh GET"
    if case==driver.REQUEST:
        return "dropped request" if n==0 else "identical retry" if n==1 else "retry exchange"
    if case==driver.RESPONSE:
        return "dropped ACK" if n==2 else "identical retry" if n==3 else "initial exchange" if n<2 else "retry exchange"
    return {10:"hold NUM 2",11:"inject old NUM 0 ACK",12:"release NUM 2"}.get(n,"Block2")


def leg(row,which):
    item=row[which]
    packets=item["datagrams"]
    start=item["start_ns"]
    datagrams=[]
    for n,p in enumerate(packets):
        wire=bytes.fromhex(p["hex"])
        a=action(row["case"],n,which)
        if which=="trial" and row["case"]==driver.STALE and len(packets)==5 and n==4:
            a="invalid M before injection"
        datagrams.append(dict(direction=p["direction"],from_leg_start_ns=p["ns"]-start,
                              code=f"{wire[1]//32}.{wire[1]%32:02d}",size=len(wire),
                              sha256=sha256(wire).hexdigest(),action=a))
    reply=item.get("client_stdout")
    size=0
    if reply is not None:
        parts=reply.split()
        require(len(parts)==3 and parts[0]=="RESULT" and int(parts[1])==69
                and item["client_exit"]==0,"wrong completion")
        payload=bytes.fromhex(parts[2])
        expected=driver.wire.LARGE_BODY if which=="trial" and row["case"]==driver.STALE else b"qualification"
        require(payload==expected,"incorrect client result")
        size=len(payload)
    return dict(duration_ns=item["end_ns"]-start,datagrams=datagrams,client_exit=item.get("client_exit"),
                diagnostic=item.get("client_diagnostic"),stdout_class=item.get("stdout_class"),
                verified_bytes=size,sha256=digest(item))


def project(i,j,row):
    case=row["case"]
    key=KEYS[i]
    result=row["outcome"]
    r=row["trial"]
    trial=leg(row,"trial")
    fresh=leg(row,"fresh")
    sent=trial["datagrams"]
    reached=len(sent)>5 if case==driver.STALE else True
    retry=wait=stop=None
    if case==driver.STALE:
        if not reached:
            require(row["client"]=="go-coap" and r["error"]=="Block2 request must clear M",
                    "unexplained early stop")
        elif "quiet_end_ns" in r:
            wait=r["quiet_end_ns"]-r["datagrams"][11]["ns"]
            if "exit_observed_ns" in r:
                stop=r["exit_observed_ns"]-r["datagrams"][11]["ns"]
                require(trial["client_exit"]==1 and trial["stdout_class"]=="none"
                        and trial["diagnostic"]=="other","changed exit evidence")
    else:
        retry=sent[1 if case==driver.REQUEST else 3]["from_leg_start_ns"]-sent[0]["from_leg_start_ns"]
    exit_flag=r.get("error")==driver.EARLY_EXIT
    require(exit_flag==(row["client"]=="coap-rs" and case==driver.STALE),"early exit marker")
    live_lead=r["datagrams"][11]["ns"]-r["alive_before_ns"] if "alive_before_ns" in r else None
    verified=bool(trial["verified_bytes"])
    require(verified==(result["status"]=="PASS") and fresh["verified_bytes"]==13
            and result.get("fault_reached",reached) is reached
            and result.get("useful",int(verified)+1)==int(verified)+1,"different trial or recovery count")
    return dict(case=case,client=row["client"],server=row["server"],original=result,
                status=result["status"],fault_reached=reached,fresh_status="PASS",retry_ns=retry,
                quiet_after_injection_ns=wait,exit_observed_after_injection_ns=stop,
                early_exit_reported=exit_flag,live_poll_before_injection_ns=live_lead,
                between_legs_ns=row["fresh"]["start_ns"]-r["end_ns"],
                trial=trial,fresh=fresh,evidence=f"../results.json#/{key}/rows/{j}",sha256=digest(row))


def uploads(section,grades):
    for name in atomic.PEERS:
        for mode in atomic.MODES:
            r=section["rows"][name][mode]
            result=grades[name][mode]
            steps=[]
            counter=iter(result["counts"])
            for j,(planned,e) in enumerate(zip(atomic.schedule(mode),r["events"],strict=True)):
                request,expected,counts,block=planned
                replies=[bytes.fromhex(p["data"]) for p in e["replies"]]
                responses=[atomic.wire.decode(p,block1_response=True) for p in replies]
                echoes=[next((int.from_bytes(v,"big") for n,v in p.options if n==27),None) for p in responses]
                value=next(counter) if counts is not None else None
                require(value is None or (not e["timeout"] and responses[-1].code==69
                        and responses[-1].body==value.encode("ascii")),"unmatched counter response")
                steps.append(dict(expected=expected,expected_count=counts.decode() if counts else None,
                    observed_count=value,request_block1=block,response_block1=echoes,
                    response_body_lengths=[len(p.body) for p in responses],
                    request_length=len(request),request_sha256=sha256(request).hexdigest(),
                    method="GET" if request[1]==1 else "POST",response_codes=[p[1] for p in replies],
                    response_ns=[p["ns"] for p in e["replies"]],response_sha256=[sha256(p).hexdigest() for p in replies],
                    elapsed_ns=e["elapsed"],client_acked_separate_con=e["ack"] is not None,timeout=e["timeout"],
                    findings=[msg for pos,msg in result["issues"] if pos==j]))
            require(next(counter,None) is None,"extra counter result")
            yield dict(server=name,mode=mode,case=MODES[mode],result=result,steps=steps,sha256=digest(r),
                       evidence=f"../results.json#/atomic_server/rows/{name}/{mode}")


def collect(archive):
    # The pinned verifier checks packet bytes, endpoint tuples, clocks, fresh
    # client receipts, cross-capture uniqueness and the complete ordered grid.
    _,grades=check_link.verify(archive)
    common=archive["candidate_common"]
    versions=dict(peers(common))
    policy=driver.POLICY
    runs=[]
    for i,key in enumerate(KEYS):
        data=archive[key]
        require(data["runner"]==source.RUNNERS[i] and data["identity"]["build"]==dict(commit=source.BUILD,dirty=False)
                and data["identity"]["core"]["dirty"] is False,"unexpected network build")
        cases=[project(i,j,r) for j,r in enumerate(data["rows"])]
        require(Counter(r["status"] for r in cases)==({"PASS":52,"FAIL":4,"PARTIAL":4} if not i else
                {"PASS":52,"FAIL":8}) and sum(r["fault_reached"] for r in cases)==56,"wrong loss roster")
        runs.append(dict(label=NAMES[i],runner=data["runner"],source=key,sha256=check_link.DIGESTS[key],
                         sources=data["sources"],cases=cases))
    servers=archive["atomic_server"]
    process=process_inventory.inputs(archive,"candidate_process")
    return dict(archive=ARCHIVE,suite=source.BUILD,core=common["coaptic_checkout"]["candidate_commit"],
                policy=policy,versions=versions,runs=runs,environment=common["environment"],
                timer=dict(version=source.VERSION,go_sum=source.H1,sources=source.GO_DIGESTS),
                atomic=dict(inputs=process,runner=servers["runner"],policy=servers["profile"],sources=servers["sources"],
                            sha256=check_link.DIGESTS["atomic_server"],rows=list(uploads(servers,grades))))


def indexed(data):
    for i,run in enumerate(data["runs"]):
        for j,r in enumerate(run["cases"]):
            yield run,r,f"#/network/runs/{i}/cases/{j}"


def exports(data,csv_text):
    cases=[]
    packets=[]
    for run,r,ptr in indexed(data):
        key=dict(acquisition=run["label"],collector=run["runner"],case=r["case"],client=r["client"],server=r["server"])
        cases.append(dict(key,**{k:r[k] for k in ("status","fault_reached","fresh_status","retry_ns","quiet_after_injection_ns",
                         "exit_observed_after_injection_ns","early_exit_reported","live_poll_before_injection_ns",
                         "between_legs_ns","evidence","sha256")},useful_bytes=r["trial"]["verified_bytes"],
                         fresh_bytes=r["fresh"]["verified_bytes"],client_exit=r["trial"]["client_exit"],pointer=ptr))
        for leg in ("trial","fresh"):
            for k,p in enumerate(r[leg]["datagrams"]):
                packets.append(dict(key,leg=leg,index=k,**p,pointer=f"{ptr}/{leg}/datagrams/{k}",
                                    evidence=r["evidence"]+f"/{leg}/datagrams/{k}"))
    steps=[]
    for i,r in enumerate(data["atomic"]["rows"]):
        for j,s in enumerate(r["steps"]):
            fields={k:json.dumps(v) if type(v) is list else v for k,v in s.items()}
            steps.append(dict(server=r["server"],case=r["case"],step=j,**fields,
                              pointer=f"#/network/atomic/rows/{i}/steps/{j}",evidence=r["evidence"]+f"/events/{j}"))
    return {"loopback-faults.csv":csv_text(cases),"loopback-packets.csv":csv_text(packets),
            "earlier-uploads.csv":csv_text(steps)}
