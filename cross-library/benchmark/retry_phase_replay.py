"""Check every scheduled retry, endpoint, body and timestamp against the frozen plan."""
from collections import Counter
from datetime import datetime,timezone
from hashlib import sha256
import json

import check_clients as audit
import retry_phase as rules
from replay import require
from soak_audit import sample
from scope_gate import seal


def receipt(record):
    return sha256((json.dumps(record,indent=2,allow_nan=False)+"\n").encode()).hexdigest()


def timing(row,target):
    warm,loss,recovery=row["ops"]
    limits=rules.PROFILE
    times=[op["end"]-op["start"] for op in row["ops"]]
    first,second=loss["rx"]
    gap=second["at"]-first["at"]
    slip=loss["start"]-target
    observed=first["at"]-target
    ready_retry=second["at"]-row["ready"]
    misses=[key for key,duration in zip(("warm","drop","recovery"),times,strict=True)
            if duration>limits["budget_ns" if key=="drop" else "normal_ns"]]
    if gap<limits["minimum_ns"]:
        misses.append("early retry")
    fit=next((s for s in (4,8) if abs(ready_retry-s*1_000_000_000)<=limits["band_ns"]),None)
    eligible=0<=slip<=observed<=limits["slip_ns"]
    return dict(status="FAIL" if misses else "DIAGNOSTIC" if eligible else "PARTIAL",
                eligible=eligible,misses=misses,setup_ns=row["ready"]-row["launched"],warm_ns=times[0],
                dispatch_slip_ns=slip,receipt_slip_ns=observed,service_ns=times[1],
                recovery_ns=times[2],gap_ns=gap,ready_retry_ns=ready_retry,band_s=fit)


def attribution(row,actor,info,ports,partial):
    worker=row["identity"]
    expected=info["worker"] if actor=="aiocoap" else info["info"]["binaries"][actor]
    require(worker["image"]==expected and all(type(worker[k]) is int and worker[k]>0 for k in ("launcher","worker"))
            and (worker["worker"]!=worker["launcher"])==(actor=="aiocoap"),"wrong image or process")
    audit.port(ports,row["reference_port"])
    checks=worker["checks"]
    require(len(checks) in ((1,2) if partial else (2,)),"missing owner check")
    endpoint=checks[0]["port"]
    audit.port(ports,endpoint)
    require(all(e["pid"]==worker["worker"] and e["port"]==endpoint for e in checks),
            "socket attribution changed")
    return endpoint,checks


def interrupted(row,seed,start,stop,seen,spec,info,ports):
    failure=row["interruption"]
    require(type(failure["kind"]) is str and failure["kind"] and len(row["ops"])<=3,
            "missing interruption reason")
    audit.sequence(start,row["submitted"],row["launched"],failure["at"],stop)
    # Preserve independently verified results before a truncated operation.
    # An incomplete or malformed exchange is never a successful receipt.
    verified=[]
    missed=[]
    mids={}
    # Keep unbound timings in the source for diagnosis, with no client attribution.
    try:
        claimed=set(ports)
        endpoint,checks=attribution(row,row["actor"],info,claimed,True)
        a=row["ops"][0]
        audit.sequence(row["launched"],row["ready"],row["handoff"],row["before"]["at"],
                       a["start"],a["end"],checks[0]["at"],failure["at"])
        if len(row["ops"])>1 and "start" in row["ops"][1]:
            target=row["ready"]+spec["offset_ms"]*rules.MS
            audit.sequence(max(checks[0]["at"],target),row["ops"][1]["start"],failure["at"])
        require(a["rx"][0]["port"]==endpoint,"unconfirmed interrupted worker port")
        if len(checks)==2:
            require(len(row["ops"])==3,"second check without recovery")
            audit.sequence(row["ops"][2]["end"],row["after"]["at"],checks[1]["at"],failure["at"])
    except (KeyError,ValueError,TypeError,IndexError):
        return dict(status="PARTIAL",eligible=False,misses=[],reason="unbound interrupted receipt",
                    verified_prefix=[])
    prior=row["before"]["at"]
    for i,op in enumerate(row["ops"]):
        if "result" not in op:
            break
        phase=("warm","drop","recovery")[i]
        try:
            audit.sequence(prior,op["start"],op["end"],failure["at"])
            gap=audit.exchange(op,phase,i+1,row["actor"],seed,endpoint,mids,row.get("loss"))
        except (ValueError,KeyError,IndexError,TypeError,audit.wire.Mismatch):
            break
        require(op["reply"] not in seen,"copied ACK")
        seen.add(op["reply"])
        prior=op["end"]
        elapsed=op["end"]-op["start"]
        verified.append(dict(phase=phase,service_ns=elapsed))
        if i==0:
            ports.update(claimed)
        limit=rules.PROFILE["budget_ns" if phase=="drop" else "normal_ns"]
        if elapsed>limit:
            missed.append(phase)
        if phase=="drop" and gap<rules.PROFILE["minimum_ns"]:
            missed.append("early retry")
    return dict(status="FAIL" if missed else "PARTIAL",eligible=False,misses=missed,
                reason=failure["kind"],verified_prefix=verified)


def client(row,actor,seed,spec,info,start,stop,ports,seen):
    require(row["actor"]==actor,"client order changed")
    if "interruption" in row:
        return interrupted(row,seed,start,stop,seen,spec,info,ports)
    require(set(row)=={"actor","ops","submitted","launched","ready","handoff","reference_port","identity","before",
                       "loss","after","exit","output_end","trailing","closed"} and
            type(row["exit"]) is int and type(row["output_end"]) is type(row["trailing"]) is bool,
            "missing terminal evidence")
    endpoint,checks=attribution(row,actor,info,ports,False)
    before,loss,after=[row[k] for k in ("before","loss","after")]
    sample(before,None)
    sample(loss,before)
    sample(after,loss)
    target=row["ready"]+spec["offset_ms"]*rules.MS
    a,b,c=row["ops"]
    audit.sequence(start,row["submitted"],row["launched"],row["ready"],row["handoff"],
                   before["at"],a["start"],a["end"],
                   checks[0]["at"],b["start"],b["end"],c["start"],c["end"],
                   after["at"],checks[-1]["at"],row["closed"],stop)
    audit.sequence(target,b["start"])
    mids={}
    for i,(op,phase) in enumerate(zip(row["ops"],("warm","drop","recovery"),strict=True),1):
        audit.exchange(op,phase,i,actor,seed,endpoint,mids,loss)
        require(op["reply"] not in seen,"copied ACK")
        seen.add(op["reply"])
    result=dict(timing(row,target),handoff_ns=row["handoff"]-row["ready"],
                launch_wait_ns=row["launched"]-row["submitted"],warm_wait_ns=a["start"]-row["ready"],
                recovery_wait_ns=c["start"]-b["end"])
    if row["exit"] or not row["output_end"] or row["trailing"]:
        result.update(eligible=False,status="FAIL" if result["misses"] else "PARTIAL",
                      reason="unclean exit or trailing observations")
    return result


def inspect(doc,digest,inputs,pilot,plan_digest):
    plan,finish,rounds=doc["plan"],doc["finish"],doc["rounds"]
    require(receipt(finish)==digest and finish["inputs"]==inputs==plan["inputs"],"changed control identity")
    started,ended=(datetime.fromisoformat(v) for v in (plan["started"],finish["finished"]))
    require(started.tzinfo==ended.tzinfo==timezone.utc and ended>started,"wrong acquisition chronology")
    root=bytes.fromhex(finish["root"])
    require(len(root)==32 and sha256(root).hexdigest()==plan["commitment"],"changed challenge")
    schedule=list(rules.schedule(pilot))
    require(plan["pilot"] is pilot and seal(plan["profile"])==seal(rules.PROFILE) and
            seal(plan["schedule"])==seal(schedule),"different retry plan")
    pin=receipt(plan)
    require(pin==plan_digest,"changed prelaunch commitment")
    hashes={"plan.json":pin}
    seen=set()
    results=[]
    previous=0
    counters=None
    for i,(spec,r) in enumerate(zip(schedule,rounds,strict=True)):
        hashes[f"round-{i:02}.json"]=receipt(r)
        seed=rules.challenge(root,i)
        require(seal(r["spec"])==seal(spec) and r["plan_sha256"]==pin and r["seed"]==seed.hex(),
                "different round or evidence")
        audit.sequence(previous,r["origin"])
        a,b=r["before"],r["after"]
        sample(a,counters)
        sample(b,a)
        counters=b
        audit.sequence(a["at"],b["at"])
        previous=r["origin"]+b["at"]
        audit.sequence(a["at"],*(row["submitted"] for row in r["clients"]),b["at"])
        pids=set()
        for row in r["clients"]:
            if "identity" in row:
                names={row["identity"][k] for k in ("worker","launcher")}
                require(not pids&names,"shared client process")
                pids.update(names)
        ports=set()
        for j,(actor,row) in enumerate(zip(spec["actors"],r["clients"],strict=True)):
            proof=client(row,actor,seed,spec,inputs,a["at"],b["at"],ports,seen)
            results.append(dict(index=i,block=spec["block"],offset_ms=spec["offset_ms"],actor=actor,
                                client_index=j,**proof))
    require(finish["sha256"]==hashes,"missing or altered round")
    return results


def summarize(rows,actor):
    selected=[r for r in rows if r["actor"]==actor]
    offsets={k:{r["block"]:r for r in selected if r["offset_ms"]==k} for k in rules.OFFSETS}
    require(len(selected)==18 and all(set(v)==set(range(6)) for v in offsets.values()),
            "retry comparison requires all positions")
    changes=[]
    for i in range(6):
        a,b=offsets[500][i],offsets[2500][i]
        changes.append(b["service_ns"]-a["service_ns"] if a["eligible"] and b["eligible"] else None)
    decision=("incomplete" if None in changes else
              "met" if min(changes)>=rules.PROFILE["contrast_ns"] else "not met")
    return dict(actor=actor,delta_ns=changes,contrast=decision,counts=dict(Counter(r["status"] for r in selected)))
