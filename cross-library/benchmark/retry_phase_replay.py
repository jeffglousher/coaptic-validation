"""Check every scheduled retry, endpoint, body and timestamp against the frozen plan."""
from collections import Counter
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


def client(row,actor,seed,spec,info,start,stop,ports,seen):
    require(row["actor"]==actor,"client order changed")
    if "interruption" in row:
        require(type(row["interruption"]["kind"]) is str and row["interruption"]["kind"],
                "missing interruption reason")
        return dict(status="PARTIAL",eligible=False,reason=row["interruption"]["kind"])
    require(set(row)=={"actor","ops","launched","ready","reference_port","identity","before",
                       "loss","after","exit","output_end","trailing","closed"} and
            type(row["exit"]) is int and row["exit"]==0 and row["output_end"] is True
            and row["trailing"] is False,"missing clean exit")
    worker=row["identity"]
    expected=info["worker"] if actor=="aiocoap" else info["info"]["binaries"][actor]
    require(worker["image"]==expected and all(type(worker[k]) is int and worker[k]>0 for k in ("launcher","worker"))
            and (worker["worker"]!=worker["launcher"])==(actor=="aiocoap"),"wrong image or process")
    audit.port(ports,row["reference_port"])
    checks=worker["checks"]
    endpoint=checks[0]["port"]
    audit.port(ports,endpoint)
    require(len(checks)==2 and all(e["pid"]==worker["worker"] and e["port"]==endpoint for e in checks),
            "socket attribution changed")
    before,loss,after=[row[k] for k in ("before","loss","after")]
    sample(before,None)
    sample(loss,before)
    sample(after,loss)
    target=row["ready"]+spec["offset_ms"]*rules.MS
    a,b,c=row["ops"]
    audit.sequence(start,row["launched"],row["ready"],before["at"],a["start"],a["end"],
                   checks[0]["at"],b["start"],b["end"],c["start"],c["end"],
                   after["at"],checks[-1]["at"],row["closed"],stop)
    audit.sequence(target,b["start"])
    mids={}
    for i,(op,phase) in enumerate(zip(row["ops"],("warm","drop","recovery"),strict=True),1):
        audit.exchange(op,phase,i,actor,seed,endpoint,mids,loss)
        require(op["reply"] not in seen,"copied ACK")
        seen.add(op["reply"])
    return timing(row,target)


def inspect(doc,digest,inputs,pilot):
    plan,finish,rounds=doc["plan"],doc["finish"],doc["rounds"]
    require(receipt(finish)==digest and finish["inputs"]==inputs==plan["inputs"],"changed control identity")
    root=bytes.fromhex(finish["root"])
    require(len(root)==32 and sha256(root).hexdigest()==plan["commitment"],"changed challenge")
    schedule=list(rules.schedule(pilot))
    require(plan["pilot"] is pilot and seal(plan["profile"])==seal(rules.PROFILE) and
            seal(plan["schedule"])==seal(schedule),"different retry plan")
    pin=receipt(plan)
    hashes={"plan.json":pin}
    seen=set()
    results=[]
    previous=0
    for i,(spec,r) in enumerate(zip(schedule,rounds,strict=True)):
        hashes[f"round-{i:02}.json"]=receipt(r)
        seed=rules.challenge(root,i)
        require(seal(r["spec"])==seal(spec) and r["plan_sha256"]==pin and r["seed"]==seed.hex(),
                "different round or evidence")
        audit.sequence(previous,r["origin"])
        a,b=r["before"],r["after"]
        sample(a,None)
        sample(b,a)
        audit.sequence(a["at"],b["at"])
        previous=r["origin"]+b["at"]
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
