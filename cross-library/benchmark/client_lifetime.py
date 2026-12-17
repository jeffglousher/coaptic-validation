"""Join native client retry receipts to the ten existing R-SOAK observations."""
from collections import Counter,defaultdict
from hashlib import sha256
import base64

import check_clients as check
import client_results
from replay import require
from soak_history import distribution, long, units


FILES=("clients-1","clients-2")
PEERS=check.PEERS
POLICY=check.POLICY
TICKS=("start","received","retry_received","send","end")


def raw_slot(op,seen):
    signature=sha256(bytes.fromhex(op["reply"])).digest()
    require(signature not in seen,"reused client ACK receipt")
    seen.add(signature)
    packets=op["rx"]
    retry=packets[1]["at"] if op["phase"]=="drop" else None
    return [op["start"],packets[0]["at"],retry,op["send"],op["end"]]


def timing(actor,i,j,spec,values):
    start,received,retry,send,end=values
    second,phase=spec
    scheduled=check.schedule(actor,i)+second*check.NS
    limit=POLICY["retry_ns" if phase=="drop" else "service_ns"]
    require((retry is not None)==(phase=="drop"),"unexpected retry observation")
    check.sequence(scheduled,start,received,retry if retry is not None else received,send,end)
    require(end>send,"application result must follow ACK submission")
    due=start+limit
    missed=("before first receipt" if received>due else "before retry receipt" if retry is not None and retry>due
            else "before ACK submission" if send>due else "by application result" if end>due else "")
    return dict(epoch=i+1,n=i*27+j+1,phase=phase,scheduled_start_ns=scheduled,
                dispatch_slip_ns=start-scheduled,service_ns=end-start,scheduled_latency_ns=end-scheduled,
                retry_gap_ns=retry-received if retry is not None else None,limit_ns=limit,
                first_over_limit=missed,**{k+"_ns":v for k,v in zip(TICKS,values,strict=True)})


def rows(actor,client):
    for i,p in enumerate(client["periods"]):
        for j,(spec,times) in enumerate(zip(check.slots(),p["timing"],strict=True)):
            yield timing(actor,i,j,spec,times)


def contrast(actor,client,metrics):
    ops=list(rows(actor,client))
    require(len(ops)==metrics["verified"]==1620,"different client operation count")
    retries=[r for r in ops if r["phase"]=="drop"]
    gaps=[r["retry_gap_ns"] for r in retries]
    misses=Counter(r["first_over_limit"] for r in ops if r["first_over_limit"])
    faults=metrics["faults"]
    require(len(gaps)==60 and min(gaps)==metrics["retry_min_gap_ns"]
            and max(r["service_ns"] for r in retries)==metrics["retry_max_ns"]
            and sum(r["dispatch_slip_ns"]>POLICY["slip_ns"] for r in ops)==faults["late"]
            and sum(t<POLICY["min_retry_ns"] for t in gaps)==faults["retry_early"]
            and sum(bool(r["first_over_limit"]) for r in retries)==faults["retry_late"]
            and sum(misses.values())==faults["slow"]+faults["retry_late"],"unmatched client deadline")
    previous=[b["retry_received_ns"]-a["retry_received_ns"] for a,b in zip(retries,retries[1:])]
    quiet=[b["start_ns"]-a["end_ns"] for a,b in zip(ops,ops[1:]) if a["phase"]=="drop"]
    require(len(quiet)==60 and min(quiet)>=0,"different client recovery order")
    intervals=Counter((x+check.NS//2)//check.NS for x in previous)
    require(len(previous)==59 and all(x>0 for x in previous),"missing retry interval")
    service={k:distribution([r["service_ns"] for r in ops if r["phase"]==k])
             for k in ("steady","burst","drop","recovery")}
    require(all(service[k]["p95_ns"]==metrics[k+"_p95_ns"] for k in ("steady","burst","recovery")),
            "changed client service distribution")
    return dict(service=service,late_by_stage=dict(misses),retry_gaps=distribution(gaps),
                min_recovery_gap_ns=min(quiet),
                retry_intervals_s={str(k):v for k,v in sorted(intervals.items())},
                late_odd=sum(bool(r["first_over_limit"]) for r in retries[::2]),
                late_even=sum(bool(r["first_over_limit"]) for r in retries[1::2]))


def projection(doc,actor,trial,seen):
    t=doc["trial"]
    src=t["plan"]["source"]
    worker=t.get("bindings",{}).get(actor)
    once=doc.get("probe")
    image=(worker["image"] if worker else
           once["rows"][actor]["processes"][-1 if actor=="aiocoap" else 0]["executable"])
    stats=trial["metrics"]
    excluded="invalid_resource_sample" in stats
    require(excluded==(actor=="aiocoap" and worker is None),"changed socket owner finding")
    periods=[]
    raw=t["clients"][actor]
    for i,packed in enumerate(raw["epochs"]):
        epoch=check.unpack(packed)
        observed=worker["checks"][i]["at"] if worker else None
        samples=None if excluded else {k:epoch[k] for k in ("before","loss","after")}
        periods.append(dict(sha256=sha256(base64.b64decode(packed,validate=True)).hexdigest(),
                            owner_check_ns=observed,samples=samples,
                            timing=[raw_slot(op,seen) for op in epoch["reads"]]))
    item=dict(image=image,launch_image=src["binaries"][actor],version=src["versions"][actor],
              trial_sha256=long.digest(trial),status=trial["status"],resource_excluded=excluded,
              periods=periods,final=None if excluded else raw["final"])
    item["contrast"]=contrast(actor,item,stats)
    if not excluded:
        item["contrast"]["counter_span_ns"]=raw["final"]["at"]-periods[0]["samples"]["before"]["at"]
        item["contrast"]["cpu_units"]=units(raw["final"])-units(periods[0]["samples"]["before"])
        samples=[p["samples"][when] for p in periods for when in ("before","loss","after")]+[item["final"]]
        require(len(samples)==stats["samples"]==181 and
                samples[-1]["cpu_seconds"]-samples[0]["cpu_seconds"]==stats["cpu_seconds"] and
                max(v["private"] for v in samples[2:])-samples[2]["private"]==stats["peak_private_growth"],
                "different client process counter")
    return item


def collect(records,files):
    docs={name:records[name+".json"] for name in FILES}
    cells=defaultdict(list)
    client_results.add(cells,lambda case,role,actor:(case,role,actor),docs)
    seen=set()
    runs=[]
    for i,name in enumerate(FILES):
        doc=docs[name]
        t=doc["trial"]
        plan=t["plan"]
        clients={actor:projection(doc,actor,cells[("R-SOAK","client",actor)][i],seen) for actor in PEERS}
        runs.append(dict(file=name+".json",sha256=files[name+".json"]["sha256"],suite=doc["suite"],
                         core=doc["core"],commitment=plan["commitment"],seed=t["seed"],
                         source=plan["source"],origin=plan["origin"],started=plan["started"],finished=t["finished"],
                         probe_ns=doc.get("probe",{}).get("at"),clients=clients))
    require(len(seen)==16200,"wrong client receipt count")
    overlap=check.COUNT*check.PERIOD-(runs[1]["origin"]-runs[0]["origin"])
    require(0<overlap<check.COUNT*check.PERIOD,"different overlap")
    # Run boundaries use the original monotonic origins. A six-second miss
    # outside the first window cannot be assigned solely to overlap.
    for j,run in enumerate(runs):
        start=runs[1-j]["origin"]-run["origin"]
        end=start+check.COUNT*check.PERIOD
        for actor,v in run["clients"].items():
            late=[o for o in rows(actor,v) if o["first_over_limit"]]
            v["contrast"]["late_outside_other_window"]=sum(
                o["end_ns"]<=start or o["start_ns"]>=end for o in late)
    return dict(runs=runs,nominal_overlap_ns=overlap,policy=POLICY,timing_fields=list(TICKS))


def joined(doc):
    # Use the verified historical trial once, preserving its original filter and grade.
    hist=doc["historical"]["rows"]
    names={r["actor"]:(i,r) for i,r in enumerate(hist) if r["case"]=="R-SOAK" and r["role"]=="client"}
    require(set(names)==set(PEERS),"wrong client history")
    for j,run in enumerate(doc["client_lifetime"]["runs"]):
        for name in PEERS:
            i,row=names[name]
            v=run["clients"][name]
            trial=row["trials"][j+1]
            require(trial["evidence"]==run["file"]+"#/trial/clients/"+name and
                    trial["suite"]==run["suite"] and trial["status"]==v["status"]
                    and long.digest(trial)==v["trial_sha256"],"detached historical client")
            yield j,run,name,v,trial,f"#/historical/rows/{i}/trials/{j+1}",f"#/client_lifetime/runs/{j}/clients/{name}"


def link(doc,history):
    by_pointer={r["pointer"]:r for r in history}
    for j,run,name,v,trial,ptr,details in joined(doc):
        event=by_pointer[ptr]
        require(event["client"]==name and event["verdict"]==v["status"] and
                event["evidence"]==trial["evidence"],"changed historical client receipt")
        owner="One socket-owner probe" if j==0 else "60 socket-owner checks"
        event.update(identities=f'{name} {v["version"]} · worker {v["image"]} · launcher {v["launch_image"]}',
                     collector=run["suite"],oracle=trial["oracle"]+" · "+POLICY["oracle"],
                     expected=POLICY["expected"],applicability=POLICY["applicability"]+" "+POLICY["procedure"],
                     limits=owner+". Overlapping trials. "+POLICY["limits"],
                     evidence=trial["evidence"]+" · Same observation "+details+" · SHA256 "+run["sha256"])
