"""Replay three native timing controls. Keep service, scheduling and separate wire checks distinct."""
from collections import defaultdict
from math import ceil
from statistics import median

import check_deadline as deadline
import check_performance as perf
from host_control import OPS, PERIOD_NS, RATE, WARMUP
from replay import require
from scope_gate import seal


PAIR="Host rotations"
DISPATCH="Dispatch modes"
EXPERIMENT="Deadline experiment"
PINS={
    "current_performance":"2e8deaa788fbb512238b2329c4b6832e2abf276907fbc7ff5b04de73c0c4083f",
    "deadline_experiment":"ba2e76b7f6731b2b148d5ab0074db5965dd42bd9535475cc7b5b08ee04b140c0",
    "c_mode_control":"b0b449a02e57ee2e07d9034fca3eedd19e77a6654f72340f1b4c92f42b665bf5",
}
C="851533c3cf63d16984d370ce39d586ecb3694971"
C_FIXTURE="3bede4cdc40d337283825df0f2a71bf46526eaab"
DRIVER="8a99c0ef2600e4180d3879461b2b2ef1658a575e"
TICK_NS=15_625_000
RESOLUTION=20
ARMS={"A":"Original","B":"Experiment","C":"libcoap","D":"Original repeat"}


def serial(report,seen):
    indices=report["dispatch_indices"]
    delays=report["start_delays_ns"]
    services=report["latencies_ns"]
    require(len(indices)==len(services)==len(delays)==OPS and report["elapsed_ns"]>0
            and report["completed"]==report["attempted"]==OPS and report["failed"]==0
            and report["operation_deadline_ms"]==1000,"incomplete serial stream")
    signature=tuple(services)
    offsets=tuple(delays)
    require(signature not in seen and offsets not in seen,"duplicate timing stream across experiments")
    stop=0
    for k,(i,d,t) in enumerate(zip(indices,delays,services,strict=True)):
        require(type(i) is type(t) is type(d) is int and i==k and d>=0 and 0<t<1_000_000_000,
                "wrong timing type, position or duration")
        start=i*PERIOD_NS+d
        require(start>=stop,"overlap on a serial client")
        stop=start+t
        require(stop<=report["elapsed_ns"],"completion after measured window")
    seen.update((signature,offsets))
    return [d+t for d,t in zip(delays,services,strict=True)]


LIMITS_US=(50,100,200,400,800,1600,2500)


def distribution(values):
    # Count below exclusive upper boundaries so an exact-period finish is late.
    from bisect import bisect_right
    bins=[0]*(len(LIMITS_US)+1)
    limits=[t*1000 for t in LIMITS_US]
    for t in values:
        bins[bisect_right(limits,t)]+=1
    return bins


def quantiles(values):
    xs=sorted(values)
    return dict(p50=median(xs),p95=xs[ceil(.95*len(xs))-1],p99=xs[ceil(.99*len(xs))-1],maximum=xs[-1])


def counter(raw,side):
    idle=raw["idle"]
    a,b=raw["before"][side],raw["after"][side]
    ticks=raw["cpu_cost"][side]["total_seconds"]*1e9/TICK_NS
    cycles=raw["windows_process_cycles"]["cost"][side]["cycles"]
    require(ticks.is_integer() and ticks>=0 and type(cycles) is int and cycles>0
            and cycles==b["process_cycles"]-a["process_cycles"],"invalid endpoint counter")
    idle_cpu=sum(a[k]-idle["before"][side][k] for k in ("cpu_user_seconds","cpu_system_seconds"))
    return dict(ticks=int(ticks),meets_tick_floor=ticks>=RESOLUTION,cpu_ns=ticks*TICK_NS/OPS,cycles=cycles/OPS,
                idle_cpu_ns=idle_cpu*1e9,private_before=a["memory"]["private"],private_after=b["memory"]["private"],
                rss_before=a["memory"]["rss"],rss_after=b["memory"]["rss"],peak_wset=b["memory"]["peak_wset"])


def window(name,i,r,base,experiment,seen):
    raw=r["raw"]
    rep=raw["report"]
    spec=r.get("spec",r)
    mode=spec["server"]
    c=mode.startswith("libcoap")
    order=spec["order"]
    slot=i%4
    arm=order[slot]
    older=name!=EXPERIMENT
    image=(experiment["servers"][arm] if not older else
           base["paired_host"]["server_hashes"]["libcoap" if c else "coaptic-async"])
    source=raw["observed_sources"]
    suite=perf.RUNNER if older else deadline.SUITE
    checkout=perf.CORE if older else deadline.CANDIDATE
    core=deadline.CANDIDATE if not older and arm=="B" else perf.CORE
    require(source["suite"]["revision"]==suite and source["core"]["revision"]==checkout
            and not source["suite"]["status"] and not source["core"]["status"]
            and raw["server_sha256"]==image and raw["client_sha256"]==experiment["client"]
            and r["status"]=="PASS" and spec.get("arm",arm)==arm and spec.get("slot",slot)==slot
            and rep["security"]==spec["security"] and rep["bytes"]==spec["bytes"]
            and raw["concurrency"]==1 and rep["warmup"]==WARMUP,
            "native host timing identity")
    times=serial(rep,seen)
    delays,service=rep["start_delays_ns"],rep["latencies_ns"]
    finished=quantiles(times)
    duration=quantiles(service)
    issued=quantiles(delays)
    misses=sum(t>=PERIOD_NS for t in times)
    late=sum(t>=PERIOD_NS for t in delays)
    over=sum(t>=PERIOD_NS for t in service)
    old=r["summary"]
    require(finished["p99"]==old["scheduled_p99_ns"] and finished["maximum"]==old["scheduled_max_ns"]
            and duration["p99"]==old["p99_ns"] and duration["p50"]==old["p50_ns"]
            and old["scheduled_misses"]==misses and old["missed_starts"]==late,
            "disagrees with published timing")
    return dict(campaign=name,window=i,actor="libcoap" if c else "coaptic",mode=mode,arm=arm,
                label=ARMS[arm] if not older else mode,order=order,slot=slot,body=spec["bytes"],
                security=spec["security"],exchange=spec["exchange"],acquisition=r["status"],
                suite=suite,checkout=checkout,client_revision=perf.CORE,server_revision=C if c else core,
                client_image=raw["client_sha256"],server_image=raw["server_sha256"],
                server_build_suite=base["paired_host"]["c_build"]["suite_commit"] if c else
                    deadline.SUITE if core==deadline.CANDIDATE else perf.RUNNER,
                client_build_suite=perf.RUNNER,
                verified=OPS,period_ns=PERIOD_NS,elapsed_ns=rep["elapsed_ns"],useful_per_second=OPS*1e9/rep["elapsed_ns"],
                missed=misses,late_starts=late,service_at_least_period=over,
                jitter_ns=duration["p99"]-duration["p50"],scheduled=finished,service=duration,dispatch=issued,
                client=counter(raw,"client"),server=counter(raw,"server"),idle_ns=raw["idle"]["elapsed_ns"],
                resource_ns=raw["resource_window_ns"],gate_excess_ns=raw["resource_window_ns"]-rep["elapsed_ns"],phases=raw["phase_durations_seconds"],
                client_storage={k:rep[k] for k in ("app_inline_bytes","core_heap_limit_bytes","udp_scratch_bytes",
                   "pending_call_metadata_bytes","timing_heap_bytes","verification_heap_bytes","rx_body_slots")},
                server_storage=raw["server_resources"],sent=rep["sent_datagrams"],received=rep["received_datagrams"],
                tail=concentration(rep),service_bins=distribution(service),scheduled_bins=distribution(times),
                receipt=seal(r))

def groups(base,experiment):
    return ((PAIR,base["paired_host"]["rows"]),(DISPATCH,base["dispatch_control"]["rows"]),
            (EXPERIMENT,experiment["rows"]))


def derive(inputs):
    require({k:seal(z) for k,z in inputs.items()}==PINS,"unreviewed host measurement")
    base=perf.unpack(inputs["current_performance"]["payload"])
    experiment=perf.unpack(inputs["deadline_experiment"]["payload"])
    perf.verify(base,inputs["c_mode_control"])
    require(base["paired_host"]["c_build"]["suite_commit"]==C_FIXTURE and
            base["paired_host"]["c_build"]["commit"]==C,"unexpected C fixture or source")
    decision,reasons,_=deadline.verdict(deadline.verify(experiment,base))
    require(decision==inputs["deadline_experiment"]["status"]=="FAIL" and
            reasons==["64 unprotected cycle improvement not established"],"experimental decision drift")
    seen=set()
    windows=[window(name,i,r,base,experiment,seen) for name,rows in groups(base,experiment)
             for i,r in enumerate(rows)]
    require(len(windows)==128 and len(seen)==256,"missing native host data")
    proofs=[]
    for campaign,rows in ((PAIR,base["ack_control"]["runs"]),(DISPATCH,base["dispatch_control"]["wire"]),
                          (EXPERIMENT,experiment["wire"])):
        for i,r in enumerate(rows):
            receipt=r.get("receipt",r)
            c=receipt["case"].startswith("libcoap")
            arm=r.get("arm")
            if campaign==DISPATCH:
                arm="ABCD"[i%4]
            if campaign==EXPERIMENT:
                binary=experiment["servers"][arm]
            else:
                binary=base["ack_control"]["binaries"]["libcoap" if c else "coaptic"]
            proofs.append(dict(campaign=campaign,index=i,arm=arm,server_sha256=binary,
                               server_revision=C if c else deadline.CANDIDATE if campaign==EXPERIMENT
                               and arm=="B" else perf.CORE,summary_sha256=seal(receipt),**receipt))
    require(len(proofs)==36 and len({p["summary_sha256"] for p in proofs})==22
            and all(p["verified_reads"]==32 for p in proofs),"incomplete wire checks")
    return dict(windows=windows,preflights=proofs,adoption=dict(decision=decision,reasons=reasons)),base,experiment


def collect(archive):
    inputs={k:archive[k] for k in PINS}
    data,_,_=derive(inputs)
    return dict(inputs=inputs,**data)


def replay(doc):
    rebuilt,base,experiment=derive(doc["inputs"])
    require(seal(doc)==seal(dict(inputs=doc["inputs"],**rebuilt)),"changed host timing projection")
    return base,experiment


def percent(x,y):
    return 100*(x/y-1) if y else None


def contrasts(rows):
    by_order=defaultdict(dict)
    for i,row in enumerate(rows):
        if row["campaign"]==EXPERIMENT:
            arms=by_order[row["body"],row["security"],row["order"]]
            require(row["arm"] not in arms,"duplicate comparison arm")
            arms[row["arm"]]=i
    require(len(by_order)==16,"missing order or setting")
    for (size,security,order),arms in by_order.items():
        require(set(arms)==set("ABCD"),"incomplete four-arm block")
        a,b,c,d=[rows[arms[k]] for k in "ABCD"]
        require(a["client_image"]==b["client_image"]==c["client_image"]==d["client_image"]
                and a["server_image"]==d["server_image"] and
                len({r["server_image"] for r in (a,b,c)})==3 and
                len({r["exchange"] for r in (a,b,c,d)})==1,"changed repeated build")
        for key,select in (("server_cycles",lambda x:x["server"]["cycles"]),
                           ("client_cycles",lambda x:x["client"]["cycles"]),
                           ("server_cpu_ns",lambda x:x["server"]["cpu_ns"]),
                           ("client_cpu_ns",lambda x:x["client"]["cpu_ns"]),
                           ("scheduled_p99_ns",lambda x:x["scheduled"]["p99"]),
                           ("service_p99_ns",lambda x:x["service"]["p99"])):
            vals={arm:select(rows[arms[arm]]) for arm in "ABCD"}
            cpu=key.endswith("cpu_ns")
            unresolved=[arm for arm in "ABCD" if cpu and
                        not rows[arms[arm]][key.split("_")[0]]["meets_tick_floor"]]
            def ratio(x,y):
                return None if x in unresolved or y in unresolved else percent(vals[x],vals[y])
            unit="cycles/read" if key.endswith("cycles") else "ns/read" if cpu else "ns"
            yield dict(body_bytes=size,security=security,order=order,metric=key,unit=unit,**vals,
                       below_20_ticks="".join(unresolved),D_minus_A=None if "A" in unresolved or
                       "D" in unresolved else vals["D"]-vals["A"],D_vs_A_pct=ratio("D","A"),
                       B_vs_A_pct=ratio("B","A"),B_vs_D_pct=ratio("B","D"),B_vs_C_pct=ratio("B","C"),
                       **{arm+"_record":"#/rotations/windows/"+str(i) for arm,i in arms.items()})


def samples(doc,base,experiment):
    n=0
    for campaign,rows in groups(base,experiment):
        for j,row in enumerate(rows):
            w=doc["windows"][n]
            require(w["campaign"]==campaign and w["window"]==j and seal(row)==w["receipt"],
                    "detached window samples")
            rep=row["raw"]["report"]
            for i,(d,t) in enumerate(zip(rep["start_delays_ns"],rep["latencies_ns"],strict=True)):
                yield dict(record=n,position=i,dispatch_delay_ns=d,service_ns=t,scheduled_ns=d+t,
                           late_start=int(d>=PERIOD_NS),miss=int(d+t>=PERIOD_NS))
            n+=1
    require(n==len(doc["windows"]),"missing sample group")


def metadata(doc):
    for i,r in enumerate(doc["windows"]):
        row={k:v for k,v in r.items() if not isinstance(v,(dict,list))}
        for key in ("service_bins","scheduled_bins"):
            for low,high,n in zip((0,*LIMITS_US),(*LIMITS_US,None),r[key],strict=True):
                row[key+"_"+str(low)+("_to_under_"+str(high) if high else "_and_up")+"us"]=n
        row["body_bytes"]=row.pop("body")
        for side in ("client","server"):
            for field,amount in r[side].items():
                unit={"cpu_ns":"cpu_ns_per_read","cycles":"cycles_per_read","ticks":"ticks_total",
                      "idle_cpu_ns":"idle_cpu_ns_total","meets_tick_floor":"meets_tick_floor"}.get(field,field+"_bytes")
                row[side+"_"+unit]=amount
        for k in ("dispatch","service","scheduled","phases","tail"):
            suffix="_ns" if k in ("dispatch","service","scheduled") else "_s" if k=="phases" else ""
            row.update({k+"_"+field+suffix:amount for field,amount in r[k].items()})
        yield dict(record=i,**row,pointer=f"#/rotations/windows/{i}")


def storage(doc):
    for i,r in enumerate(doc["windows"]):
        for side in ("client","server"):
            key=side+"_storage"
            for name,value in r[key].items():
                yield dict(record=i,side=side,component=name,value=value,known=value is not None,
                           pointer=f"#/rotations/windows/{i}/{key}/{name}")


def preflights(doc):
    for i,r in enumerate(doc["preflights"]):
        scope="extra modes included, no assigned arm" if r["campaign"]==PAIR else "specific arm"
        yield dict(preflight=i,scope=scope,**{k:v for k,v in r.items() if k!="wire"},**r["wire"],pointer=f"#/rotations/preflights/{i}")


def concentration(report,width=20):
    times=report["latencies_ns"]
    require(0<width<=len(times),"invalid tail span")
    threshold=quantiles(times)["p99"]
    hits=[int(t>=threshold) for t in times]
    count=best=sum(hits[:width])
    start=0
    for j in range(width,len(hits)):
        count+=hits[j]-hits[j-width]
        if count>best:
            best=count
            start=j+1-width
    return dict(threshold_ns=threshold,tail=sum(hits),width=width,first=start,last=start+width-1,count=best)
