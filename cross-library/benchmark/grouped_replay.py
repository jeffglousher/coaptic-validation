"""Reconstruct the two Windows concurrency screens from their original schedules."""
from collections import defaultdict

import host_rotations as host
import group_control as driver
import native_diagnostic as native
from replay import require
from scope_gate import seal

OLD="group_control"
NEW="paired_control"
PINS={
    OLD:"cc6803277d59ed102a66461a4d96a8378728a1dc87999d8eaa53f2256392e3dd",
    NEW:"be8ed37886deb10d7b26e18b7f1b8e45b55f7542eb96f2a216ae85c3213a6028",
}
CORE="5da2509db03142edbeb86e5794e8c32964163935"
ORIGINAL="f151f4079c41d4e2130b24fe928be875f6b90e51"
INSTRUMENTED="ff4ca7b3941ef7bb01c4da429f1f16a18f47f835"
REFERENCE=1_000_000_000//driver.RATE
N=driver.OPS
SECOND=1_000_000_000
LABELS={OLD:"Grouped service",NEW:"Grouped completions"}


def counters(raw,side,*,count=N):
    idle=raw["idle"]["before"][side]
    before,after=raw["before"][side],raw["after"][side]
    def elapsed(a,b):
        return sum(b[k]-a[k] for k in ("cpu_user_seconds","cpu_system_seconds"))
    cpu=elapsed(before,after)
    ticks=cpu*SECOND/host.TICK_NS
    idle_ticks=elapsed(idle,before)*SECOND/host.TICK_NS
    cycles=after["process_cycles"]-before["process_cycles"]
    require(ticks.is_integer() and idle_ticks.is_integer() and min(ticks,idle_ticks)>=0 and
            cpu==raw["cpu_cost"][side]["total_seconds"] and type(cycles) is int and cycles>0 and
            cycles==raw["windows_process_cycles"]["cost"][side]["cycles"],"unmatched process costs")
    memory={}
    previous=0
    for stage,item in (("before_idle",idle),("before",before),("after",after)):
        m=item["memory"]
        require(all(type(m[k]) is int and m[k]>0 for k in ("private","rss","peak_wset"))
                and m["peak_wset"]>=max(m["rss"],previous),"invalid memory counters")
        previous=m["peak_wset"]
        for k in ("private","rss","peak_wset"):
            memory[stage+"_"+k+"_bytes"]=m[k]
    return dict(ticks=int(ticks),idle_ticks=int(idle_ticks),cpu_ns_per_read=cpu*SECOND/count if ticks>=host.RESOLUTION else None,
                meets_tick_floor=ticks>=host.RESOLUTION,cycles=cycles,cycles_per_read=cycles/count,**memory)


def series(report,width,paired,seen,*,count=N):
    period=REFERENCE*width
    service=report["latencies_ns"]
    require(len(service)==count and all(type(t) is int and 0<t<SECOND for t in service),
            "invalid verified services")
    fields={"dispatch_indices","start_delays_ns"}&report.keys()
    require(len(fields)==(2 if paired else 0),"unexpected dispatch detail")
    delays=report.get("start_delays_ns")
    for values in (service,delays) if paired else (service,):
        sign=seal(values)
        require(sign not in seen,"repeated group timing stream")
        seen.add(sign)
    lo,hi=driver.completion_bounds(report,period)
    stats=host.quantiles(service)
    profile=dict(service=stats,jitter_ns=stats["p99"]-stats["p50"],late_low=lo,late_high=hi,
                 positive_start_delays=report["pacing_late_operations"],
                 starts_at_least_one_period_late=report["pacing_missed_period_operations"],
                 services_at_least_one_period=sum(t>=period for t in service),
                 delay_total_ns=report["pacing_total_lateness_ns"],delay_max_ns=report["pacing_max_lateness_ns"],
                 scheduled=None,dispatch=None,late=None,late_groups=None,at_reference=None,reordered_positions=None,
                 stream=dict(service=service,dispatch=report.get("dispatch_indices"),delay=delays))
    if paired:
        completion=native.paired_completions(report,driver.RATE,width,width>1)
        order=report["dispatch_indices"]
        late=sum(t>=period for t in completion)
        require(lo<=late<=hi,"completion outside aggregate bounds")
        profile.update(scheduled=host.quantiles(completion),dispatch=host.quantiles(delays),late=late,
                       late_groups=len({i//width for i,t in zip(order,completion,strict=True) if t>=period}),
                       at_reference=sum(t>=REFERENCE for t in completion),
                       reordered_positions=sum(j!=k for j,k in enumerate(order)))
    return profile


def window(source,index,row,seen):
    raw=row["raw"]
    rep=raw["report"]
    spec=row["spec"]
    width=spec["width"]
    transport=rep.get("endpoint_transport")
    if width>1:
        require(transport and int(transport["server"].split(":")[1]) not in transport["local_ports"],
                "endpoint alias")
    client={k:rep[k] for k in ("app_inline_bytes","core_heap_limit_bytes","udp_scratch_bytes",
           "pending_call_metadata_bytes","timing_heap_bytes","verification_heap_bytes","rx_body_slots")}
    if transport:
        for k in ("window_metadata_bytes","lane_counter_snapshot_bytes","peer_keys_bytes",
                  "client_rx_slots","client_tx_slots"):
            client[k]=rep[k]
        for k in ("adapter_inline_bytes","kernel_bytes","peak_stack_bytes","requested_heap_bytes",
                  "socket_count","receive_attempt_bound","workers","packet_queues"):
            client["endpoint_"+k]=transport[k]
        for direction in ("sent","received"):
            lanes=transport["measured_"+direction+"_datagrams"]
            require(len(lanes)==width and sum(lanes)==rep[direction+"_datagrams"],"wrong measured lane counts")
    require(rep["scheduled_dispatch_span_ns"]==(N-width)*REFERENCE and rep["pacing_dropped_operations"]==0,
            "different pacing or final dispatch")
    metrics=series(rep,width,source==NEW,seen)
    require(rep["timing_heap_bytes"]==(24 if source==NEW else 8)*N and
            rep["pending_call_metadata_bytes"]==(352 if source==NEW else 288) and
            rep["completed"]==N and rep["failed"]==0 and raw["server_resources"]["storage"]=="fixed" and
            row["summary"]["p99_ns"]==metrics["service"]["p99"],"unexpected timing cost or completion")
    return dict(run=source,window=index,case=spec,receipt=seal(row),verified=N,period_ns=REFERENCE*width,
                origin=f"evidence/windows-20261211/results.json#/{source}/rows/{index}",
                capture_status=row["status"],comparison_verdict="UNRANKED",
                client=counters(raw,"client"),server=counters(raw,"server"),client_storage=client,
                ledger=raw["server_resources"],elapsed_ns=rep["elapsed_ns"],resource_ns=raw["resource_window_ns"],
                phases=raw["phase_durations_seconds"],idle_ns=raw["idle"]["elapsed_ns"],
                nominal_reads_per_second=driver.RATE,final_due_offset_ns=rep["scheduled_dispatch_span_ns"],
                reads_per_second_to_window_end=N*SECOND/rep["elapsed_ns"],peak_pending=rep["peak_pending"],
                policy=rep["policy"],warmup=rep["warmup"],deadline_ms=rep["operation_deadline_ms"],
                setup_echo_retries=rep["bootstrap_echo_retries"],
                sent=rep["sent_datagrams"],received=rep["received_datagrams"],
                owners=seal(transport) if transport else None,
                lane_sent=transport["measured_sent_datagrams"] if transport else None,
                lane_received=transport["measured_received_datagrams"] if transport else None,
                lane_verified=rep.get("verified_completions"),lane_overlap=rep.get("overlapping_completions"),
                **metrics)


def collect(archive):
    old,new=archive[OLD],archive[NEW]
    require({n:seal(archive[n]) for n in PINS}==PINS,"changed grouped campaign")
    require(new["rebuild"]["server_reuse"]==OLD and
            new["rebuild"]["previous_build_log_sha256"]==old["rebuild"]["build_log_sha256"] and
            old["build"]["sources"]["core"]==new["build"]["sources"]["core"] and
            old["build"]["sources"]["core"]["commit"]==CORE and
            old["build"]["sources"]["suite"]["commit"]==ORIGINAL and
            new["build"]["sources"]["suite"]["commit"]==INSTRUMENTED and
            all(old["build"]["binaries"][k]["sha256"]==new["build"]["binaries"][k]["sha256"]
                for k in ("server","core")) and
            old["build"]["binaries"]["client"]["sha256"]!=new["build"]["binaries"]["client"]["sha256"],
            "different server or client provenance")
    inputs={}
    seen=set()
    rows=[]
    for n in PINS:
        d=archive[n]
        driver.verify(d)
        build=d["build"]
        inputs[n]=dict(source=PINS[n],seal=d["seal"],runner=d["runner"]["commit"],script=d["script_sha256"],
                       core=CORE,client_build=build["sources"]["suite"]["commit"],server_build=ORIGINAL,
                       client=build["binaries"]["client"]["sha256"],server=build["binaries"]["server"]["sha256"],
                       harness=build["harness"],rebuild=d["rebuild"])
        for i,(r,plan) in enumerate(zip(d["rows"],driver.plan(),strict=True)):
            require(r["status"]=="PASS" and seal(r["spec"])==seal(plan),"missing group window")
            rows.append(window(n,i,r,seen))
    require(len(rows)==128 and len(seen)==192,"wrong timing inventory")
    return dict(inputs=inputs,rows=rows)


def samples(data):
    for i,r in enumerate(data["rows"]):
        s=r["stream"]
        width=r["case"]["width"]
        for j,service in enumerate(s["service"]):
            pos=lane=delay=total=late=due=None
            if r["run"]==NEW:
                pos=s["dispatch"][j]
                lane=pos%width
                due=(pos//width)*r["period_ns"]
                delay=s["delay"][j]
                total=delay+service
                late=total>=r["period_ns"]
            yield dict(record=i,completion=j,dispatch=pos,lane=lane,due_offset_ns=due,
                       delay_ns=delay,service_ns=service,finish_from_due_ns=total,late=late)


def contrasts(data):
    # Quartet is the blocking unit. Compare each adjacent pair separately.
    # Keep both copies, including within-mode jitter and reversals.
    blocks=defaultdict(list)
    for i,r in enumerate(data["rows"]):
        sp=r["case"]
        blocks[r["run"],sp["profile"],sp["size"],sp["security"],sp["order"]].append(i)
    require(len(blocks)==32,"missing group comparisons")
    for (run,profile,size,security,order),ids in blocks.items():
        rows=[data["rows"][i] for i in ids]
        require([r["case"]["slot"] for r in rows]==list(range(4)) and
                "".join("A" if r["case"]["width"]==1 else "B" for r in rows)==order,"incomplete quartet")
        for metric in ("service","scheduled") if run==NEW else ("service",):
            values=[r[metric]["p99"] for r in rows]
            a,b=[[v for v,arm in zip(values,order) if arm==key] for key in "AB"]
            for k in (0,2):
                start=k if order[k]=="A" else k+1
                end=k if order[k]=="B" else k+1
                yield dict(run=run,profile=profile,size=size,security=security,order=order,
                           pair=k//2,metric=metric,serial_record=ids[start],group_record=ids[end],
                           width=rows[end]["case"]["width"],serial_ns=values[start],group_ns=values[end],
                           delta_ns=values[end]-values[start],ratio=values[end]/values[start],
                           serial_repeat_difference_ns=a[1]-a[0],group_repeat_difference_ns=b[1]-b[0])
