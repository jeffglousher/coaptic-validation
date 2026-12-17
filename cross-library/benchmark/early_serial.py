"""Cross-check the three first Windows serial captures and separate ACK counters."""
import check_dispatch
import check_paired_host
import dispatch_control
import grouped_replay as group
import host_control as host
import host_rotations as later
from replay import require
from scope_gate import seal


ORIGINAL="host_control"
PAIRED="paired_host"
MODES="dispatch_control"
ACK="ack_control"
TITLES={ORIGINAL:"Earlier serial service",PAIRED:"Earlier serial completions",MODES:"Earlier dispatch"}
PINS={
    ORIGINAL:"7ff711d852830a2746c75eb21f7be2e330255530cd4dd6b256dff2d66113517d",
    PAIRED:"48a37549dec697a9ca9f99c8cfbe7cd66390a8129004487c2e5d9508cb6dafef",
    MODES:"29bed84e77261d539b76ba9673c977306baea755785f2c97da17199f0cca12f9",
    ACK:"641c54060b1f04823e6369b8ea7215baa13b535459341d8f32408c158f8c6908",
}
FIRST="e8392ef7154c2c634fa1c39678d598d9ff5f2e5a"
CORE="41df7b75a38667ab0bb181267b3eb94d7104c0d2"
FIXTURE="bfa243bbf25edfaeb3de768701f49bea256f6dc8"
ROOT="#/early_serial/rows/"
ARCHIVE="evidence/windows-20261211/results.json#"
N=host.OPS
PERIOD=host.PERIOD_NS


def window(run,index,plan,row,source,seen):
    raw=row["raw"]
    r=raw["report"]
    paired=run!=ORIGINAL
    c=plan["server"].startswith("libcoap")
    require(row["status"]=="PASS" and r["completed"]==r["attempted"]==r["requested_operations"]==N
            and not r["failed"] and not r["unattempted"] and r["concurrency"]==raw["concurrency"]==1
            and r["scheduled_dispatch_span_ns"]==(N-1)*PERIOD and not r["pacing_dropped_operations"]
            and r["timing_heap_bytes"]==(24 if paired else 8)*N and r["warmup"]==host.WARMUP
            and raw["resource_window_ns"]>=r["elapsed_ns"]
            and raw["cpu_boundary"]=="post-warmup ready/run to measured/report; excludes JSON formatting"
            and raw["independent_endpoints"] is False and raw["message_type"]=="con",
            "incomplete serial capture")
    require(raw["client_sha256"]==source["client"] and raw["server_sha256"]==source["libcoap" if c else "server"]
            and (raw["server_resources"] is None)==c,"inconsistent server attribution")
    metrics=group.series(r,1,paired,seen,count=N)
    require(metrics["service"]["p99"]==row["summary"]["p99_ns"]
            and metrics["late"]==row["summary"].get("scheduled_misses")
            and (not paired or r["dispatch_indices"]==list(range(N))),"inconsistent serial timing")
    if paired:
        # Check absolute times as well as latency relative to due time.
        later.serial(r,set())
    storage={k:r[k] for k in ("app_inline_bytes","core_heap_limit_bytes","udp_scratch_bytes",
             "pending_call_metadata_bytes","timing_heap_bytes","verification_heap_bytes","rx_body_slots")}
    return dict(run=run,window=index,case=plan,receipt=seal(row),origin=f"{ARCHIVE}/{run}/rows/{index}",
                actor="libcoap" if c else "coaptic",verified=N,capture_status=row["status"],comparison_verdict="UNRANKED",
                client=group.counters(raw,"client",count=N),server=group.counters(raw,"server",count=N),
                client_storage=storage,ledger=raw["server_resources"],elapsed_ns=r["elapsed_ns"],
                useful_per_second=N*1e9/r["elapsed_ns"],resource_ns=raw["resource_window_ns"],
                gate_excess_ns=raw["resource_window_ns"]-r["elapsed_ns"],period_ns=PERIOD,
                phases=raw["phase_durations_seconds"],idle_ns=raw["idle"]["elapsed_ns"],sent=r["sent_datagrams"],
                received=r["received_datagrams"],bootstrap_echo_retries=r["bootstrap_echo_retries"],**metrics)


def variants(archive):
    first,pair=archive[ORIGINAL],archive[PAIRED]
    require(host.regrade(first)==first["comparison"] and first["c_build"]==pair["c_build"]
            and first["c_build"]["suite_commit"]==FIXTURE and first["c_build"]["commit"]==later.C
            and first["c_build"]["sha256"]==host.LEGACY_C and group.REFERENCE==PERIOD==2_500_000,
            "different early fixture")
    check_paired_host.verify(pair,archive[group.NEW])
    check_dispatch.check(archive)
    sources={}
    for name in TITLES:
        ref=first if name==ORIGINAL else pair
        b=ref["build"]
        suite=b["sources"]["suite"]["commit"]
        core=b["sources"]["core"]["commit"]
        require((core,suite)==((CORE,FIRST) if name==ORIGINAL else
                (group.CORE,"330e5f25dd834a05a0808b5e2d32d1c285c9cb76")),"unknown build receipt")
        sources[name]=dict(source=PINS[name],runner=archive[name].get("runner",suite),core=core,
                           reported_build_suite=suite,client_build=FIRST if name==ORIGINAL else group.INSTRUMENTED,
                           server_build=FIRST if name==ORIGINAL else group.ORIGINAL,
                           client=ref["client_hash"],server=ref["server_hashes"]["coaptic-async"],
                           libcoap=ref["c_build"]["sha256"],profile=b["build_profile"],
                           harness=b["harness"],compiler=b["compiler"],build_receipt=seal(b))
    for role,prior in (("client",group.NEW),("server",group.OLD)):
        require(archive[prior]["build"]["binaries"][role]["sha256"]==sources[PAIRED][role],
                "different earlier group binary")
    return sources


def distinct(archive,seen):
    """Identical dispatch positions are expected. Identical timing streams need review."""
    base,trial=(later.perf.unpack(archive[k]["payload"]) for k in ("current_performance","deadline_experiment"))
    campaigns=[(n,archive[n]["rows"]) for n in (group.OLD,group.NEW)]+list(later.groups(base,trial))
    for _,rows in campaigns:
        for row in rows:
            r=row["raw"]["report"]
            for key in ("latencies_ns","start_delays_ns"):
                if key in r:
                    sign=seal(r[key])
                    require(sign not in seen,"copied native timing sequence")
                    seen.add(sign)
    require(len(seen)==608,"missing native timing series")


def equivalent(r):
    """Only the old Coaptic spelling is an alias. Keep modes, protocol, size and counts intact."""
    values={k:r[k] for k in ("case","verified_reads","verified_bytes","exchange","wire",
                             "readiness_echo_challenges","driver_echo_challenges")}
    require(seal(values)==r["summary_sha256"],"different wire summary")
    if values["case"].startswith(("coaptic-unprotected-","coaptic-OSCORE-")):
        values["case"]=values["case"].replace("coaptic-","coaptic-async-",1)
    return seal(values)


def link_summaries(out,other):
    first=list(map(equivalent,out))
    second=list(map(equivalent,other))
    require(len(set(first))==len(set(first+second))==18,"unexpected ACK aliases")
    for i,r in enumerate(out):
        r["mode_summary_sha256"]=first[i]
        r["equivalent_early"]=[j for j,v in enumerate(first) if i!=j and v==first[i]]
        r["equivalent_later"]=[j for j,v in enumerate(second) if v==first[i]]


def comparisons(archive,rows):
    out=[]
    for key in (ORIGINAL,PAIRED):
        for case,summary in sorted(archive[key]["comparison"].items()):
            positions=[i for i,r in enumerate(rows) if r["run"]==key and r["case"]["case"]==case]
            require(len(positions)==8 and summary["status"]=="PARTIAL","wrong early comparison")
            out.append(dict(run=key,case=case,windows=positions,summary=summary,
                            origin=f"{ARCHIVE}/{key}/comparison/{case}"))
    require(sorted(i for r in out for i in r["windows"])==list(range(64)),"missing comparison window")
    return out


def receipts(archive,rotations):
    out=[]
    other=rotations["preflights"]
    for key,field in ((ACK,"runs"),(MODES,"wire")):
        capture=archive[key]
        for i,r in enumerate(capture[field]):
            digest=seal(r)
            matches=[j for j,p in enumerate(other) if p["summary_sha256"]==digest]
            c=r["case"].startswith("libcoap")
            out.append(dict(source=key,runner=capture["runner"],index=i,summary_sha256=digest,
                            origin=f"{ARCHIVE}/{key}/{field}/{i}",actor="libcoap" if c else "coaptic",
                            server_image=archive[ACK]["binaries"]["libcoap" if c else "coaptic"],
                            matching_later_indices=matches,**r))
    require(len(out)==24 and len(other)==36 and all(r["verified_reads"]==32 for r in out)
            and all(i in r["matching_later_indices"] and r["server_image"]!=other[i]["server_sha256"]
                    for i,r in enumerate(out))
            and len({r["summary_sha256"] for r in out})==20
            and len({r["summary_sha256"] for r in out+other})==22,"different ACK summary coverage")
    link_summaries(out,other)
    return out


def collect(archive,rotations):
    require({k:seal(archive[k]) for k in PINS}==PINS,"changed early host control")
    sources=variants(archive)
    seen=set()
    rows=[]
    for key,source in sources.items():
        plan=dispatch_control.plan() if key==MODES else host.plan()
        for i,(case,r) in enumerate(zip(plan,archive[key]["rows"],strict=True)):
            rows.append(window(key,i,case,r,source,seen))
    require(len(rows)==96 and len(seen)==160,"incomplete serial schedule")
    distinct(archive,seen)
    return dict(inputs=sources,rows=rows,comparisons=comparisons(archive,rows),c_build=archive[ORIGINAL]["c_build"],ack_source=PINS[ACK],
                recovery=archive[ACK]["libcoap_handler_recovery"],preflights=receipts(archive,rotations))


def samples(data):
    for i,r in enumerate(data["rows"]):
        s=r["stream"]
        for j,service in enumerate(s["service"]):
            delay=pos=total=late=None
            if s["delay"] is not None:
                pos=s["dispatch"][j]
                delay=s["delay"][j]
                total=delay+service
                late=total>=PERIOD
            yield dict(record=i,position=j,dispatch=pos,delay_ns=delay,service_ns=service,finish_from_due_ns=total,
                       late=late,pointer=f"{ROOT}{i}/stream/service/{j}")
