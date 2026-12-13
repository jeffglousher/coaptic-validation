"""Release projection for the native Windows OSCORE comparison and its retained pilot."""
from datetime import datetime, timezone
import gzip
from io import BytesIO
from hashlib import sha256
import json
from pathlib import Path
from statistics import median

from replay import require
import secure_campaign as run

# Pins are independent of the contents of the submitted directory.
PROFILES = {
    "pilot-1": ("acc9c36e82cbe8e836edb3fa9efee3630e17c941",
                "ebb62cb769c6ccf6b5b79515c0b2fa3ed565455f78b63934af96ca0ef489869f",
                "be72fd8df8c7c2dcc64c972d4599e2ba708d31e5c7197d19a7ca5402bc0d6f08"),
    "run-1": ("51e3130a6a6dc1ca6253cb8a9fb6a77c31b90748",
              "533fc9cd826fdd4f31a18c91162be6d7bdb2b000a666cce5345156d33682d370",
              "1755e7e1030da693f9826294bf362ac1f6f38f1f184ed6d18077e9784beb3c34"),
}
FOLDER = "secure-windows"
INTERRUPTED = {19:dict(status="BLOCKED",sha256="e2c63700180ac34733f0ed4e6d3de88041394ccd53ce0b878b52b0b1a9e4dfaf",
                      reason="The Coaptic server exited before client startup with Windows 10048 "
                             "(address in use). No measured work or CPU grade. No substitute attempt.")}
PERIOD = run.grade.PERIOD
same = run.grade.same


def pinned(path, expected):
    require(path.is_file() and 0 < path.stat().st_size <= run.MIB, "window outside byte limit")
    data = path.read_bytes()
    if path.suffix == ".gz":
        require(sha256(data).hexdigest()==expected,"altered trial "+path.name)
        with gzip.GzipFile(fileobj=BytesIO(data),mode="rb") as stream:
            data=stream.read(2*run.MIB+1)
        require(len(data)<=2*run.MIB, "unbounded receipt")
    else:
        data=data.replace(b"\r\n",b"\n")
        require(sha256(data).hexdigest()==expected,"altered manifest "+path.name)
    value=json.loads(data)
    require(run.encoded(value)==data,"noncanonical evidence")
    return value


def clock(begin, end, previous):
    require(type(begin) is int and type(end) is int and previous<begin<end,
            "invalid interleaving or host time")
    return end


def attribution(report):
    # The client runs at most one Call. A previous completion may already
    # have consumed a full period when the next operation could first start.
    delays=report["start_delays_ns"]
    service=report["latencies_ns"]
    scheduled=[d+t for d,t in zip(delays,service,strict=True)]
    forced=0
    for i,t in enumerate(scheduled[:-1]):
        require(t<=PERIOD+delays[i+1],"overlapping single-flight operations")
        if t>=2*PERIOD:
            forced+=1
    misses=sum(v>=PERIOD for v in delays)
    require(forced<=misses,"forced start count")
    return dict(forced=forced,other_late=misses-forced,service_late=sum(v>=PERIOD for v in service))


def metadata(info,suite,pin,pilot):
    require(sha256(run.encoded(info)).hexdigest()==pin, "wrong policy, host or build")
    require(sha256(run.encoded(info["build"])).hexdigest()==run.PUBLIC_BUILD,
            "wrong compiler, source, platform, flags or binaries")
    require(info["checkouts"]["suite"]["revision"]==suite and
            info["checkouts"]["core"]["revision"]==run.CORE and
            all(item["status"]=="" for item in info["checkouts"].values()),"wrong checkout")
    expected=run.source()
    if suite in (PROFILES["pilot-1"][0],PROFILES["run-1"][0]):
        # Earlier releases used the active bind probe. Only these exact
        # externally pinned acquisitions can use that harness.
        del expected["tools/benchmark/udp_readiness.py"]
        expected["tools/benchmark/linux_cpu.py"]="7167418776579ed4f130890b9f589e7d3483f96cb19d6aa9994c383a5757b7df"
        expected["cross-library/benchmark/check_performance.py"]="325a889bf1453f3198c68ef7b9987feb2879facdf152921d5e5988ef69b541cc"
        expected["tools/benchmark/native_diagnostic.py"]="a74eb232670033b9bab8fc413abeea34c22452c6b481e2cd0e9fd83c0de9d197"
        expected["tools/benchmark/development_suite.py"]="92b7a3ab8f1260d483c330f396f83d140774a083f99574d37edc1a4df24cc16b"
        expected["cross-library/benchmark/secure_campaign.py"]="57e243a8f6aaf4619e16f6d1b4a81efd3d9d0a735652750c5e5279ebcb1e0334"
    if not pilot:
        require(same(info["policy"],run.POLICY) and same(info["sources"],expected),
                "review changes to the acquisition or benchmark sources")
    else:
        # The archived driver predates the socket-free timer and size accounting.
        for key,value in info["sources"].items():
            if not key.endswith("/secure_campaign.py"):
                require(expected.get(key)==value,"pilot input drift")


def verify_interruption(event,spec,fault,last):
    window=event["window"]
    require(set(event)=={"window","diagnostic","reason","error"} and
            event["error"]=="RuntimeError" and event["reason"]=="server exited before readiness"
            and set(window)=={"bindings","spec","start"} and not window["bindings"] and
            same(window["spec"],spec) and type(window["start"]) is int and last<window["start"]
            and fault["status"]=="BLOCKED","unsubstantiated setup failure")
    diagnostic=dict(event["diagnostic"])
    log=diagnostic.pop("server_log")
    require(sha256(log.encode()).hexdigest()=="eef36336cd6afd4d2e86af61566bcf6e95b0dd98171e33c099d218765f95de3a"
            and "10048" in log and "AddrInUse" in log, "changed preflight error")
    require(same(diagnostic,dict(accounting_status="no report; measured activity unknown",
        admission_diagnostics=False,client_log="",concurrency=1,independent_endpoints=False,
        message_type="con",operations=6400,partial_report=None,phase_timeout_seconds=45,
        policy="spin",security="oscore",size=64)), "moved failure to measured phase")
    return window["start"]


def witness(root):
    import secure_wire
    path=FOLDER+"/wire.json.gz"
    pin="6e5d1fee4430c4a375c7f7d605348ee22749e953a2244ed533d2f399605a9741"
    suite="7b06e036689d1bb1ae6c030b2f0a3c81dc67e982"
    doc=pinned(root/path,pin)
    grades=secure_wire.verify(doc,{k:run.HASHES[k] for k in (run.RUST,run.C)},
                              run.HASHES["client"],suite)
    summary=[]
    for row,grade in zip(doc["rows"],grades,strict=True):
        summary.append(dict(grade,server=row["server"],size=row["size"],events=len(row["events"])))
    return dict(rows=summary,policy=doc["policy"],evidence=path,suite=suite,sha256=pin)


def read(root,name):
    pilot=name=="pilot-1"
    suite,seal,profile=PROFILES[name]
    relative=FOLDER+"/"+name+"/"
    folder=root/relative
    manifest="campaign.json" if pilot else "incomplete.json"
    doc=pinned(folder/manifest,seal)
    keys={"info","plan","diagnostic","start","receipts","end","finished"}
    if not pilot:
        keys.add("timers")
    require(set(doc)==keys and doc["diagnostic"] is pilot and
            datetime.fromisoformat(doc["finished"]).tzinfo==timezone.utc,"wrong capture mode")
    metadata(doc["info"],suite,profile,pilot)
    require(same(doc["plan"],run.schedule(pilot)) and len(doc["receipts"])==len(doc["plan"]),
            "omitted or substituted window")
    initial={k:v for k,v in doc.items() if k not in ("end","finished")}
    initial["receipts"]=[]
    if not pilot:
        initial["timers"]=[]
    require(0<(folder/"plan.json").stat().st_size<=run.MIB,"plan size")
    raw=(folder/"plan.json").read_bytes().replace(b"\r\n",b"\n")
    require(raw==run.encoded(initial),"pre-capture roster changed")
    roster={"plan.json",manifest}
    owners,samples=set(),set()
    rows,timers,failures=[],[],[]
    last=doc["start"]
    require(type(last) is int and last>0,"campaign start")
    if not pilot:
        require(len(doc["timers"])==5,"missing clock control")

    def timer(previous):
        index=len(timers)
        trial=doc["timers"][index]
        require(set(trial)=={"start","end","metrics","sha256"},"timer schema")
        result=clock(trial["start"],trial["end"],previous)
        label=f"clock-{index}.json.gz"
        roster.add(label)
        values=pinned(folder/label,trial["sha256"])
        metrics=run.check_timer(values,result-trial["start"])
        require(same(metrics,trial["metrics"]) and trial["sha256"] not in samples,"stale timer")
        samples.add(trial["sha256"])
        timers.append(dict(metrics,evidence=relative+label))
        return result

    for spec,trial in zip(doc["plan"],doc["receipts"],strict=True):
        index=spec["slot"]
        if not pilot and index%8==0:
            last=timer(last)
        if not pilot and index in INTERRUPTED:
            fault=INTERRUPTED[index]
            require(same(trial,dict(slot=index,incomplete=fault["sha256"])),"hidden failure")
            label=f"{index:02}.incomplete.json.gz"
            roster.add(label)
            event=pinned(folder/label,fault["sha256"])
            last=verify_interruption(event,spec,fault,last)
            failures.append(dict(spec,**fault,kind=spec["server"],evidence=relative+label))
            continue
        require(set(trial)=={"slot","sha256","metrics"} and type(trial["slot"]) is int and
                trial["slot"]==index,"wrong receipt slot")
        label=f"{index:02}.json.gz"
        roster.add(label)
        row=pinned(folder/label,trial["sha256"])
        last=clock(row["start"],row["end"],last)
        run.check_layout(row)
        result=run.check_window(row,spec,doc["info"],owners,samples)
        require(same(result,trial["metrics"]),"changed window counters")
        raw=row["raw"]
        metrics=attribution(raw["report"])
        rows.append(dict(spec, **result, **metrics, kind=spec["server"], evidence=relative+label,
                         idle_ns=raw["idle"]["elapsed_ns"],
                         phases=raw["phase_durations_seconds"], ledger=raw["server_resources"],
                         client_layout={k:v for k,v in raw["report"].items() if k.endswith("_bytes")}))
    if not pilot:
        last=timer(last)
    require(type(doc["end"]) is int and last<doc["end"],"late or incomplete campaign")
    require({p.name for p in folder.iterdir()}==roster and
            sum((folder/f).stat().st_size for f in roster)<=24*run.MIB,"missing or unexpected evidence")
    return dict(pilot=pilot,suite=suite,manifest=relative+manifest,failures=failures,sha256=seal,
                build=doc["info"]["build"],policy=doc["info"]["policy"],timers=timers,windows=rows)


def band(values):
    values=list(values)
    return [median(values),min(values),max(values)]


def total(rows):
    rows=list(rows)
    require(rows,"empty protected sample")
    result={k:sum(r[k] for r in rows) for k in
            ("completed","verified_bytes","scheduled_misses","missed_starts",
             "forced","other_late","service_late","over_service_deadline")}
    result.update(windows=len(rows),timing=sum(r["timing_eligible"] for r in rows),
                  resolved=sum(r["cpu_floor_met"] for r in rows))
    for key in ("service_p50_ns","service_p99_ns","service_max_ns","scheduled_p50_ns",
                "scheduled_p99_ns","scheduled_jitter_ns","scheduled_max_ns","jitter_ns",
                "useful_per_second"):
        result[key]=band(r[key] for r in rows)
    for role in ("server","client"):
        for key in ("ticks","cpu_ns_per_completion","cycles_per_completion","idle_cpu_ns",
                    "private_before","private_after","peak_wset"):
            result[role+"_"+key]=band(r[role][key] for r in rows)
    return result


def compare(rows,size,interruptions=()):
    group=[r for r in rows if r["size"]==size]
    missing=[r for r in interruptions if r["size"]==size]
    require(len(group)+len(missing)==16,"incomplete size")
    pairs=[]
    for turn in range(4):
        by={r["arm"]:r for r in group if r["turn"]==turn}
        absent=[v for v in missing if v["turn"]==turn]
        roster=[*by.values(),*absent]
        require(len(roster)==4 and {r["arm"] for r in roster}==set(run.KINDS) and
                all(v["kind"]==run.KINDS[v["arm"]] for v in roster),
                "wrong repeat or workload")
        if absent:
            continue
        def endpoints(role):
            def costs(key):
                return [by[label][role][key] for label in "ACBD"]
            a,c,b,d=costs("cpu_ns_per_completion")
            x,z,y,w=costs("cycles_per_completion")
            return dict(coaptic=(a+c)/2,libcoap=(b+d)/2,
                        delta_ns=(a+c-b-d)/2,percent=100*(a+c-b-d)/(b+d) if b+d else None,
                        coaptic_repeat_ns=c-a,libcoap_repeat_ns=d-b,delta_cycles=(x+z-y-w)/2)
        pairs.append(dict(turn=turn,server=endpoints("server"),client=endpoints("client")))
    cpu=[p["server"] for p in pairs]
    noise=max(abs(p[k]) for p in cpu for k in ("coaptic_repeat_ns","libcoap_repeat_ns"))
    guard=max(noise,2*run.grade.TICK/run.grade.OPS)
    conditions=[]
    if missing:
        conditions.append("interrupted window")
    if any(not r["timing_eligible"] for r in group):
        conditions.append("timing")
    if any(not r["cpu_floor_met"] for r in group):
        conditions.append("CPU resolution")
    sign=0
    for candidate in (-1,1):
        if all(p["delta_ns"]*candidate>guard and p["delta_cycles"]*candidate>0 for p in cpu):
            sign=candidate
    if not sign:
        conditions.append("repeat variability or cycle agreement")
    direction="Inconclusive" if conditions else ("Lower" if sign<0 else "Higher")
    return dict(size=size,interrupted=len(missing),direction=direction,reasons=conditions,rounds=pairs,
                median_delta_ns=band(p["delta_ns"] for p in cpu),
                median_delta_percent=band(p["percent"] for p in cpu)
                    if all(p["percent"] is not None for p in cpu) else None,
                noise_ns=noise,guard_ns=guard,
                totals={kind:total(r for r in group if r["kind"]==kind)
                        for kind in (run.RUST,run.C)})


def load(root):
    pilot=read(root,"pilot-1")
    primary=read(root,"run-1")
    require(same(primary["build"],pilot["build"]),"different pilot binaries")
    windows=primary["windows"]
    return dict(wire=witness(root),pilot=pilot,run=primary,comparisons=[compare(windows,n,primary["failures"]) for n in (64,4096)])


def span(values,scale=1):
    if values is None:
        return "unresolved"
    v,lo,hi=values
    return f"{v/scale:.2f} [{lo/scale:.2f}, {hi/scale:.2f}]"


def markdown(data):
    primary=data["run"]
    pilot=data["pilot"]
    policy=primary["policy"]
    lines=["# Established OSCORE on Windows loopback","",
           f"Validation [{primary['suite']}]({primary['manifest']}). Native build {run.BUILT}. "
           f"Coaptic {run.CORE}. libcoap {run.LIB}. See [procedure and exclusions](../../../SECURE.md).",
           "",policy["profile"],"",policy["expected"],"",policy["limits"],"",policy["decision"],"",
           "Positive deltas mean Coaptic used more server CPU than libcoap. "
           "Per-stack values give the median [minimum, maximum] across completed windows only. "
           "Paired changes use complete four-arm rounds only. An interrupted attempt vetoes direction. No pooling between payload sizes.","",
           "| Bytes | Server | Verified | Deadline misses | Timing eligible | Both CPU floors | Useful/s | Service p99 ms | Scheduled p99 ms | Scheduled jitter ms | Server µs/GET | Client µs/GET |",
           "|---:|---|---:|---:|---:|---:|---|---|---|---|---|---|"]
    for comp in data["comparisons"]:
        for kind,t in comp["totals"].items():
            lines.append(f"| {comp['size']} | {kind} | {t['completed']} | {t['scheduled_misses']} | "
                         f"{t['timing']}/8 | {t['resolved']}/8 | {span(t['useful_per_second'])} | "
                         f"{span(t['service_p99_ns'],1e6)} | {span(t['scheduled_p99_ns'],1e6)} | "
                         f"{span(t['scheduled_jitter_ns'],1e6)} | {span(t['server_cpu_ns_per_completion'],1e3)} | "
                         f"{span(t['client_cpu_ns_per_completion'],1e3)} |")
    lines+=["","| Bytes | Paired Δ µs | Paired Δ % | Largest repeat gap µs | Guard µs | Server CPU direction | Unmet conditions |",
            "|---:|---|---|---:|---:|---|---|"]
    for c in data["comparisons"]:
        lines.append(f"| {c['size']} | {span(c['median_delta_ns'],1e3)} | "
                     f"{span(c['median_delta_percent'])} | {c['noise_ns']/1e3:.2f} | "
                     f"{c['guard_ns']/1e3:.2f} | {c['direction']} | {', '.join(c['reasons']) or 'None'} |")
    lines+=["","## Variability within each rotation","",
            "| Bytes | Round | Coaptic repeat Δ µs | libcoap repeat Δ µs | Server Δ µs | Server Δ cycles | Client Δ µs |",
            "|---:|---:|---:|---:|---:|---:|---:|"]
    for c in data["comparisons"]:
        for pair in c["rounds"]:
            p=pair["server"]
            lines.append(f"| {c['size']} | {pair['turn']+1} | {p['coaptic_repeat_ns']/1e3:.2f} | "
                         f"{p['libcoap_repeat_ns']/1e3:.2f} | {p['delta_ns']/1e3:.2f} | "
                         f"{p['delta_cycles']:.1f} | {pair['client']['delta_ns']/1e3:.2f} |")
    wire=data["wire"]
    lines+=["","## Separate authenticated wire control","",
            f"[Wire proof]({wire['evidence']}) at {wire['suite']}. "+wire["policy"]["oracle"],"",
            wire["policy"]["limits"],"",
            "| Server | Bytes | Measured reads | Data requests | Separate responses | Bootstrap Echo | All datagrams |",
            "|---|---:|---:|---:|---:|---:|---:|"]
    for r in wire["rows"]:
        v=r["measured_wire"]
        lines.append(f"| {r['server']} | {r['size']} | {r['verified_reads']} | {v['data_requests']} | "
                     f"{v['separate_con_responses']} | {r['bootstrap_echo_challenges']} | {r['events']} |")
    lines+=["","## Timer without sockets","",policy["timer"],"",
            "| Sample | Late starts | Median ms | p99 ms | Maximum ms |","|---|---:|---:|---:|---:|"]
    for n,r in enumerate(primary["timers"]):
        lines.append(f"| [{n+1}]({r['evidence']}) | {r['missed']}/6400 | {r['p50_ns']/1e6:.3f} | "
                     f"{r['p99_ns']/1e6:.3f} | {r['max_ns']/1e6:.3f} |")
    lines+=["","## Trial ledger","",
            "A and C repeat the same Coaptic binary. B and D repeat the same libcoap binary. "
            "Each complete window contains 6,400 verified responses. A late start is forced when the "
            "prior completion has already consumed the entire release period. Other late starts "
            "may include scheduling, driver or runtime delays. The 2.5 ms scheduled deadline "
            "and the 1 s operation timeout are distinct. See each compressed receipt for "
            "the original per-operation arrays and both endpoint snapshots.",""]
    for title,doc in (("Rotated comparison",primary),("Earlier four-window pilot, excluded",pilot)):
        lines += [f"### [{title}]({doc['manifest']})","",
                  "| Window | Arm | Bytes | Late starts | Forced | Service ≥2.5 ms | Scheduled misses | Timing | Server/client ticks | Idle ticks | Server/client private KiB after |",
                  "|---|---|---:|---:|---:|---:|---:|---|---:|---:|---:|"]
        for r in doc["windows"]:
            def both(k,unit):
                return " / ".join(f"{r[role][k]/unit:.0f}" for role in ("server","client"))
            lines.append(f"| [{r['slot']}]({r['evidence']}) | {r['arm']} | {r['size']} | "
                         f"{r['missed_starts']} | {r['forced']} | {r['service_late']} | "
                         f"{r['scheduled_misses']} | {'PASS' if r['timing_eligible'] else 'FAIL'} | "
                         f"{both('ticks',1)} | {both('idle_cpu_ns',run.grade.TICK)} | "
                         f"{both('private_after',1024)} |")
        lines.append("")
        for r in doc["failures"]:
            lines.extend([f"**[Window {r['slot']}]({r['evidence']}) · {r['arm']} · {r['size']} B · {r['status']}**. "+r["reason"],""])
    return "\n".join(lines)
