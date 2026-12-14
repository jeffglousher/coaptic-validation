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
import catchup_view

# Pins are independent of the contents of the submitted directory.
CURRENT="candidate-25207ac"
CURRENT_WIRE="b403a42156de818efc56dd8575a63a30857bab3821343ef5bd00bb0c17e4aeec"
RESOLUTION="resolution-25207ac"
RESOLUTION_WIRE="f2a4d986e8a7d8ad684a550af3e1cb8af2568545b9d1107ad6e0400f97d7bf7b"
META="metadata-1cb9dfc"
META_WIRE="31e063f1bfb23afae196db0f86e0396cc533721eaf69d4981010c52857941218"
PROFILES = {
    META: ("00988387c160ee9e318a6b97a678c838aec1d4ae",
           "af10261d57d7b95673881ca81edba04b99a20edd59e3b233803f17d17589693d",
           "30e034848d2639c1b6c3b934ca6edd0fa071b15a2aa2b882f7f1bcfaf78eec44"),
    RESOLUTION: ("c57fbfdc00efa0f533a6a4ef5748cf5017f36b7c",
                 "12f0d3c49129ba025913f0d665c1bfe62e6228cf42e9724a5645e888dfc598ba",
                 "588291401c66027a44150e93c8d1d217338a588fe0627adf515984d5aaa0bcd6"),
    CURRENT: ("b79da7d6da0dba6dabce37096395e1956887aa32",
              "39dc0831def1af05693eec707095f55a1295f3db08d4e1a23d4307be07d5c7dd",
              "7f489c44589ef53c0700633d3cf6c350fb9130b9e1af0fb7420e6b51233d2d9c"),
    "pilot-1": ("acc9c36e82cbe8e836edb3fa9efee3630e17c941",
                "ebb62cb769c6ccf6b5b79515c0b2fa3ed565455f78b63934af96ca0ef489869f",
                "be72fd8df8c7c2dcc64c972d4599e2ba708d31e5c7197d19a7ca5402bc0d6f08"),
    "run-2": ("0a8f1ff3005ad969d419787cb02a9f5ea8578634",
              "7942a23756cc18b23f5005df6b521ffcde4825ae638d01120976b47ee657c646",
              "9296bb654179d25affe1e3e7b9d6c5f9bae216349ead0286c98886b0e71a94f9"),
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
    overlap=sum(d>=PERIOD and t>=PERIOD for d,t in zip(delays,service,strict=True))
    return dict(forced=forced,other_late=misses-forced,service_late=sum(v>=PERIOD for v in service),
                late_both=overlap)


def missed_parts(row):
    """Partition misses by observed intervals, without assigning the delay to a process."""
    both=row["late_both"]
    start=row["missed_starts"]-both
    service=row["service_late"]-both
    combined=row["scheduled_misses"]-start-service-both
    parts=(start, service, both, combined)
    require(all(type(n) is int and n>=0 for n in parts)
            and start+both==row["forced"]+row["other_late"]
            and row["scheduled_misses"]<=row["completed"],"inconsistent deadline partition")
    return parts


def metadata(info,suite,pin,pilot):
    require(sha256(run.encoded(info)).hexdigest()==pin, "wrong policy, host or build")
    resolution = suite==PROFILES[RESOLUTION][0]
    shared = suite==PROFILES[META][0]
    candidate = resolution or suite==PROFILES[CURRENT][0]
    pins = run.METADATA if shared else run.CANDIDATE if candidate else run.ORIGINAL
    require(sha256(run.encoded(info["build"])).hexdigest()==pins.public_digest,
            "wrong compiler, source, platform, flags or binaries")
    require(info["checkouts"]["suite"]["revision"]==suite and
            info["checkouts"]["core"]["revision"]==(run.RESOLUTION_HEAD if resolution else pins.core) and
            all(item["status"]=="" for item in info["checkouts"].values()),"wrong checkout")
    expected=run.source()
    # These source-matched campaigns predate the multi-worker accounting limit.
    expected["cross-library/benchmark/secure_grade.py"]="7f03a6ffb9aca30b5b083c6c7dead731b49d5050a6e23131c1dedb50ec9fdc02"
    if shared:
        require(not pilot and info["wire_sha256"]==META_WIRE and
                same(info["policy"],run.POLICY) and same(info["sources"],expected),
                "different metadata campaign controls or source")
        return
    if resolution:
        expected["cross-library/benchmark/secure_campaign.py"]="f429b9899e1aa763d67fffc320e1f2113c1fa9d6377298ae349b6fe8c7aba62c"
        require(not pilot and info["wire_sha256"]==RESOLUTION_WIRE and
                same(info["policy"],run.RESOLUTION_POLICY) and same(info["sources"],expected),
                "different resolution campaign controls or source")
        return
    expected["cross-library/benchmark/secure_grade.py"]="40f9dfd0e728f4a956e8ee8e6ce87a8db12cc4d1880d61785ffa78aae81bddd3"
    if candidate:
        require(not pilot and info["wire_sha256"]==CURRENT_WIRE,"different candidate control")
        # The subsequent collector also checks the relay's observed hashes
        # directly at acquisition. Both versions require that check at replay.
        expected["cross-library/benchmark/secure_campaign.py"]="7b9d2241c09b382c091ff93237683678727ebf09a8de8f87224c1456e728dac6"
    if suite==PROFILES["run-2"][0]:
        expected["cross-library/benchmark/secure_campaign.py"]="0cff80408e9f5c3b0ec3d4115021c35356f58ecb973692198c26513b7461a053"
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


def witness(root, name=None, before=None):
    path=FOLDER+"/wire.json.gz"
    pin="6e5d1fee4430c4a375c7f7d605348ee22749e953a2244ed533d2f399605a9741"
    suite="7b06e036689d1bb1ae6c030b2f0a3c81dc67e982"
    pins=run.ORIGINAL
    if name is not None:
        require(name in (CURRENT,RESOLUTION,META),"unknown control")
        path=FOLDER+"/"+name+"-wire.json.gz"
        pin={RESOLUTION:RESOLUTION_WIRE,CURRENT:CURRENT_WIRE,META:META_WIRE}[name]
        suite=PROFILES[name][0]
        pins=run.METADATA if name==META else run.CANDIDATE
    doc=pinned(root/path,pin)
    grades=run.verify_wire(doc,pins,suite)
    if name is not None:
        require(type(before) is int and doc["rows"][-1]["end"] < before,
                "wire control must finish before timing")
    summary=[]
    for row,grade in zip(doc["rows"],grades,strict=True):
        summary.append(dict(grade,server=row["server"],size=row["size"],events=len(row["events"])))
    return dict(rows=summary,policy=doc["policy"],evidence=path,suite=suite,sha256=pin,core=pins.core)


def read(root,name,owners,samples):
    pilot=name=="pilot-1"
    resolution=name==RESOLUTION
    pins=run.METADATA if name==META else run.CANDIDATE if name in (RESOLUTION,CURRENT) else run.ORIGINAL
    candidate=run.needs_control(pins,pilot,resolution)
    ops=run.grade.LONG_OPS if resolution else run.grade.OPS
    suite,seal,profile=PROFILES[name]
    relative=FOLDER+"/"+name+"/"
    folder=root/relative
    manifest="incomplete.json" if name=="run-1" else "campaign.json"
    doc=pinned(folder/manifest,seal)
    keys={"info","plan","diagnostic","start","receipts","end","finished"}
    if not pilot:
        keys.add("timers")
    require(set(doc)==keys and doc["diagnostic"] is pilot and
            datetime.fromisoformat(doc["finished"]).tzinfo==timezone.utc,"wrong capture mode")
    metadata(doc["info"],suite,profile,pilot)
    require(same(doc["plan"],run.schedule(pilot,resolution)) and len(doc["receipts"])==len(doc["plan"]),
            "omitted or substituted window")
    initial={k:v for k,v in doc.items() if k not in ("end","finished")}
    initial["receipts"]=[]
    if not pilot:
        initial["timers"]=[]
    require(0<(folder/"plan.json").stat().st_size<=run.MIB,"plan size")
    raw=(folder/"plan.json").read_bytes().replace(b"\r\n",b"\n")
    require(raw==run.encoded(initial),"pre-capture roster changed")
    roster={"plan.json",manifest}
    rows,timers,failures=[],[],[]
    last=doc["start"]
    require(type(last) is int and last>0,"campaign start")
    if candidate:
        control=witness(root,name,before=last)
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
        if name==META:
            metrics.update(catchup_view.backlog(values, PERIOD))
        timers.append(dict(metrics,evidence=relative+label))
        return result

    for spec,trial in zip(doc["plan"],doc["receipts"],strict=True):
        index=spec["slot"]
        if not pilot and (not index or doc["plan"][index-1]["turn"]!=spec["turn"]):
            last=timer(last)
        if name=='run-1' and index in INTERRUPTED:
            fault=INTERRUPTED[index]
            require(same(trial,dict(slot=index,incomplete=fault["sha256"])),"hidden failure")
            label=f"{index:02}.incomplete.json.gz"
            roster.add(label)
            event=pinned(folder/label,fault["sha256"])
            last=verify_interruption(event,spec,fault,last)
            failures.append(dict(spec,**fault,campaign=name,kind=spec["server"],evidence=relative+label))
            continue
        require(set(trial)=={"slot","sha256","metrics"} and type(trial["slot"]) is int and
                trial["slot"]==index,"wrong receipt slot")
        label=f"{index:02}.json.gz"
        roster.add(label)
        row=pinned(folder/label,trial["sha256"])
        last=clock(row["start"],row["end"],last)
        run.check_layout(row,ops=ops,pins=pins)
        result=run.check_window(row,spec,doc["info"],owners,samples,pins,ops=ops)
        require(same(result,trial["metrics"]),"changed window counters")
        raw=row["raw"]
        metrics=attribution(raw["report"])
        missed_parts(dict(result,**metrics))
        rows.append(dict(spec, **result, **metrics, campaign=name, kind=spec["server"], evidence=relative+label,
                         idle_ns=raw["idle"]["elapsed_ns"],
                         phases=raw["phase_durations_seconds"], ledger=raw["server_resources"],
                         client_layout={k:v for k,v in raw["report"].items() if k.endswith("_bytes")}))
    if not pilot:
        last=timer(last)
    require(type(doc["end"]) is int and last<doc["end"],"late or incomplete campaign")
    require({p.name for p in folder.iterdir()}==roster and
            sum((folder/f).stat().st_size for f in roster)<=(16 if resolution else 24)*run.MIB,"missing or unexpected evidence")
    return dict(name=name,pilot=pilot,suite=suite,manifest=relative+manifest,failures=failures,sha256=seal,
                **({"candidate_wire":control} if candidate else {}),
                observed_core=doc["info"]["checkouts"]["core"]["revision"],
                build=doc["info"]["build"],policy=doc["info"]["policy"],timers=timers,windows=rows)


def band(values):
    values=list(values)
    return [median(values),min(values),max(values)]


def total(rows):
    rows=list(rows)
    require(rows,"empty protected sample")
    result={k:sum(r[k] for r in rows) for k in
            ("completed","verified_bytes","scheduled_misses","missed_starts",
             "forced","other_late","service_late","late_both","over_service_deadline")}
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


def _compare(rows,size,interruptions=()):
    """Decision arithmetic on summaries produced by read(). Public input enters at load()."""
    group=[r for r in rows if r["size"]==size]
    missing=[r for r in interruptions if r["size"]==size]
    require(len(group)+len(missing)==16,"incomplete size")
    require(len({r["campaign"] for r in group+missing})==1,"mixed campaigns")
    resolution=group[0]["campaign"]==RESOLUTION
    ops=run.grade.LONG_OPS if resolution else run.grade.OPS
    require((not resolution or size==64) and
            all(type(r["completed"]) is int and r["completed"]==ops for r in group),
            "mixed window lengths")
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
            # Recover whole cycles before subtracting. The checked resource-window
            # bound keeps each total well below the exact integer limit of binary64.
            x,z,y,w=(round(value*ops) for value in costs("cycles_per_completion"))
            return dict(coaptic=(a+c)/2,libcoap=(b+d)/2,
                        delta_ns=(a+c-b-d)/2,percent=100*(a+c-b-d)/(b+d) if b+d else None,
                        coaptic_repeat_ns=c-a,libcoap_repeat_ns=d-b,delta_cycles=(x+z-y-w)/(2*ops))
        pairs.append(dict(turn=turn,server=endpoints("server"),client=endpoints("client")))
    cpu=[p["server"] for p in pairs]
    noise=max(abs(p[k]) for p in cpu for k in ("coaptic_repeat_ns","libcoap_repeat_ns"))
    guard=max(noise,2*run.grade.TICK/ops)
    conditions=[]
    if missing:
        conditions.append("interrupted window")
    if any(not r["timing_eligible"] for r in group):
        conditions.append("timing")
    if any(not r["cpu_floor_met"] for r in group):
        conditions.append("CPU resolution")
    sign=next((s for s in (-1,1) if all(p["delta_ns"]*s>guard for p in cpu)),0)
    if not sign:
        conditions.append("repeat guard or inconsistent direction")
    if any(p["delta_ns"]*p["delta_cycles"]<=0 for p in cpu):
        conditions.append("cycle agreement")
    direction="Inconclusive" if conditions else ("Lower" if sign<0 else "Higher")
    return dict(size=size,interrupted=len(missing),direction=direction,reasons=conditions,rounds=pairs,
                median_delta_ns=band(p["delta_ns"] for p in cpu),
                median_delta_percent=band(p["percent"] for p in cpu)
                    if all(p["percent"] is not None for p in cpu) else None,
                noise_ns=noise,guard_ns=guard,
                totals={kind:total(r for r in group if r["kind"]==kind)
                        for kind in (run.RUST,run.C)})


COMPONENTS = {
    "core_heap_limit_bytes":"Client core heap request",
    "app_inline_bytes":"Client App including UDP scratch",
    "pending_call_metadata_bytes":"Client pending Call array",
    "verification_heap_bytes":"Driver body verification",
    "timing_heap_bytes":"Driver timing vector",
    "app_including_adapter_bytes":"Server App including adapter",
    "loop_future_borrowing_app_bytes":"Server loop future borrowing App"}


def timing_context(campaign):
    """Adjacent timers bracket a rotation. No time subtraction or attribution."""
    timers=campaign["timers"]
    require(len(timers)==5,"missing bracketing timer")
    result=[]
    for turn in range(4):
        for size in (64,4096):
            rows=[r for r in campaign["windows"] if r["turn"]==turn and r["size"]==size]
            require(len(rows)==4 and {r["arm"] for r in rows}==set(run.KINDS),"incomplete rotation")
            misses={k:sum(r["scheduled_misses"] for r in rows if r["kind"]==k)
                    for k in (run.RUST,run.C)}
            result.append(dict(turn=turn+1,size=size,misses=misses,slots=[r["slot"] for r in rows],
                               before=timers[turn]["missed"],after=timers[turn+1]["missed"]))
    return result


def timing_table(rows):
    lines=["","## 1cb9dfc deadline misses by rotation","",
           "Each rotation contains both sizes. Its two adjacent socket-free controls are shared "
           "across both rows. The trailing timer also precedes the next rotation. Each timer has "
           "6,400 scheduled starts. Each server has 12,800 scheduled completions per row. "
           "Timers run outside measurement windows and cannot assign a cause or offset a miss.","",
           "| Rotation | Bytes | Window IDs | Timer before | Coaptic late | libcoap late | Timer after |",
           "|---:|---:|---|---:|---:|---:|---:|"]
    for row in rows:
        slots=", ".join(str(w) for w in row["slots"])
        lines.append(f"| {row['turn']} | {row['size']} | {slots} | {row['before']} | "
                     f"{row['misses'][run.RUST]} | {row['misses'][run.C]} | {row['after']} |")
    return lines+[""]


def compare_storage(before,after):
    """Keep components separate. Only compare the two matching 16 s Rust profiles."""
    require((before["name"],after["name"])==(CURRENT,META) and
            same(before["policy"],run.POLICY) and same(after["policy"],run.POLICY),
            "unmatched layout campaign")
    def one(rows,key):
        first=rows[0][key]
        require(all(same(first,row[key]) for row in rows),"storage changed within profile")
        return first

    def values(doc,size):
        rows=[r for r in doc["windows"] if r["size"]==size]
        require(len(rows)==16 and
                all(r["completed"]==run.grade.OPS and r["kind"]==run.KINDS[r["arm"]] for r in rows)
                and {(r["turn"],r["arm"]) for r in rows}==
                      {(turn,arm) for turn in range(4) for arm in run.KINDS},"incomplete layout profile")
        client=one(rows,"client_layout")
        server=one([r for r in rows if r["kind"]==run.RUST],"ledger")
        out={k:client[k] if k in client else server[k] for k in COMPONENTS}
        require(all(type(v) is int and v>0 for v in out.values()),"missing component")
        return out

    results=[]
    for size in (64,4096):
        old,new=values(before,size),values(after,size)
        for k,label in COMPONENTS.items():
            results.append(dict(size=size,component=k,label=label,before=old[k],after=new[k],
                                change=new[k]-old[k]))
    return results


def component_table(rows):
    lines=["","## Matched Rust component sizes","",
           "Each payload has 16 client readings and eight Rust server readings per build. "
           "Both 16-second campaigns used the same native fixture and 1,024-byte blocks, "
           "one Call, one receive body rounded up to a whole block and one 1,024-byte transmit body. "
           "The server App includes its adapter. The client App includes UDP scratch. "
           "The timing and verification vectors belong to the driver. The heap request "
           "excludes allocator overhead. The borrowing future does not measure stack high water. "
           "No total, peer memory rank or attribution to an individual change follows.","",
           "| Payload B | Component | 25207ac B | 1cb9dfc B | Change B |",
           "|---:|---|---:|---:|---:|"]
    for r in rows:
        lines.append(f"| {r['size']} | {r['label']} | {r['before']:,} | {r['after']:,} | {r['change']:+,} |")
    return lines+[""]


def load(root):
    owners,samples=set(),set()
    pilot=read(root,"pilot-1",owners,samples)
    campaigns=[]
    for name,startup in ((META,"Shared transfer metadata, 16 s"),
                         (RESOLUTION,"Resolution check, 40 s"),
                         (CURRENT,"Rebuilt candidate, 16 s"), ("run-2","Passive owner check"),
                         ("run-1","Original bind probe")):
        doc=read(root,name,owners,samples)
        if name in (META,CURRENT,RESOLUTION):
            expected=run.RESOLUTION_POLICY if name==RESOLUTION else run.POLICY
            prior=pilot["build"]
            fresh=doc["build"]
            require(same(doc["policy"],expected) and
                    all(same(fresh[k],prior[k]) for k in prior if k not in ("binaries","inputs","sources"))
                    and fresh["binaries"][run.C]==prior["binaries"][run.C],
                    "different policy, platform, compiler, lock, C baseline or driver")
        else:
            require(same(doc["build"],pilot["build"]),"different campaign binaries")
        doc["startup"]=startup
        sizes=(64,) if name==RESOLUTION else (64,4096)
        doc["comparisons"]=[_compare(doc["windows"],n,doc["failures"]) for n in sizes]
        campaigns.append(doc)
    by_name={c["name"]:c for c in campaigns}
    require(same(by_name[RESOLUTION]["build"],by_name[CURRENT]["build"]),"different candidate builds")
    catchup=catchup_view.audit(pinned(root/catchup_view.FILE,catchup_view.PIN))
    return dict(catchup=catchup,wire=witness(root),resolution_wire=by_name[RESOLUTION].pop("candidate_wire"),
                candidate_wire=by_name[CURRENT].pop("candidate_wire"),
                metadata_wire=by_name[META].pop("candidate_wire"),
                timing_context=timing_context(by_name[META]),
                components=compare_storage(by_name[CURRENT],by_name[META]),
                pilot=pilot,campaigns=campaigns)


def span(values,scale=1):
    if values is None:
        return "unresolved"
    v,lo,hi=values
    return f"{v/scale:.2f} [{lo/scale:.2f}, {hi/scale:.2f}]"


def markdown(data):
    campaigns=data["campaigns"]
    policy=run.POLICY
    lines=["# Established OSCORE on Windows loopback","",
           f"Stock libcoap {run.LIB}. See [procedure and exclusions](../../../SECURE.md).",
           "",policy["profile"],"",policy["expected"],"",policy["eligible"],"",
           "Native plgd 3.9.2 OSCORE performance with separate CON responses is NOT TESTED. "
           "Its positive interoperability checks are separate from the older Go composite.","",policy["limits"],"",policy["decision"],"",
           "Positive deltas mean Coaptic used more server CPU than libcoap. "
           "Per-stack values give the median [minimum, maximum] across completed windows only. "
           "Paired changes use complete four-arm rounds only. An interrupted attempt vetoes direction. No pooling between payloads, builds or window lengths.","",
           "All runs after run 1 used passive UDP ownership checks. Run 1 retained the original bind probe. "
           "The 1cb9dfc and 25207ac builds differ in both Rust binaries. Changes across runs cannot be attributed to the server alone. "
           "The 40 s follow-up uses the same 25207ac binaries with a larger timing vector. "
           "For the 40 s run only PLAN.md differs between Coaptic 25207ac and checkout a3a1c4a. "
           "Each campaign has separate arms, controls and decisions. See the trial ledger for the interrupted attempt.",""]
    for doc in campaigns:
        lines+=campaign_table(doc)
    return "\n".join(lines+timing_table(data["timing_context"])+component_table(data["components"])+
                     catchup_view.markdown(data)+controls(data))


def campaign_table(primary):
    build=primary["build"]["sources"]
    lines=[f"## {primary['startup']} · [{primary['suite']}]({primary['manifest']})","",
           f"Coaptic {build['core']['commit']}. Native build {build['suite']['commit']}.",
           f"Observed Coaptic checkout {primary['observed_core']}.",
           f"Each full window scheduled {primary['policy']['ops']:,} GETs at 400/s.","",
           "| Bytes | Server | Verified | Deadline misses | Timing eligible | Both CPU floors | Useful/s | Service p99 ms | Scheduled p99 ms | Scheduled jitter ms | Server µs/GET | Client µs/GET |",
           "|---:|---|---:|---:|---:|---:|---|---|---|---|---|---|"]
    for comp in primary["comparisons"]:
        for kind,t in comp["totals"].items():
            lines.append(f"| {comp['size']} | {kind} | {t['completed']} | {t['scheduled_misses']} | "
                         f"{t['timing']}/8 | {t['resolved']}/8 | {span(t['useful_per_second'])} | "
                         f"{span(t['service_p99_ns'],1e6)} | {span(t['scheduled_p99_ns'],1e6)} | "
                         f"{span(t['scheduled_jitter_ns'],1e6)} | {span(t['server_cpu_ns_per_completion'],1e3)} | "
                         f"{span(t['client_cpu_ns_per_completion'],1e3)} |")
    lines+=["","Each late GET belongs to exactly one column. Start only, service only and both "
            "identify which intervals reached 2.5 ms. Sum only means neither reached 2.5 ms alone. "
            "Service includes the client and host runtime. These intervals cannot identify a cause.","",
            "| Bytes | Server | Start only | Service only | Both | Sum only | Late GETs |",
            "|---:|---|---:|---:|---:|---:|---:|"]
    for comparison in primary["comparisons"]:
        for kind,total in comparison["totals"].items():
            cells=" | ".join(f"{n:,}" for n in missed_parts(total))
            lines.append(f"| {comparison['size']} | {kind} | {cells} | {total['scheduled_misses']:,} |")
    lines+=["","| Bytes | Paired Δ µs | Paired Δ % | Largest repeat gap µs | Guard µs | Server CPU direction | Unmet conditions |",
            "|---:|---|---|---:|---:|---|---|"]
    for c in primary["comparisons"]:
        lines.append(f"| {c['size']} | {span(c['median_delta_ns'],1e3)} | "
                     f"{span(c['median_delta_percent'])} | {c['noise_ns']/1e3:.2f} | "
                     f"{c['guard_ns']/1e3:.2f} | {c['direction']} | {', '.join(c['reasons']) or 'None'} |")
    lines+=["","## Variability within each rotation","",
            "| Bytes | Round | Coaptic repeat Δ µs | libcoap repeat Δ µs | Server Δ µs | Server Δ cycles | Client Δ µs |",
            "|---:|---:|---:|---:|---:|---:|---:|"]
    for c in primary["comparisons"]:
        for pair in c["rounds"]:
            p=pair["server"]
            lines.append(f"| {c['size']} | {pair['turn']+1} | {p['coaptic_repeat_ns']/1e3:.2f} | "
                         f"{p['libcoap_repeat_ns']/1e3:.2f} | {p['delta_ns']/1e3:.2f} | "
                         f"{p['delta_cycles']:.1f} | {pair['client']['delta_ns']/1e3:.2f} |")
    return lines+[""]


def wire_table(wire):
    lines=["","## Separate authenticated wire control","",
           f"Coaptic {wire['core']}. SHA-256 {wire['sha256']}.","",
            f"[Wire proof]({wire['evidence']}) at {wire['suite']}. "+wire["policy"]["oracle"],"",
            wire["policy"]["limits"],"",
            "| Server | Bytes | Measured reads | Data requests | Separate responses | Bootstrap Echo | All datagrams |",
            "|---|---:|---:|---:|---:|---:|---:|"]
    for r in wire["rows"]:
        v=r["measured_wire"]
        lines.append(f"| {r['server']} | {r['size']} | {r['verified_reads']} | {v['data_requests']} | "
                     f"{v['separate_con_responses']} | {r['bootstrap_echo_challenges']} | {r['events']} |")
    return lines


def controls(data):
    policy=data["campaigns"][0]["policy"]
    lines=wire_table(data["metadata_wire"])+wire_table(data["resolution_wire"])
    lines+=wire_table(data["candidate_wire"])+wire_table(data["wire"])
    lines+=["","## Timer without sockets","",policy["timer"],"",
            "| Run | Sample | Late starts | Median ms | p99 ms | Maximum ms |","|---|---|---:|---:|---:|---:|"]
    for doc in data["campaigns"]:
        for n,r in enumerate(doc["timers"]):
            lines.append(f"| {doc['name']} | [{n+1}]({r['evidence']}) | {r['missed']}/6400 | "
                         f"{r['p50_ns']/1e6:.3f} | {r['p99_ns']/1e6:.3f} | {r['max_ns']/1e6:.3f} |")
    lines+=["","## Trial ledger","",
            "A and C repeat the same Coaptic binary. B and D repeat the same libcoap binary. "
            "Complete windows contain 16,000 verified responses in the 40 s study and 6,400 elsewhere. A late start is forced when the "
            "prior completion has already consumed the entire release period. Other late starts "
            "may include scheduling, driver or runtime delays. The 2.5 ms scheduled deadline "
            "and the 1 s operation timeout are distinct. See each compressed receipt for "
            "the original per-operation arrays and both endpoint snapshots.",""]
    for doc in [*data["campaigns"],data["pilot"]]:
        title=doc.get("startup","Earlier four-window pilot, excluded")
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
    return lines
