"""Replay the original version-three development suite at its recorded revisions."""
from dataclasses import dataclass
from hashlib import sha256
import json
import math
from pathlib import Path
import re
from statistics import median
import sys

from replay import require

BENCH=Path(__file__).resolve().parents[2]/"tools/benchmark"
NAME="fixed-profiles-21f66d6.json"
CORE="6b539f1e973ce1141f57dea1e4b5731778fffbca"
SUITE="21f66d6f79107f8e2ab407b45bc4c955bdc2261f"
RAW="bf7e55502299a7e77e8867a9e8512cac9664e28a9e1f86b4ab088d22788d2611"
BUILD="6185ed1181c0c1ecedc67e2799e9c28b2ec3564a2443e1ab8a588ff873e9b5f4"
PREPARED="0681c58d66ad5a54aa977e62a4816596164d55ccad4c7c95711908ada2643446"
PIN="c5826b78305fc83cf2f5a7b68cd02100c3ac4df9bdf5fc45214bd0b73f1517c8"
SCOPE=("Real loopback GET/CON with a Coaptic client. Four warmups and 32 measured completions per cell. "
       "One sample per configuration. The client spins and uses startup-allocated pools for all server profiles. Volatile established OSCORE. "
       "The separate reliability and Observe proofs use synchronous servers only. "
       "No peer ranking, CPU, tail, sustained or device qualification.")
MEMORY=("App includes its adapter, scratch and inline pools. Add only requested pool heap for the App subtotal. "
        "The borrowing async future and representation heap are separate. "
        "Client App, requested pools, verification and timing buffers are distinct. No allocator overhead, full stack, runtime, kernel or peak estimate.")


@dataclass(frozen=True)
class Run:
    result:str=RAW
    prepared:str=PREPARED
    build:str=BUILD
    suite:str=SUITE
    core:str=CORE
    pin:str=PIN
    name:str=NAME
    cached:bool=False
    client:str=""


def digest(data):
    return sha256(data).hexdigest()


def exact(a,b):
    def dump(v):
        return json.dumps(v,allow_nan=False,sort_keys=True,separators=(",",":"))
    return dump(a)==dump(b)


def canonical(doc):
    return json.dumps(doc,sort_keys=True,ensure_ascii=True,allow_nan=False,separators=(",",":"))+"\n"


def project(stage,run=Run(),client_stage=None):
    """Generate this private projection once from the pinned local acquisition."""
    paths=[stage/name for name in ("result.json","prepared.json","build.log")]
    require(all(p.stat().st_size<=bound for p,bound in zip(paths,(2**21,65536,2**24))),"size")
    raw,prepared,log=[p.read_bytes() for p in paths]
    require([digest(b) for b in (raw,prepared,log)]==[run.result,run.prepared,run.build],"wrong private acquisition")
    doc=json.loads(raw)
    prep=doc["preparation"]
    client=prep
    if run.client:
        other=(client_stage/"prepared.json").read_bytes()
        require(digest(other)==run.client,"wrong frozen client build")
        client=json.loads(other)
        require(client["host"]==prep["host"],"wrong frozen host")
        doc["frozen_client"]=dict(prepared=run.client,binary=client["binaries"]["client"])
    require(exact(client,doc.pop("client_preparation")) and exact(prep,json.loads(prepared))
            and prep["host"]==doc["host"],"different build, client or host")
    host=doc["host"].pop("hostname")
    prep.pop("host")
    for row in prep["sources"].values():
        row.pop("path")
    for row in prep["tools"].values():
        row.pop("path")
    prep["lock"]={k:v for k,v in prep["lock"].items() if not k.endswith("_path")}
    prep["build_command"][0]="cargo"
    prep["build_command"][6]="tools/benchmark/native/Cargo.toml"
    names={"coaptic"}|{Path(v["file"]).stem for v in prep["binaries"].values()}
    artifacts={}
    for line in log.splitlines():
        if not line.startswith(b"{"):
            continue
        event=json.loads(line)
        if event.get("reason")!="compiler-artifact" or event["target"]["name"] not in names:
            continue
        name=event["target"]["name"]
        require(name not in artifacts,"duplicate build artifact")
        artifacts[name]={k:event[k] for k in ("features","profile","fresh")}
    require(set(artifacts)==names,"missing build artifact")
    for v in prep["binaries"].values():
        require(digest((stage/v["file"]).read_bytes())==v["sha256"],"changed binary")
    doc["acquisition"]=dict(result=run.result,prepared=run.prepared,build=run.build,artifacts=artifacts)
    data=canonical(doc)
    require(host not in data and not re.search(r"(?i)\b[A-Z]:[\\/]|\\users\\|credential|master_secret",data),
            "unexpected private field")
    return data


def source(doc,suite,run):
    prep=doc["preparation"]
    receipt=doc["acquisition"]
    require(all(type(t) in (int,float) and math.isfinite(t) and t>0 for t in
                (prep["build_seconds"],prep["preparation_seconds"],doc["total_seconds"]))
            and prep["build_seconds"]<=prep["preparation_seconds"],"invalid build timings")
    require(doc["schema"]==prep["schema"]==suite.SCHEMA=="coaptic-development-suite/3"
            and prep["kind"]=="prepared" and prep["passed"] is True
            and receipt["result"]==run.result and receipt["prepared"]==run.prepared and receipt["build"]==run.build
            and prep["sources"]["core"]["commit"]==run.core and prep["sources"]["suite"]["commit"]==run.suite
            and prep["lock"]["selected_sha256"]=="08564710d38382143e8d54f9f436fc703fca3c49207968fc3e00996772f2760e"
            and prep["compiler"].startswith("rustc 1.99.0") and prep["cargo"].startswith("cargo 1.99.0")
            and not prep["flags"]["config_files"] and not any(prep["flags"]["rustflags"].values())
            and set(prep["harness"])==set(suite.SOURCES),"development source")
    for name,wanted in prep["harness"].items():
        lf=(BENCH/name).read_bytes().replace(b"\r\n",b"\n")
        require(wanted in {digest(lf),digest(lf.replace(b"\n",b"\r\n"))},"development harness changed")
    images=prep["binaries"]
    require(set(images)==set(suite.BINARIES) and
            len({b["sha256"] for b in images.values()})==4 and
            0<sum(b["bytes"] for b in images.values())==prep["prepared_binary_bytes"]<=32*2**20,
            "wrong binary inventory")
    for role,name in suite.BINARIES.items():
        require(images[role]["file"]==name+".exe" and len(images[role]["sha256"])==64,"wrong role")
    records=receipt["artifacts"]
    require(set(records)==set(suite.BINARIES.values())|{"coaptic"} and
            all(x["fresh"] is run.cached and x["profile"]["opt_level"]=="3" for x in records.values()) and
            records["coaptic"]["features"]==["alloc","oscore","std"],"wrong build freshness")
    require(exact(doc["configuration"],suite.configuration())
            and doc["configuration_sha256"]==suite.fingerprint(doc["configuration"])
            and doc["kind"]=="run" and doc["passed"] is True and doc["within_minute"] is True
            and 0<doc["total_seconds"]<=60 and not doc["not_run"],"wrong development workload")


def cpu(socket,role,n):
    measured=socket["cpu_cost"][role]
    ticks=0
    for mode in ("user_seconds","system_seconds"):
        start,end=(socket[k][role]["cpu_"+mode] for k in ("before","after"))
        require(0<=start<=end and measured[mode]==end-start and (64.0*(end-start)).is_integer(),
                "wrong CPU component")
        ticks+=int(64*(end-start))
    require(measured["total_seconds"]==ticks/64 and measured["ns_per_verified_operation"]==ticks*15625000/n
            and ticks<20 and (ticks-2)*15625000<=socket["resource_window_ns"],"unexpected CPU resolution or denominator")
    return ticks



def check_sample(socket,worker_seconds,suite):
    """Additional invariants of this short, loss-free spin campaign."""
    from native_diagnostic import validate_profile_resources
    r=socket["report"]
    ledger=socket["server_resources"]
    validate_profile_resources(ledger,socket["server_kind"],ledger["resource_profile"],r["bytes"],
                               r["security"],ledger["rx_datagram_bytes"])
    sync=socket["server_kind"]=="coaptic-mio"
    payloads=sum(ledger[k+"_slots"]*ledger[k+"_datagram_bytes"]+
                 ledger[k+"_body_slots"]*ledger[k+"_body_bytes"] for k in ("rx","tx"))
    expected="coaptic-native-mio-resources/1" if sync else "coaptic-native-server-resources/2"
    require(ledger["schema"]==expected and not any("future" in key and key!="loop_future_borrowing_app_bytes"
                for key in ledger) and (ledger["storage"]!="fixed" or
                ledger["app_including_adapter_bytes"]>=ledger["adapter_inline_bytes"]+payloads),
            "incompatible App memory ledger")
    options=suite.socket_options(ledger["resource_profile"])
    require(all(exact(socket[key],wanted) for key,wanted in options.items()),"outer socket profile")
    c=options["concurrency"]
    count=suite.OPERATIONS
    blocks=(r["bytes"]+1023)//1024
    require(exact(r.get("dispatch_indices"),list(range(count))) and
            exact(r.get("start_delays_ns"),[0]*count)
            and r["readability_waits"]==r["readability_timeouts"]==0
            and r["peak_pending"]==c and r["sent_datagrams"]==r["received_datagrams"]==blocks*count
            and r["total_sent_datagrams"]==blocks*(count+suite.WARMUP),"short spin sample or datagrams")
    if c>1:
        pairs=r["endpoint_transport"]
        # Each endpoint needs enough requests and replies for its own verified
        # objects. Aggregate totals alone can hide an unserved endpoint.
        port=int(pairs["server"].split(":")[1])
        completed=r["verified_completions"]
        require(port not in pairs["local_ports"] and sum(r["overlapping_completions"])==count-1
                and sum(completed)==count and min(completed)>0,"missing endpoint or overlap")
        require(exact(completed,[count//c]*c),"uneven service in fixed cohort")
        for role in ("sent","received"):
            require(exact(pairs["measured_"+role+"_datagrams"],[k*blocks for k in completed])
                    and exact(pairs[role],[(k+suite.WARMUP//c)*blocks for k in completed]),
                    "per-endpoint block count")
    phases=socket.get("phase_durations_seconds",{})
    require(set(phases)=={"server_startup_bind","client_startup_and_warmup","measurement_and_report",
                        "cleanup","resource_window","total"}
            and all(type(t) in (int,float) and math.isfinite(t) and 0<t<=10 for t in (*phases.values(),worker_seconds))
            and r["elapsed_ns"]<=socket["resource_window_ns"]==round(phases["resource_window"]*1e9)
            and phases["resource_window"]<=phases["measurement_and_report"]<=phases["total"]<=worker_seconds
            and sum(phases[k] for k in ("server_startup_bind","client_startup_and_warmup",
                                     "measurement_and_report","cleanup"))<=phases["total"],
            "socket phase timings")


def replay(doc,suite,run):
    source(doc,suite,run)
    images=dict(doc["preparation"]["binaries"])
    require(("frozen_client" in doc)==bool(run.client),"frozen client presence")
    if run.client:
        require(doc["frozen_client"]["prepared"]==run.client,"wrong frozen client")
        images["client"]=doc["frozen_client"]["binary"]
    checks=doc["reliability"]
    require(len(checks)==9 and all(c["passed"] is True and c["server_kind"]=="coaptic-mio" for c in checks)
            and checks[0]["kind"]=="independent-body-corruption-and-security-recovery"
            and checks[0]["output"].strip()==("native client: independent exact body, corrupt refusal/recovery, "
                                               "unprotected/wrong-key refusal and fresh protected Block2 PASS"),"common reliability")
    for (profile,_),proof in zip(suite.PROFILES,checks[1:],strict=True):
        require(proof["profile"]==profile,"missing profile reliability")
        suite.validate_profile_reliability(proof["cells"],profile)
    for security,proof in zip(suite.SECURITY,doc["observe"],strict=True):
        require(proof["security"]==security and proof["passed"] is True
                and proof["execution_mode"]=="sync","Observe scope")
        suite.validate_observe(proof["report"],security)
    expected=[(p,n,s,k) for p,n in suite.PROFILES for s in suite.SECURITY for k in suite.SERVER_KINDS]
    rows=[]
    prep=doc["preparation"]
    sources={k:dict(revision=v["commit"],tree=v["tree"],status="") for k,v in prep["sources"].items()}
    durations=[c["seconds"] for c in checks]+[w["worker_seconds"] for w in doc["observe"]]
    durations.extend(c["core"]["worker_seconds"] for c in doc["cells"] if c["core"]["status"]=="passed" and "worker_seconds" in c["core"])
    require(all(type(t) in (int,float) and 0<t<=10 for t in durations),"invalid worker duration")
    seconds=sum(durations)
    for i,((p,n,s,k),cell) in enumerate(zip(expected,doc["cells"],strict=True)):
        socket=cell["socket"]
        r=socket["report"]
        m=socket["server_resources"]
        require((cell["profile"],cell["security"],cell["server_kind"],cell["status"])==(p,s,k,"passed")
                and socket["cpu_boundary"]=="ready/run through JSON formatting"
                and socket["observed_sources"]==sources and socket["platform"]==doc["host"]["platform"]
                and all(socket[role+"_sha256"]==images[role]["sha256"] for role in ("client","server")),
                "wrong fixed-profile source or role")
        suite.validate_socket(socket,p,s,k)
        check_sample(socket,cell["socket_worker_seconds"],suite)
        times=r["latencies_ns"]
        count=r["completed"]
        require(r["operation_deadline_ms"]==1000 and count==r["attempted"]==len(times)==32
                and r["failed"]==0 and 0<min(times)<=max(times)<=r["elapsed_ns"]
                and max(times)<1_000_000_000 and sum(times)<=r["elapsed_ns"]*r["concurrency"]
                and math.isclose(r["achieved_ops_per_second"],count*1e9/r["elapsed_ns"],rel_tol=1e-8),
                "fixed-profile working set or timing")
        client_fields=("app_inline_bytes","core_heap_limit_bytes","verification_heap_bytes","timing_heap_bytes")
        require(all(type(r[key]) is int and r[key]>0 for key in client_fields)
                and r["verification_heap_bytes"]==n*2 and r["timing_heap_bytes"]==count*24
                and r["core_heap_limit_bytes"]>=n*r["concurrency"],"client owner or buffers")
        app=m["app_including_adapter_bytes"]
        pool=m["app_requested_heap_bytes"]
        future=m.get("loop_future_borrowing_app_bytes")
        require(m["security"]==s and type(app) is int and app>=m["adapter_inline_bytes"]>=m["udp_scratch_bytes"]
                and (future is None)==(k=="coaptic-mio") and (pool>0)==(p=="service-allocated"),
                "server allocation or scope mismatch")
        if k=="coaptic-mio":
            ledger=checks[1+[a for a,_ in suite.PROFILES].index(p)]["cells"][suite.SECURITY.index(s)]["ledger"]
            require(ledger==m,"resource ledgers disagree")
        seconds+=cell["socket_worker_seconds"]
        control=cell["core"]
        if k=="coaptic-mio" and p in suite.CORE_PROFILES:
            require(control["status"]=="passed" and control["concurrency"]==1 and control["server_kind"]==k
                    and control["summary"]==suite.validate_core(control["report"],p,s),"core support probe")
            require("worker_seconds" in control,"missing probe duration")
        else:
            require(control["status"]=="unsupported" and "report" not in control,"wrong core credit")
        rows.append(dict(profile=p,size=n,security=s,kind=k,concurrency=r["concurrency"],completed=count,
                         sent=r["sent_datagrams"],received=r["received_datagrams"],peak=r["peak_pending"],
                         overlap=sum(r.get("overlapping_completions",[])) or None,
                         per_endpoint=r.get("verified_completions"),
                         rate=count*1e9/r["elapsed_ns"],median_ns=median(times),max_ns=max(times),
                         client_ticks=cpu(socket,"client",count),server_ticks=cpu(socket,"server",count),
                         app=app,pool=pool,subtotal=app+pool,future=future,representation=m["representation_heap_bytes"],
                         client_app=r["app_inline_bytes"],client_pool=r["core_heap_limit_bytes"],
                         verification=r["verification_heap_bytes"],timing=r["timing_heap_bytes"],
                         core=control["status"],evidence=run.name+f"#/cells/{i}"))
    for i in range(0,len(rows),4):
        cohort=rows[i:i+4]
        for field in ("client_app","client_pool","verification","timing","pool","representation"):
            require(len({r[field] for r in cohort})==1,"owner changed within a profile")
    for unprotected,protected in zip(rows,rows[2:]):
        if unprotected["security"]!="unprotected":
            continue
        require(all(unprotected[k]==protected[k] for k in ("profile","kind","app","pool","future","representation")),
                "owner totals vary across security profiles")
    require(0<seconds<=doc["total_seconds"] and sum(r["completed"]*r["size"] for r in rows)==6950912,
            "missing work or impossible duration")
    return dict(rows=rows,core=run.core,suite=run.suite,scope=SCOPE,memory=MEMORY,seconds=doc["total_seconds"],
                prepared_seconds=prep["preparation_seconds"],build_seconds=prep["build_seconds"],
                configuration=doc["configuration"],evidence=run.name,sha256=run.pin)


def grade(doc,run=Run()):
    sys.path.insert(0,str(BENCH))
    try:
        import development_suite as suite
        result=replay(doc,suite,run)
        require(digest(canonical(doc).encode())==run.pin,"changed development projection")
        return result
    finally:
        sys.path.pop(0)


def read(root,run):
    path=root/run.name
    require(path.stat().st_size<=512*1024,"oversize fixed-profile evidence")
    raw=path.read_bytes().replace(b"\r\n",b"\n")
    require(digest(raw)==run.pin,"changed fixed-profile receipt")
    return json.loads(raw)


def load(root):
    return grade(read(root,Run()))

def markdown(g):
    lines=["# Current fixed-profile development suite","",
           f"Coaptic {g['core']}, validation {g['suite']}. [Projected run and build receipt]({NAME}).",
           "",g["scope"],"",g["memory"],"",
           f"Preparation {g['prepared_seconds']:.3f} s, including {g['build_seconds']:.3f} s to build. "
           f"The prepared suite ran in {g['seconds']:.3f} s. The CPU columns are raw 15.625 ms process ticks "
           "during the ready-to-report window. Fewer than 20 ticks is unresolved. No per-operation CPU grade.","",
           "The original runner recorded all nine reliability phases and two synchronous Observe lifecycles "
           "before timing. The six supporting core probes use one synchronous client. The other 26 rows "
           "have no equivalent core probe. Core timings and Observe are outside the socket measurements.","",
           "| Profile | Bytes | Security | Execution | Peak calls | Verified | Sent / received | Median µs | Max µs | Client / server ticks | Core probe |",
           "|---|---:|---|---|---:|---:|---|---:|---:|---|---|"]
    for r in g["rows"]:
        lines.append(f"| [{r['profile']}]({r['evidence']}) | {r['size']} | {r['security']} | {r['kind']} | "
                     f"{r['peak']} | {r['completed']} | {r['sent']} / {r['received']} | {r['median_ns']/1000:.2f} | "
                     f"{r['max_ns']/1000:.2f} | {r['client_ticks']} / {r['server_ticks']} | {r['core']} |")
    lines+=["","## Server memory in bytes","","One row per execution mode. The recorded App, pool and future sizes "
            "agree between both security runs. The representation column counts requested heap only.","",
            "| Profile | Execution | App inline | Requested pools | App subtotal | Separate future | Representation heap |",
            "|---|---|---:|---:|---:|---:|---:|"]
    for r in g["rows"]:
        if r["security"]!="unprotected":
            continue
        lines.append(f"| {r['profile']} | {r['kind']} | {r['app']} | {r['pool']} | {r['subtotal']} | "
                     f"{r['future'] or '—'} | {r['representation']} |")
    lines+=["","## Client memory in bytes","",
            "The native benchmark client always allocates its pools at startup. Values agree across both "
            "server modes and both protection settings. Scratch is nested in the client App. The verification "
            "and timing buffers are benchmark costs. No whole-process total is implied.","",
            "| Server profile | Client App inline | Requested pools | Verification heap | Timing heap |",
            "|---|---:|---:|---:|---:|"]
    for r in g["rows"][::4]:
        lines.append(f"| {r['profile']} | {r['client_app']} | {r['client_pool']} | {r['verification']} | {r['timing']} |")
    return "\n".join(lines)+"\n"
