"""Reconcile historical Windows server lifetimes, including both interrupted acquisitions."""
from hashlib import sha256
import base64
import math
from statistics import median

import check_long as long
import soak_audit as soak
import stability_audit as reuse
from replay import require


LABEL="Server lifetime history"
PEERS=soak.PEERS
NS=1_000_000_000
QUANTUM=15_625_000
POLICIES={p["id"]:p for p in (reuse.POLICY,soak.POLICY)}
PINS={
    "reuse":"0fc76ca23445058499c273e7da05644455a5d32496410e81dc4193af0df599d0",
    "server_soak":"bad76cfd940e43aba9d7065eb5676ad2471f3d49ab080e5c8f71c7a0d30e4ed9",
    "discovery_run":"d312128c9b865e6d6e7fe49d2aef071a1aea0c3c5cd69288cf27351b23e46126",
    "candidate_soak":"8a9625decbaeb28a456f7cf8b9f46c019dbbd723c176a2b972f4302c3be2132e",
    "candidate_common":long.COMMON,
}
RUNS=(("Reuse","reuse",10),("Earlier stop","server_soak/interrupted",12),
      ("Earlier full","server_soak",60),("Candidate stop","candidate_soak/interrupted",43),
      ("Candidate full","candidate_soak",60))
PHASES=("steady","burst","abandon","recovery transfer","recovery GET")
LIMITS=("Unprotected IPv4 loopback. Five co-resident servers, one serial reference client. "
        "No fixed resource equivalence, client process counters, CPU attribution or independent "
        "replicates. Timings include reference work. No ranking or current-build qualification.")
SEED="First server rotates by (period + slot) mod 5. MID and token start at 1 + 512 × period + 16 × slot."


def schedule(short):
    plan=reuse.plan() if short else soak.slots()
    for i,(second,stage,large) in enumerate(plan):
        phase=(PHASES[3 if large else 4] if stage=="recovery" else stage)
        yield dict(slot=i,second=second,phase=phase,blockwise=large)


def units(sample):
    n=sample["cpu_seconds"]*NS/QUANTUM
    require(math.isfinite(n) and n>=0 and n.is_integer(),"unexpected historical CPU counter grid")
    return int(n)


def project(row,short,seen):
    ops=row["reads"]
    require(len(ops)==(26 if short else 27),"missing lifetime probe")
    times=[]
    for op in ops:
        require(set(op)=={"stage","blockwise","datagrams","start_ns","elapsed_ns"} and
                len(op["datagrams"])==(32 if op["blockwise"] and op["stage"]!="abandon" else 2),
                "incomplete lifetime exchange")
        stamp=long.digest(op["datagrams"])
        require(stamp not in seen,"copied lifetime packet list")
        seen.add(stamp)
        times.append([op["start_ns"],op["elapsed_ns"]])
    ports=[o["datagrams"][0]["local_port"] for o in ops]
    require(len(set(ports[:-2]))==len(set(ports[-2:]))==1 and
            (ports[0]==ports[-1])==short,"unexpected socket reuse")
    before,after=row["before"],row["after"]
    soak.sample(before,None)
    soak.sample(after,before)
    wire=[(p["direction"],p["hex"]) for op in ops for p in op["datagrams"]]
    require(len(wire)==(202 if short else 204),"unexpected lifetime packet count")
    return dict(wire_sha256=long.digest(wire),before=before,after=after,units=units(after)-units(before),timing=times,
                sha256=long.digest(row))


def readings(run,name):
    spec=list(schedule(run["short"]))
    for i,period in enumerate(run["servers"][name]["periods"]):
        last=None
        for slot,(t,elapsed) in zip(spec,period["timing"],strict=True):
            j=slot["slot"]
            deadline=i*soak.PERIOD+slot["second"]*NS
            phase=slot["phase"]
            yield dict(period=i,slot=j,phase=phase,order=(PEERS.index(name)-i-j)%len(PEERS)+1,
                       deadline_ns=deadline,start_ns=t,dispatch_ns=t-deadline,elapsed_ns=elapsed,
                       scheduled_latency_ns=t+elapsed-deadline,
                       preceding_gap_ns=t-last if phase==PHASES[3] else None,
                       useful=phase!="abandon")
            last=t+elapsed


def distribution(seq):
    ordered=sorted(seq)
    center=median(ordered)
    return dict(n=len(ordered),median_ns=center,p95_ns=soak.p95(ordered),
                p99_ns=ordered[math.ceil(.99*len(ordered))-1],max_ns=ordered[-1],
                mad_ns=median(abs(t-center) for t in ordered))


def describe(run,name):
    server=run["servers"][name]
    periods=server["periods"]
    ops=list(readings(run,name))
    n=len(periods)
    times={label:[op["elapsed_ns"] for op in ops if op["phase"]==label] for label in PHASES}
    require([len(times[k]) for k in PHASES]==[20*n,4*n,0 if run["short"] else n,n,n],"different lifetime mix")
    values=[o["elapsed_ns"] for o in ops if o["phase"] in ("burst","recovery transfer")]
    useful=sum(o["useful"] for o in ops)
    samples=[p[k] for p in periods for k in ("before","after")]
    count=units(samples[-1])-units(samples[0])
    base=samples[1]["private"]
    growth=max(s["private"] for s in samples[1 if run["short"] else 0:])-base
    block=distribution(values)
    result=server["grade"]
    change=None
    if result is not None:
        count_steady=(2 if run["short"] else 10)*20
        change=soak.p95(times["steady"][-count_steady:])-soak.p95(times["steady"][:count_steady])
        require(result["verified"]==useful and result["status"]=="PASS"
                and growth==result["peak_private_growth"] and result["block_p95_ns"]==block["p95_ns"]
                and change==result["steady_p95_drift_ns" if run["short"] else "drift_ns"]
                and count*QUANTUM==result["sampled_cpu_seconds" if run["short"] else "cpu_seconds"]*NS,
                "inconsistent lifetime result")
    gaps=[r["preceding_gap_ns"] for r in ops if r["preceding_gap_ns"] is not None]
    return dict(status=result["status"] if result is not None else "PARTIAL",
                verified=useful,abandoned=len(times["abandon"]),periods=n,missing=run["planned"]-n,
                steady_drift_ns=change,minimum_gap_ns=min(gaps),blocks=block,
                max_dispatch_ns=max(o["dispatch_ns"] for o in ops),
                total_service_ns=sum(o["elapsed_ns"] for o in ops),
                phases={k:distribution(v) for k,v in times.items() if v},
                first_end_private=base,growth=growth,peak_working_set=samples[-1]["peak_wset"],
                cpu_units=count,between_units=count-sum(p["units"] for p in periods),
                zero_periods=sum(p["units"]==0 for p in periods))


def campaign(archive,key,grades,seen):
    label,path,n=RUNS[key]
    short=key==0
    complete=grades is not None
    parent=archive[path.split("/")[0]]
    src=parent if complete else parent["interrupted"]
    preflight=(src["preflight"] if short else archive["discovery_run"] if key==1
               else parent["preflight"] if key==2 else archive["candidate_common"])
    actors=preflight["implementations"]
    if short:
        plan=src["build"]
        runner=src["source"]
        blobs=[{k:src["observations"][k][i] for k in PEERS} for i in range(n)]
        stamps=[long.digest(e) for e in blobs]
        policy=src["policy"]
        duration=src["duration_ns"]
    else:
        plan=src["plan"]
        runner=plan["source"]
        policy=plan["policy"]
        blobs=[soak.unpack(b) for b in src["epochs"]]
        packed=[base64.b64decode(b,validate=True) for b in src["epochs"]]
        require(all(b[3]==8 and b[10:18]==f"{i:02}.json".encode()+bytes(1)
                    for i,b in enumerate(packed)),"wrong gzip epoch ordinal")
        stamps=[sha256(b).hexdigest() for b in packed]
        duration=src["finish"]["duration_ns"] if complete else None
    planned=10 if short else 60
    require(len(blobs)==n and len(set(stamps))==n and (n==planned)==complete and
            policy==POLICIES[policy["id"]] and ("finish" in src or short)==complete,
            "different lifetime schedule or terminal state")
    written=[] if short else [int.from_bytes(d[4:8],"little") for d in packed]
    require(all(b-a==30 for a,b in zip(written,written[1:])),"unexpected gzip header cadence")
    servers={}
    data=dict(label=label,path=path,short=short,case=policy["id"],planned=planned,source=runner,
              suite=plan["suite"]["commit"],core=plan["core"]["candidate_commit"],duration_ns=duration,
              script=src["script_sha256"] if short else plan["script"],
              psutil=src["psutil"] if short else plan["psutil"],record_sha256=long.digest(src),
              stop=src.get("reason","" if complete else "No terminal receipt. Cause unavailable."),
              gzip_mtime_s=written,periods_sha256=stamps,servers=servers)
    for name in PEERS:
        actor=actors[name]
        image=(src if short else plan)["hashes"][name]
        require(image==actor["executable_sha256"],"wrong server binary")
        adapter=actor.get("bundled_adapter_source_sha256")
        if name=="aiocoap":
            adapter=plan["python_adapter"] if short else plan.get("adapter")
        rebuild=None
        if name in ("coaptic","coap-rs"):
            target="coaptic-udp" if name=="coaptic" else "coap-rs-peer"
            artifact=preflight["bundled_build"]["artifacts"][target]
            require(artifact["sha256"]==image and artifact["fresh"] is (key in (1,2)),
                    "changed Cargo preflight or reuse")
            if key==2:
                rebuild=parent["rebuild"]["suite"]
            elif not artifact["fresh"]:
                rebuild=plan["suite"]
        servers[name]=dict(version=actor["observed_version"],image=image,adapter=adapter,
                           rust_rebuild=rebuild,
                           configuration=actor.get("configuration"),grade=grades[name] if complete else None,
                           periods=[project(e[name],short,seen) for e in blobs])
        servers[name]["summary"]=describe(data,name)
    return data


def crosscheck(runs):
    earlier,candidate=runs[2],runs[4]
    require([r["label"] for r in runs]==[v[0] for v in RUNS],"changed historical order")
    for name in PEERS:
        a,b=earlier["servers"][name],candidate["servers"][name]
        require(a["adapter"]==b["adapter"] and a["adapter"] and
                (a["image"]==b["image"])==(name in ("aiocoap","libcoap","go-coap")),
                "unexpected common server identity")
        for run in (runs[1],runs[3],candidate):
            for i,p in enumerate(run["servers"][name]["periods"]):
                original=a["periods"][i]
                require(original["wire_sha256"]==p["wire_sha256"],"different lifetime traffic")
                require(original["timing"]!=p["timing"],"reused lifetime timing")
    require(len({long.digest(p["timing"]) for r in runs for s in r["servers"].values()
                 for p in s["periods"]})==925,"repeated period timing")


def collect(archive):
    for key,stamp in PINS.items():
        require(long.digest(archive[key])==stamp,"changed lifetime receipt "+key)
    first=reuse.regrade(archive["reuse"],archive)
    earlier=soak.verify(archive["server_soak"],archive["discovery_run"])
    src,reference=archive["candidate_soak"],archive["candidate_common"]
    long.verify_interruption(src["interrupted"],reference)
    candidate=long.verify(src,reference)
    seen=set()
    runs=[campaign(archive,i,grades,seen) for i,grades in enumerate((first,None,earlier,None,candidate))]
    require(len(seen)==24925,"wrong lifetime operation count")
    crosscheck(runs)
    return dict(runs=runs,policies=POLICIES,seed=SEED,limits=LIMITS,receipts=PINS)
