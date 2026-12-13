"""Replay the four CoAP strata of the October 23 Windows comparison."""
from collections import defaultdict
from datetime import datetime, timezone
import gzip
from hashlib import sha256
from io import BytesIO
import json
import math
from statistics import median

import benchmark_archive as prior
from replay import require

NAME="current-windows-20261023"
FOLDER=prior.FOLDER.parent/NAME
LINK="../../../../../tools/benchmark/evidence/"+NAME+"/"
CORE="b9b83d8663cbdcb7a80bf143670a05019f25cf25"
SUITE="c123d8b4da0f88469a2c9692c48310cf3354163f"
FILES={
    "sources.json":"5762aefba2d4e4d632997a7e3a5137065e7f349cd805b260bbba3a4c0c93d28e",
    "build.json":"69fe7c34ccd8bd7f06febb1135131c1b8bb6f3a24e5f1cd9d81045772349fede",
    "rankings.json":"d203c27cb645c950fd59d9a857a08f3294d86a0fb78cd7c6ab524a7c6b73d5ac",
    "cells.jsonl.gz":"c95095f4dc963825640b733392e583abef589fef272ff3c3806fa66d491fecf1",
}
PLANS={
    "native":"66ba87acc6d808891f4f0943ec0d95cf66b6b71f4484f419f2ce4103b4efcdaa",
    "matched":"c8bf32d4dd931c78aa13f14df8382ba7b71f88ee0338253bb970cd5b456e4627",
    "dtls":"f0fccd9c57a2a46b53aefdceef69328997d6a3a4188f259e1feda17e14b7ecda",
}
VERSIONS={**{k:CORE[:7] for k in ("coaptic","coaptic-reusable","coaptic-mio","coaptic-async")},
          **{k:v for k,v in prior.VERSIONS.items() if not k.startswith("coaptic")}}
COUNTS={64:256,1024:128,65536:16}
SECURITY={"native":"unprotected","matched":"unprotected","oscore":"OSCORE-AES-CCM-16-64-128",
          "dtls":"DTLS1.2-PSK-AES128-CCM8"}
CLOCK={"native":"std::time::Instant","matched":"time.perf_counter_ns","dtls":"QueryPerformanceCounter"}
LIMITS=("October 23 only. Four probe edits disclosed in the validation tree. "
        "Bare and reusable Coaptic spin. Mio and async wait. The original eligibility flag includes the codec. "
        "Five shifted orders do not balance 9, 6 or 4 configurations. No winners or comparisons across drivers. "
        "Original pooled latency and the median of five window percentiles are different statistics. ")
CPU=("Raw server ticks each represent 15.625 ms. Fewer than 20 ticks in a window is unresolved. "
     "The client has no matching CPU counter. "+prior.RESOURCES)


def read(folder=FOLDER):
    inputs={}
    for name,h in FILES.items():
        p=folder/name
        require(p.stat().st_size<=2*1024**2,"oversized comparison file")
        raw=p.read_bytes()
        if name.endswith(".json"):
            raw=raw.replace(b"\r\n",b"\n")
        require(sha256(raw).hexdigest()==h,"changed October 23 evidence "+name)
        inputs[name]=json.loads(raw) if name.endswith(".json") else raw
    with gzip.GzipFile(fileobj=BytesIO(inputs["cells.jsonl.gz"])) as stream:
        body=stream.read(32*1024**2+1)
        require(len(body)<=32*1024**2,"expanded October file size")
    records=[json.loads(line) for line in body.splitlines()]
    return inputs["sources.json"],inputs["build.json"],inputs["rankings.json"],records


def specs():
    for category,security in SECURITY.items():
        grouped=category in ("oscore","dtls")
        prefix=category+"-" if grouped else ""
        suffix="-"+category if grouped else ""
        for mode in ("con","non"):
            for size,count in COUNTS.items():
                for c in (1,4,16):
                    case=f"coap-{prefix}{mode}-{size}-{c}"
                    for key,version in VERSIONS.items():
                        if category=="oscore" and key in ("coap-rs","coap-lite-codec","go-coap"):
                            continue
                        if category=="dtls" and key not in ("coaptic","coap-rs","go-coap","libcoap"):
                            continue
                        kind=("codec fixture" if key=="coap-lite-codec" else "test DTLS adapter"
                              if category=="dtls" and key in ("coaptic","coap-rs") else "endpoint")
                        yield dict(category=category,case=case,key=key,peer=key+suffix,version=version,
                                   kind=kind,mode=mode,bytes=size,concurrency=c,operations=count,
                                   protocol="coap",security=security,warmup=1)


def processes(cpu,spec,start,end):
    key=spec["key"]
    worker={"go-coap":"bench-go.exe","libcoap":"bench-libcoap.exe","aiocoap":"python.exe"}
    names=[worker.get(key,"bench-rust-server.exe")]*(2 if key=="aiocoap" else 1)
    prev=None
    for stage in ("before","after"):
        tree=cpu[stage]
        rows=tree["processes"]
        require([p["name"] for p in rows]==names,"wrong server process")
        ids={(p["pid"],p["created_seconds"],p["parent_pid"]):p for p in rows}
        pids={p["pid"] for p in rows}
        require(len(pids)==len(rows) and all(type(pid) is int and pid>0 and pid!=parent and
                start.timestamp()<=created<=end.timestamp() for pid,created,parent in ids)
                and sum(parent not in pids for _,_,parent in ids)==1,"invalid process identity")
        require(len(ids)==len(names) and (prev is None or prev.keys()==ids.keys()),"server membership")
        for field in ("user_seconds","system_seconds"):
            require(tree[field]==sum(p[field] for p in rows) and
                    all(math.isfinite(p[field]) and p[field]*64==int(p[field]*64) and
                        p[field]>=(prev[i][field] if prev else 0) for i,p in ids.items()),"tree CPU")
        for field in ("rss","private"):
            require(tree["memory"][field]==sum(p["memory"][field] for p in rows)
                    and all(type(p["memory"][field]) is int and p["memory"][field]>0
                            and p["memory"][field]%4096==0 for p in rows),
                    "tree memory")
        for p in rows:
            m=p["memory"]
            require(m["rss"]==m["wset"]<=m["peak_wset"] and
                    m["private"]==m["pagefile"]==m["vms"]<=m["peak_pagefile"],"wrong Windows snapshot")
        prev=ids
    return max(cpu[k]["memory"]["rss"] for k in ("before","after"))


def chronology(records):
    # The two Python strata share the same interleaved schedule.
    series=defaultdict(lambda:defaultdict(list))
    end=None
    for item in sorted(records,key=lambda r:r["receipt"]["started"]):
        raw=item["receipt"]
        start,finish=(datetime.fromisoformat(raw[field]) for field in ("started","finished"))
        require(start.tzinfo==finish.tzinfo==timezone.utc and start<finish and
                (not end or end<=start),"overlapping benchmark processes")
        end=finish
        batch=item["path"].split("/")[0]
        if batch=="http3":
            continue
        require(raw["plan_sha256"]==PLANS[batch] and type(raw["window"]) is int,"plan identity")
        require(raw["sample"]["elapsed_ns"]/1e9<=raw["server_cpu"]["driver_process_wall_seconds"]
                <=(finish-start).total_seconds()-raw["readiness"]["elapsed_ns"]/1e9,"measurement boundary")
        series[batch][raw["window"]].append((start,finish,raw["case"],raw["peer"]))
    gaps={}
    for batch in PLANS:
        windows=series[batch]
        require(list(windows)==list(range(5)),"window order")
        gaps[batch]=min((windows[i][0][0]-windows[i-1][-1][1]).total_seconds() for i in range(1,5))
        require(gaps[batch]>=60,"short window separation")
        for i,samples in windows.items():
            order={}
            for _,_,case,peer in samples:
                require(case not in order or next(reversed(order))==case,"split workload")
                order.setdefault(case,[]).append(peer)
            if i:
                rotate=lambda v:v[1:]+v[:1]
                require(list(order)==rotate(list(last)) and all(order[k]==rotate(last[k]) for k in last),
                        "wrong case or endpoint rotation")
            last=order
    return gaps


MEASURE={
    "native":"closed-loop; complete byte validation included; endpoint rotation in wall time",
    "matched":"closed-loop; Python/GIL, authentication and complete byte validation included",
    "dtls":("closed-loop complete authenticated CoAP over DTLS; initial session handshakes/setup excluded; "
            "rotation included; complete body/status/format/ETag/Block2 verification included; no CoAP retransmission"),
}
BOOTSTRAP="complete verified GET per worker before warmup/timing; at most one authenticated Echo retry"


def check_window(spec,batch,i,record,line):
    raw=record["receipt"]
    require(raw["schema"]=="coaptic-benchmark/1" and raw["case"]==spec["case"] and
            raw["window"]==i and raw["peer"]==spec["peer"] and raw["plan_sha256"]==PLANS[batch]
            and prior.member_digest(raw)==record["original_sha256"],"wrong session identity")
    for k in ("sample","readiness"):
        body=raw[k]
        require(body["clock"]==CLOCK[batch] and body["schema"]=="coaptic-load/1" and
                ("bootstrap_completed" in body)==(batch=="matched")
                and body["measurement"]==MEASURE[batch] and max(body["latencies_ns"])<10**9,
                "clock, bootstrap or deadline")
        if batch=="matched":
            challenges=int(k=="readiness" and spec["peer"]=="libcoap-oscore")
            require(body.get("bootstrap")==BOOTSTRAP and body.get("bootstrap_echo_challenges")==challenges
                    and body.get("failure_types")=={},"incomplete Python bootstrap")
        if batch=="dtls":
            require(body.get("clock_resolution_ns")==100,"wrong DTLS timer")
        else:
            require(body.get("endpoint_rotations")==0,"unexpected endpoint rotation")
    w=prior.window(raw,spec,i)
    require(w["status"]=="PASS","unexpected non-completion in October 23 evidence")
    cpu=raw["server_cpu"]
    start,end=(datetime.fromisoformat(raw[k]) for k in ("started","finished"))
    wall=cpu["driver_process_wall_seconds"]
    require(cpu["scope"].startswith("server process-tree CPU over driver startup, warmup, measured requests and driver exit;")
            and w["cpu_ms"]<=1000*16*(wall+2/64),"impossible CPU interval")
    w.update(line=line,echo=raw["readiness"].get("bootstrap_echo_challenges",0),
             rss=processes(cpu,spec,start,end),driver_wall=wall)
    return w


def row(spec,rank,pointer,windows,times):
    def span(field):
        nums=[w[field] for w in windows]
        return [median(nums),min(nums),max(nums)]
    rate,low,high=span("rate")
    done=sum(w["done"] for w in windows)
    require((rank["bytes"],rank["mode"],rank["concurrency"])==(spec["bytes"],spec["mode"],spec["concurrency"])
            and rank["security"]=={"oscore":"OSCORE","dtls":"DTLS"}.get(spec["category"],"unprotected")
            and rank["completed"]==done==len(times)==spec["operations"]*5 and rank["windows"]==5
            and rank["failed"]==rank["invalid"]==rank["warmup_failed"]==0
            and rank["codec_only"] is (spec["kind"]=="codec fixture") and rank["rank_eligible"] is True,
            "archived profile or completion disagreement")
    for key,value in dict(rate=rate,rate_min=low,rate_max=high,goodput_Bps=rate*spec["bytes"],
                          p50_us=median(times)/1000,p99_us=prior.pct99(times)/1000,
                          server_cpu_median_window_seconds=span("cpu_ms")[0]/1000,
                          server_snapshot_rss_max_bytes=span("rss")[2]).items():
        require(math.isclose(rank[key],value,rel_tol=1e-11),"October 23 disagreement "+key)
    return dict(category=spec["category"],case=spec["case"],peer=spec["peer"],kind=spec["kind"],
                security=spec["security"],mode=spec["mode"],size=spec["bytes"],concurrency=spec["concurrency"],
                version=spec["version"],windows=windows,original_eligible=True,excluded_pairs=0,
                planned=done,done=done,failed=0,unaccounted=0,invalid=0,status="PASS",pointer="/rows/"+str(pointer),
                pooled_us=[rank["p50_us"],rank["p99_us"]],**{k:span(k) for k in ("rate","p50","p99","cpu_ms","private")})


def replay(sources,build,data,records):
    require(sources==data["sources"] and sources["library"]==build["core"]
            and sources["suite"]==build["suite"] and sources["library"]["revision"]==CORE
            and not sources["library"]["status"] and sources["suite"]["revision"]==SUITE
            and len(sources["suite"]["status"].splitlines())==4
            and sources["native_lock_sha256"]==build["native_lock_sha256"],"archive provenance")
    refs={(r["stratum"],r["case"],r["peer"]):(j,r) for j,r in enumerate(data["rows"])}
    cells={r["path"]:(i,r) for i,r in enumerate(records,1)}
    require(len(refs)==len(data["rows"])==522 and len(cells)==len(records)==2610
            and len({r["original_sha256"] for r in records})==2610,"incomplete or duplicate archive")
    gaps=chronology(records)
    rows=[]
    for spec in specs():
        group,case,peer=spec["category"],spec["case"],spec["peer"]
        batch="matched" if group=="oscore" else group
        key=("matched-unprotected" if group=="matched" else group,case,peer)
        require(key in refs,"missing benchmark profile")
        pointer,rank=refs.pop(key)
        times=[]
        windows=[]
        for i in range(5):
            path=f"{batch}/window-{i}/{case}--{peer}.json"
            require(path in cells,"missing October window")
            line,item=cells.pop(path)
            windows.append(check_window(spec,batch,i,item,line))
            times.extend(item["receipt"]["sample"]["latencies_ns"])
        rows.append(row(spec,rank,pointer,windows,times))
    require(len(cells)==90 and all(k.startswith("http3/") for k in cells) and
            len(refs)==18 and all(k[0]=="http3" for k in refs),"unexpected non-CoAP scope")
    diag={}
    for category in prior.STRATA:
        ws=[w for r in rows if r["category"]==category for w in r["windows"]]
        diag[category]=dict(windows=len(ws),below=sum(w["cpu_ms"]<312.5 for w in ws),
                            zero=sum(w["cpu_ms"]==0 for w in ws),short=sum(w["elapsed_ns"]<15625000 for w in ws),
                            exposure=median(w["driver_wall"]*1e9/w["elapsed_ns"] for w in ws))
    return dict(rows=rows,core=CORE,suite=SUITE,limits=LIMITS+prior.LIMITS,resources=CPU,gaps=gaps,
                diagnostics=diag,versions=VERSIONS,strata=prior.STRATA,evidence=LINK+"rankings.json",
                archive=LINK+"cells.jsonl.gz",pins=FILES,plans=PLANS,verified=sum(r["done"] for r in rows),
                bytes=sum(r["done"]*r["size"] for r in rows))


def load():
    return replay(*read())

def markdown(doc):
    lines=["# CoAP measurements on October 23, Windows","",
           f"Coaptic {CORE}. Validation {SUITE}. "
           f"[Build and source limits]({LINK}README.md) · [Original rankings]({doc['evidence']}) · "
           f"[Raw cells]({doc['archive']}) · [Offline matrix](index.html).","",
           f"{doc['verified']:,} complete GETs, {doc['bytes']:,} bytes. "+doc["limits"],"",
           "Concurrency is the configured worker count. A 64 KiB workload has just 16 operations, "
           "including at C16. No independent proof of overlap. All 90 libcoap OSCORE readiness checks "
           "recorded one Echo challenge each. None occurred in measured bootstrap. "
           "Each row links to the zero-based ranking index. Line numbers in the gzip stream are one-based.","",
           "## Sampling bias","",doc["resources"],"",
           "The server CPU interval includes driver overhead. A spinning server can accrue CPU while "
           "a readiness-driven server waits. Exposure is the median ratio of driver process wall time "
           "to measured sample duration. The two Python strata share one rotation schedule.","",
           "| Driver | Windows | Zero ticks | Under 20 ticks | Sample under 1 tick | Exposure | Minimum gap s |",
           "|---|---:|---:|---:|---:|---:|---:|"]
    for key,name in doc["strata"].items():
        d=doc["diagnostics"][key]
        gap=doc["gaps"]["matched" if key=="oscore" else key]
        lines.append(f"| {name} | {d['windows']} | {d['zero']} | {d['below']} | {d['short']} | "
                     f"{d['exposure']:.2f}× | {gap:.3f} |")
    for key,name in doc["strata"].items():
        lines+=["","## "+name,"","| Case | Server and version | Scope | Verified | Median GET/s [range] | "
                "Median window p99 ms | Pooled p99 ms | Raw lines in time order |",
                "|---|---|---|---:|---|---:|---:|---|"]
        for r in doc["rows"]:
            if r["category"]==key:
                v,lo,hi=r["rate"]
                indexes=", ".join(str(w["line"]) for w in r["windows"])
                lines.append(f"| [{r['case']}]({doc['evidence']}#{r['pointer']}) | {r['peer']} {r['version']} | "
                             f"{r['kind']} | {r['done']} | {v:.2f} [{lo:.2f}, {hi:.2f}] | "
                             f"{r['p99'][0]/1e6:.3f} | {r['pooled_us'][1]/1000:.3f} | {indexes} |")
    return "\n".join(lines)+"\n"
