"""Recover the October 22 Windows CoAP experiments from the original raw cells."""
from collections import Counter,defaultdict
from datetime import datetime,timezone
from hashlib import sha256
from io import BytesIO
import json
import math
from pathlib import Path
from statistics import median
import tarfile

from replay import require

NAME="comprehensive-windows-20261022"
FOLDER=Path(__file__).resolve().parents[2]/"tools/benchmark/evidence"/NAME
PIN="8c22f71af8c0e87a759da4f52ff82a5f9d18260ea4e60cee20b3bd190d9c7b31"
CORE="739c277642219ae235b0ab0926b5c95d81f51b59"
SUITE="eb1645f18ede454a85f28677a4a97698137c9a9b"
BATCHES=("native","matched","dtls")
STRATA={"native":"Rust UDP","matched":"Python UDP","oscore":"Python OSCORE","dtls":"Go DTLS"}
VERSIONS={"coaptic":CORE[:7],"coaptic-reusable":CORE[:7],"coap-rs":"0.28.1",
          "coap-lite-codec":"0.13.3","go-coap":"3.5.4","libcoap":"4.3.5b (851533c3)","aiocoap":"0.4.16"}
LINK="../../../../../tools/benchmark/evidence/"+NAME+"/"
LIMITS=("Windows loopback GETs, five closed-loop windows, 1 s deadline and one warmup per worker. "
        "Common Rust, Python and Go clients. Python also verifies bootstrap. DTLS excludes initial handshakes "
        "and uses no CoAP retransmission. Rate counts completions over wall time including failed attempts. "
        "Latency covers successful requests only. No offered-load, current-source or qualification credit. "
        "Coap-lite is a codec fixture. Coaptic and coap-rs DTLS use test adapters. "
        "Keep drivers separate. HTTP/3 is outside the CoAP totals.")
RESOURCES=("Raw process-tree CPU covers driver startup through exit, including warmup, and can round to zero. "
           "After-run private bytes are a process-tree snapshot. Neither measures per-request CPU or peak memory. "
           "No cross-stack resource ranking.")


def verify_files(folder):
    manifest=(folder/"SHA256SUMS").read_bytes()
    require(sha256(manifest).hexdigest()==PIN,"October archive manifest")
    files={}
    for line in manifest.decode("ascii").splitlines():
        digest,name=line.split("  ")
        path=folder/name
        require(0<path.stat().st_size<=3*1024**2 and name not in files,"archive file size or duplicate")
        data=path.read_bytes()
        require(sha256(data).hexdigest()==digest,"October archive file changed")
        files[name]=data
    refs=json.loads(files["archive-index.json"])
    index={r["path"]:r for r in refs}
    require(len(files)==10 and len(index)==len(refs)==2289,"October archive completeness")
    samples={}
    seen=set()
    used=0
    with tarfile.open(fileobj=BytesIO(files["raw-sessions.tar.gz"]),mode="r|gz") as archive:
        for entry in archive:
            name=entry.name
            item=index.get(name)
            used+=entry.size
            require(item and name not in seen and entry.isfile() and 0<=entry.size==item["bytes"]<=512*1024
                    and used<=20*1024**2,"October archive member")
            seen.add(name)
            raw=archive.extractfile(entry).read()
            require(sha256(raw).hexdigest()==item["sha256"],"October session changed")
            if name.split("/")[0] in BATCHES:
                samples[name]=json.loads(raw)
    require(seen==index.keys(),"missing October archive member")
    return json.loads(files["comparison-data.json"]),samples,index


def pct99(values):
    values=sorted(values)
    p=.99*(len(values)-1)
    lo=int(p)
    return values[lo]+(values[math.ceil(p)]-values[lo])*(p-lo)


def window(cell,spec,index):
    base=dict(window=index,planned=spec["operations"])
    if "error" in cell:
        require(cell["error"] and "sample" not in cell,"ambiguous invalid cell")
        return dict(**base,status="BLOCKED",unaccounted=base["planned"])
    sample=cell["sample"]
    times=sample["latencies_ns"]
    ready=cell["readiness"]
    require(all(type(ready[k]) is int and ready[k]==v for k,v in dict(attempted=1,completed=1,
                concurrency=1,warmup=0,failed=0,warmup_failed=0,driver_failures=0,verified_bytes=spec["bytes"]).items())
            and all(ready[k]==spec[k] for k in ("protocol","mode","security"))
            and len(ready["latencies_ns"])==1 and 0<ready["latencies_ns"][0]<=ready["elapsed_ns"],
            "October readiness")
    if "bootstrap_completed" in sample:
        require(ready["bootstrap_completed"]==1 and sample["bootstrap_completed"]==spec["concurrency"],
                "October bootstrap")
    if spec["security"].startswith("DTLS"):
        require("no CoAP retransmission" in sample["measurement"],"different DTLS retransmission policy")
    n=sample["completed"]
    require(all(type(sample[k]) is int and sample[k]>=0 for k in ("attempted","completed","failed",
                "elapsed_ns","verified_bytes","warmup_failed","driver_failures","concurrency","warmup"))
            and all(sample[k]==spec[k] for k in ("protocol","mode","security","concurrency","warmup"))
            and sample["attempted"]==base["planned"]==n+sample["failed"]
            and 0<n==len(times) and n*spec["bytes"]==sample["verified_bytes"]
            and sample["warmup_failed"]==sample["driver_failures"]==0
            and sample["elapsed_ns"]>0 and all(type(v) is int and 0<v<=sample["elapsed_ns"] for v in times)
            and sum(times)<=sample["elapsed_ns"]*spec["concurrency"],
            "October operation, identity, or timing mismatch")
    tree=cell["server_cpu"]
    for key in ("user_seconds","system_seconds"):
        before,after=(tree[phase][key] for phase in ("before","after"))
        require(all(type(t) in (int,float) and math.isfinite(t) for t in (before,after))
                and 0<=before<=after,"October process clock")
    cpu=sum(tree["after"][k]-tree["before"][k] for k in ("user_seconds","system_seconds"))
    private=tree["after"]["memory"]["private"]
    require(math.isfinite(cpu) and cpu>=0 and type(private) is int and private>0,"process snapshot")
    return dict(**base,status="FAIL" if sample["failed"] else "PASS",done=n,failed=sample["failed"],
                elapsed_ns=sample["elapsed_ns"],rate=n*1e9/sample["elapsed_ns"],p99=pct99(times),
                p50=median(times),cpu_ms=cpu*1000,private=private)


def summarize(category,spec,peer,windows,prior):
    valid=[w for w in windows if w["status"]!="BLOCKED"]
    def span(key):
        vals=[w[key] for w in valid]
        return [median(vals),min(vals),max(vals)]
    failed=sum(w["failed"] for w in valid)
    done=sum(w["done"] for w in valid)
    missing=sum(w.get("unaccounted",0) for w in windows)
    require([w["window"] for w in windows]==list(range(5)) and prior["sessions"]==5
            and prior["invalid_sessions"]==5-len(valid) and prior["failed_requests"]==failed
            and prior["successful_latency_samples"]==done and prior["security"]==spec["security"]
            and prior["protocol"]==spec["protocol"]=="coap" and done+failed+missing==5*spec["operations"]
            and prior["warmup_failures"]==prior["driver_failures"]==0,"October totals disagree")
    for field,metric in (("median_completed_per_second","rate"),("median_session_p50_ns","p50"),
                         ("median_session_p99_ns","p99")):
        require(math.isclose(prior[field],span(metric)[0],rel_tol=1e-12),"October median mismatch")
    excluded=sum(w["status"]!="PASS" for w in windows)
    require(prior["excluded_comparison_pairs"]==excluded and prior["comparison_eligible"] is (excluded==0),
            "October eligibility disagreement")
    original=prior["session_statistics"]
    require(len(original)==len(valid),"missing archived window")
    for w in valid:
        old,=[t for t in original if t["window"]==w["window"]]
        require((old["completed"],old["failed"])==(w["done"],w["failed"])
                and math.isclose(old["completed_per_second"],w["rate"],rel_tol=1e-12)
                and math.isclose(old["latency_ns"]["p99"],w["p99"],rel_tol=1e-12),
                "October per-window disagreement")
    key=peer.removesuffix("-dtls").removesuffix("-oscore")
    kind=("codec fixture" if key=="coap-lite-codec" else "test DTLS adapter"
          if category=="dtls" and key in ("coaptic","coap-rs") else "endpoint")
    return dict(original_eligible=not excluded,excluded_pairs=excluded,category=category,case=spec["id"],peer=peer,version=VERSIONS[key],kind=kind,
                mode=spec["mode"],size=spec["bytes"],concurrency=spec["concurrency"],security=spec["security"],
                done=done,failed=failed,unaccounted=missing,invalid=5-len(valid),planned=5*spec["operations"],
                status="FAIL" if failed else "PARTIAL" if missing else "PASS",windows=windows,
                **{k:span(k) for k in ("rate","p50","p99","cpu_ms","private")})


def member_digest(doc):
    return sha256((json.dumps(doc,sort_keys=True,separators=(",",":"))+"\r\n").encode()).hexdigest()


def replay(data,samples,index):
    sources=data["sources"]
    require(all(sources[k]["revision"]==v and sources[k]["status"]==""
                for k,v in (("library",CORE),("suite",SUITE))),"wrong October revision")
    rows=[]
    remaining=set(samples)
    failures=[]
    plans={}
    spans=[]
    for campaign in BATCHES:
        path=campaign+"/plan.json"
        plan=samples[path]
        remaining.remove(path)
        digest=plans[campaign]=index[path]["sha256"]
        require(plan["manifest"]["sources"]==sources and plan["seed"]==20261022
                and plan["smoke"] is False and len(plan["schedule"])==5,"October plan")
        require(member_digest(plan)==digest,"October rotation or driver plan")
        specs={x["id"]:x for x in plan["cases"]}
        require(all(x["warmup"]==1 and x["timeout_ms"]==1000 for x in specs.values()),"October timing policy")
        peers=plan["manifest"]["peers"]
        target={(x["id"],p["id"]) for x in specs.values() for p in peers
                if x["protocol"]==p["protocol"] and x["security"]==p["security"]}
        require(len(specs)==len(plan["cases"]) and {p["id"] for p in peers}==plan["identities"].keys(),
                "October peer set")
        groups=defaultdict(list)
        previous=None
        for i,order in enumerate(plan["schedule"]):
            path=f"{campaign}/window-{i}.json"
            receipt=samples[path]
            remaining.remove(path)
            start,end=(datetime.fromisoformat(receipt[key]) for key in ("started","finished"))
            require(start.tzinfo==end.tzinfo==timezone.utc and start<end and
                    (previous is None or (start-previous).total_seconds()>=60),"window spacing")
            spans.append((start,end))
            previous=end
            last=start
            require(receipt["plan_sha256"]==digest and receipt["window"]==i and not receipt["resumed"]
                    and len(order)==len(target)==len(receipt["cells"])
                    and {(x["case"],x["peer"]) for x in order}==target,"missing October window or arm")
            for point,record in zip(order,receipt["cells"],strict=True):
                case,peer=point["case"],point["peer"]
                tail=f"window-{i}/{case}--{peer}.json"
                path=campaign+"/"+tail
                cell=samples[path]
                remaining.remove(path)
                require(record["path"].replace("\\","/")==tail and record["sha256"]==index[path]["sha256"]
                        and (cell["plan_sha256"],cell["window"],cell["case"],cell["peer"])==(digest,i,case,peer),
                        "October rotation or evidence mismatch")
                begin,stop=(datetime.fromisoformat(cell[key]) for key in ("started","finished"))
                require(begin.tzinfo==stop.tzinfo==timezone.utc and last<=begin<stop<=end,"cell chronology")
                last=stop
                row=window(cell,specs[case],i)
                if "sample" in cell:
                    require(("bootstrap_completed" in cell["sample"])==(campaign=="matched"),"driver bootstrap")

                if row["status"]!="PASS":
                    sample="sample" in cell
                    key="sample" if sample else "error"
                    failures.append(dict(campaign=campaign,window=i,case=case,peer=peer,
                                         kind="counted" if sample else "invalid",**{key:cell[key]}))
                groups[case,peer].append(row)
        for category in ([campaign,"oscore"] if campaign=="matched" else [campaign]):
            report=data["reports"][category]
            reference={"oscore":"coaptic-oscore","dtls":"coaptic-dtls"}.get(category,"coaptic")
            require(report["reference"]==reference and report["plan_sha256"]==digest and not report["smoke"],"October summary changed")
            for j,item in enumerate(report["summary"]):
                case,peer=item["case"],item["peer"]
                require((specs[case]["security"].startswith("OSCORE"))==(category=="oscore"),"OSCORE stratum")
                row=summarize(category,specs[case],peer,groups.pop((case,peer)),item)
                row["pointer"]=f"/reports/{category}/summary/{j}"
                rows.append(row)
        require(not groups,"missing summary row")
    spans.sort()
    require(all(a[1]<=b[0] for a,b in zip(spans,spans[1:])),"overlapping campaigns")
    order=lambda f:(f["campaign"],f["window"],f["case"],f["peer"])
    require(not remaining and sorted(failures,key=order)==sorted(data["failures"],key=order),"hidden failed cell")
    require(all(member_digest(v)==index[k]["sha256"] for k,v in samples.items()),"October member content")
    totals={k:sum(r[k] for r in rows) for k in ("done","failed","unaccounted","planned","invalid")}
    require(sum(r["done"]*r["size"] for r in rows)==785776640,"payload total")
    require(totals==dict(done=263945,failed=7,unaccounted=48,planned=264000,invalid=3)
            and Counter(r["category"] for r in rows)==dict(native=126,matched=126,oscore=72,dtls=72),
            "October CoAP coverage")
    return dict(rows=rows,totals=totals,limits=LIMITS,resources=RESOURCES,core=CORE,suite=SUITE,
                strata=STRATA,versions=VERSIONS,plans=plans,manifest=PIN,evidence=LINK+"SHA256SUMS",seed=20261022)


def load():
    return replay(*verify_files(FOLDER))


def markdown(doc):
    total=doc["totals"]
    lines=["# Historical Windows CoAP benchmarks","","Coaptic "+doc["core"]+", validation "+doc["suite"]+".",
           "",doc["limits"],"",doc["resources"],"",
           f"{total['done']:,} completed, {total['failed']} failed, {total['unaccounted']} unaccounted "
           f"across {total['invalid']} invalid windows. Total planned {total['planned']:,}.",
           "","See [original digests]("+doc["evidence"]+") and [configuration notes]("+LINK+"README.md). "
           "Original comparison exclusions remain visible and do not remove descriptive samples. "
           "Eligible rows include self-controls and the codec. Each cell has five scheduled windows. Medians and ranges include every window with a sample, "
           "including the partially successful one. The archive uses linear interpolation for p99. "
           "Open October benchmarks in the [offline readout](index.html) for timing and process snapshots. "
           "The numbered JSON Pointer is relative to comparison-data.json. Window k is zero-based under "
           "raw-sessions.tar.gz in the campaign folder, window-k/CASE--PEER.json. OSCORE belongs to matched. "
           "The follow-up Go control has a different compiler. None of its operations replace original measurements.",""]
    for k,name in doc["strata"].items():
        lines+=["## "+name,"","| Case | Endpoint and version | Scope | Done / planned | Failed | Unaccounted | Original exclusions | Rate/s median [range] | p99 ms median [range] | Record |",
                "|---|---|---|---:|---:|---:|---:|---:|---:|---|"]
        def span(series,scale):
            return "{:.3f} [{:.3f}, {:.3f}]".format(*(n/scale for n in series))
        for r in doc["rows"]:
            if r["category"]==k:
                lines.append(f"| {r['case']} | {r['peer']} {r['version']} | {r['kind']} | "
                             f"{r['done']} / {r['planned']} | {r['failed']} | {r['unaccounted']} | "
                             f"{r['excluded_pairs']} / 5 | {span(r['rate'],1)} | {span(r['p99'],1e6)} | {r['pointer']} |")
        lines.append("")
    return "\n".join(lines)
