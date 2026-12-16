"""Join the archived process declarations and captures by name. Keep verdict provenance explicit."""
from collections import Counter,defaultdict
from hashlib import sha256
import json
from pathlib import Path

import check_candidate
import process_audit
import process_summaries as fields
import process_separate as separate
import process_cap as cap
import process_qloss as qloss
import process_dtls as dtls
import process_uploads as uploads
import process_reliability as relay
from historical_methods import ARCHIVES,old
from replay import require

OPEN = "Roster only"
METHOD = "Method model"
SUMMARY = "Summary only"
RELAY = "Relay and result"
STATE = "State trace"
OBSERVE = "Counter trace"
PIN = "84e23e25ee9e49faa56e12069e10e5b42e920bd483bfe52ac43fa6c7387f4600"


def crosslinks(methods,response):
    links = {}
    for i,r in enumerate(methods["cases"]):
        links[r["pointer"]] = (r["name"],f"#/methods/cases/{i}",METHOD if r["steps"] else SUMMARY)
    for i,r in enumerate(response["past"]):
        links[r["pointer"]] = (r["case"],f"#/response/past/{i}",SUMMARY)
    require(len(links)==62,"different historical method or No-Response population")
    return links


def inputs(records,key):
    origin = records["process_campaign"]
    source = records[key]
    c = source["capture"]
    old_prep = origin["prepared"]
    prep = old_prep if key==ARCHIVES[0] else records["selected_observe"]["fixed"]["prepared"]
    return dict(core=c["source"],suite=c["suite_source"],build=prep["suite"]["commit"],
                controls=old_prep["suite"]["commit"],lock=prep["selected_lock_sha256"],
                control_lock=old_prep["selected_lock_sha256"],c_fixture=origin["build"]["c_fixture"],
                capture=source.get("capture_sha256",source.get("sha256")),
                manifest=c["capability_manifest"]["sha256"],
                executables={k:v["sha256"] for k,v in c["executables"].items()})


def scheduled(cases,c):
    coverage = c["coverage"]["cases"]
    plan = [r["id"] for r in cases]
    actual = c["cases"]
    require(len(set(plan))==len(plan)==181 and
            [r["case"] for r in coverage]==plan and Counter(r["name"] for r in actual)==Counter(plan)
            and all(x["status"]=="passed" for x in coverage)
            and all(r["passed"] is True and isinstance(r["evidence"],dict) and r["evidence"] for r in actual),
            "changed archived execution inventory")
    positions = {r["name"]:i for i,r in enumerate(actual)}
    return [(i,positions[n],actual[positions[n]],coverage[i]) for i,n in enumerate(plan)]


def times(c,seen):
    require(old.digest(c["host_clock"])==old.digest(dict(name="QueryPerformanceCounter()",resolution_ns=100)),
            "unexpected host clock")
    rows = {}
    for i,row in enumerate(c["benchmarks"]):
        check_candidate.timing(row)
        relay.methods.process_clock(row["clock"],row["pair"].partition(":")[2].partition("->")[0])
        key = row["pair"]
        values = row["samples_ns"]
        digest = old.digest(values)
        require(digest not in seen and key not in rows and len(values["request"])==3
                and row["requested_samples"]==3 and not row["failures"],"unmatched process samples")
        seen.add(digest)
        rows[key]=dict(position=i,samples=values,request_clock=row["clock"],host_clock=c["host_clock"])
    require(set(rows)=={f"{kind}:{a}->{b}" for a,b in relay.methods.DIRECTIONS for kind in ("udp","dtls")},
            "different historical measurement scope")
    return rows


def existing_summaries(history):
    prefix = "../results.json#/candidate_process/capture/cases/"
    links = {}
    for i,r in enumerate(history["rows"]):
        for j,t in enumerate(r["trials"]):
            if t.get("evidence","").startswith(prefix):
                pos = int(t["evidence"][len(prefix):])
                require(pos not in links and t["status"]=="PARTIAL" and r["case"]=="P-OBSERVE",
                        "unrecognized historical summary")
                links[pos] = f"#/historical/rows/{i}/trials/{j}"
    require(set(links)=={124,125,126},"missing partial Observe overlap")
    return links


def mixed_summary(profile, item):
    """The runner checked a nonempty format-257 payload but retained no reply bytes."""
    require(profile["server"]=="coaptic" and profile["features"]==["problem-details","q-block1","block1"]
            and profile["executable"]=="tools/interop/run.py:problem_details_mix"
            and (profile["transport"],profile["security"],profile["address_family"])==("udp","none","ipv4-loopback")
            and old.digest(item["evidence"])==old.digest(dict(code=130,readback="0:0")),
            "changed mixed Block1 summary")
    return SUMMARY


def check_receipt_clocks(records):
    # A collision is a cue to review an archive, not proof of copying.
    seen,host_only=set(),set()
    def scan(node):
        if isinstance(node,dict):
            if "elapsed_ns" in node and "host_total_ns" in node:
                key=node["elapsed_ns"],node["host_total_ns"]
                require(all(type(v) is int and v>0 for v in key) and key[0]<=key[1]
                        and key not in seen,"invalid or repeated process receipt durations")
                seen.add(key)
            elif "host_total_ns" in node:
                total=node["host_total_ns"]
                require(type(total) is int and total>0 and node["event"]=="error" and total not in host_only,
                        "invalid or repeated host-only process duration")
                host_only.add(total)
            for v in node.values():
                scan(v)
        elif isinstance(node,list):
            for v in node:
                scan(v)
    for archive in ARCHIVES:
        for item in records[archive]["capture"]["cases"]:
            scan(item["evidence"])
    require(len(seen)==1490 and len(host_only)==128,"unmatched process receipt durations")


def project(records,methods,response,history):
    check_receipt_clocks(records)
    first = records["process_campaign"]
    manifest = first["manifest"]
    cases = manifest["cases"]
    links = crosslinks(methods,response)
    impaired = relay.plan()
    previous = existing_summaries(history)
    rows,proof,runs = [],{},[]
    groups = defaultdict(list)
    seen,timed = set(),set()
    for key in ARCHIVES:
        source = records[key]["capture"]
        proof[key] = inputs(records,key)
        samples = times(source,timed)
        for i,j,item,slot in scheduled(cases,source):
            profile = cases[i]
            name = profile["id"]
            pointer=f"#/{key}/capture/cases/{j}"
            digest=old.digest(item["evidence"])
            review,trial = OPEN,""
            if pointer in links:
                expected,trial,review = links.pop(pointer)
                require(name==expected,"cross-linked record mismatch")
            elif name in impaired:
                client,server,mode = impaired[name]
                features = (["idempotent-put","request-wire-identity","fault-injection"]
                            if mode in ("drop-reply","duplicate-request") and server!="coaptic" else [mode])
                require((client,server)==(profile["client"],profile["server"]) and profile["features"]==features
                        and (profile["transport"],profile["security"],profile["address_family"])==
                        ("udp","none","ipv4-loopback"),"different reliability pair")
                review = RELAY if mode!="restart" else SUMMARY
                trial = f"#/process/reliability/{len(runs)}"
                runs.append(relay.replay_case(key,name,item,slot,dict(proof[key],pointer=pointer),seen))
            elif name.startswith("separate:"):
                separate.summary(profile,item["evidence"])
                review = SUMMARY
            elif name=="problem-details:coaptic":
                review = mixed_summary(profile,item)
            elif name.startswith("observe-client:"):
                expected = dict(responses=4 if profile["client"]=="libcoap" else 3,bodies="0,1,2")
                require(old.digest(item["evidence"])==old.digest(expected),"different Observe summary")
                review = SUMMARY
                if key=="candidate_process" and profile["client"]!=profile["server"]:
                    trial = previous.pop(j)
            elif name.startswith("delay-reply:"):
                e = item["evidence"]
                require(set(e)=={"delayed","elapsed_ns"} and type(e["delayed"]) is int and e["delayed"]==1
                        and type(e["elapsed_ns"]) is int and e["elapsed_ns"]>=150_000_000,"changed delay summary")
                review = SUMMARY
            elif name in ("oscore-state:coaptic->libcoap","oscore-state:libcoap->coaptic"):
                review = STATE
            elif key=="candidate_process" and name=="observe:coaptic":
                review = OBSERVE
            groups[digest].append(len(rows))
            rows.append(dict(name=name,archive=key,schedule=i,executed=j,original=slot["status"],
                        review=review,linked=trial,pointer=pointer,sha256=digest,
                        keys=sorted(item["evidence"]),timing=samples.get(name),
                        summary=item["evidence"] if name.startswith(("observe-client:","delay-reply:","problem-details:","separate:")) else None))
    require(not links and not previous and len(runs)==40 and len(seen)==80,"missing host overlap or relay evidence")
    for r in rows:
        r["matches"] = groups[r["sha256"]]
    result = dict(manifest=manifest,builds=proof,rows=rows,reliability=runs)
    result["uploads"] = uploads.review(result,records)
    for check in result["uploads"]:
        rows[check["process"]].update(review=uploads.LABEL,linked=f'#/process/uploads/{check["index"]}')
    result["separate"] = separate.review(result,records)
    for i,check in enumerate(result["separate"]):
        rows[check["process"]].update(review=separate.LABEL,linked=f'#/process/separate/{i}')
    fields.review(result,records)
    result["cap"]=cap.review(result,records)
    for i,t in enumerate(result["cap"]):
        rows[t["process"]].update(review=cap.LABEL,linked=f"#/process/cap/{i}")
    result["qloss"]=qloss.review(result,records)
    for i,t in enumerate(result["qloss"]):
        rows[t["process"]].update(review=qloss.LABEL,linked=f"#/process/qloss/{i}")
    result["dtls"]=dtls.review(result,records)
    for i,t in enumerate(result["dtls"]["workflows"]):
        rows[t["process"]].update(review=dtls.LABEL,linked=f"#/process/dtls/workflows/{i}")
    return result


def collect(methods,response,history):
    raw = (Path(__file__).parent/"evidence/windows-20261211/results.json").read_bytes()
    require(sha256(raw.replace(b"\r\n",b"\n")).hexdigest()==old.ARCHIVE,"changed historical process input")
    records = json.loads(raw)
    process_audit.verify_campaign(records["process_campaign"])
    check_candidate.verify(records)
    return project(records,methods,response,history)


def check(data,methods,response,history):
    require(old.digest(data)==PIN and data==collect(methods,response,history),"changed process projection")
