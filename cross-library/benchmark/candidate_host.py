"""Verify and present the fresh 30-job host campaign without replacing earlier runs."""
import argparse
from collections import Counter
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import re

import existing
from replay import require

CORE = "25207ace119e793bd552b4d88f49561c1dea8190"
SUITE = "893cde4e460d78a56877b32be5e095f3bea44602"
KEY = "candidate-host-1"
REBUILT = {
    "engine": ["coaptic", "coaptic-io"],
    "app": ["coaptic", "coaptic-io", "coaptic-plugtest"],
    "admission": ["coaptic", "coaptic-plugtest"],
}
ACK = ("changed_ack_without_format_stops_m1_retry_and_keeps_original_timeout",
       "changed_ack_without_format_stops_m3_retry_and_allows_separate_m4")
FIXED = ("std_only_udp_refuses_unbudgeted_scratch_and_recovers_without_allocation",
         "std_only_apps_deliver_complete_blockwise_body_and_refuse_short_output_without_allocation")
CASE = "pending_saturation_expiry_and_owner_churn_preserve_scheduled_protected_progress"
LIMITS = ("Windows host functions overlap by configuration. The Engine groups use memory. "
          "The App uses loopback. Idle timings and two-iteration dogfood samples are diagnostics. "
          "Finite admission uses simulated time. No CPU ranking, memory parity or device evidence.")


ROSTERS = "d766dd461f6133f4862eab5f9fb3f06417f75de3000e6c693d033badd4b64d19"
OUTCOMES = "746b75e99e5d2d5246ebf9c89e7ec3db50b520cf843844bf484c082f1df79016"


def digest(value):
    return sha256(json.dumps(value,sort_keys=True,allow_nan=False,separators=(",",":")).encode()).hexdigest()


def rust_units(text):
    """Check libtest totals per executable, preserving equal names in different binaries."""
    units = []
    parts = re.split(r"^running (\d+) tests?$",text,flags=re.M)
    require(len(parts)>1 and not re.search("^test (?:result:|.* \\.\\.\\. )",parts[0],re.M), "first test marker")
    for size,part in zip(parts[1::2],parts[2::2],strict=True):
        rows = re.findall(r"^test (.+?) \.\.\. (ok|FAILED|ignored)\b",part,re.M)
        counts = re.findall(r"^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored;",
                            part,re.M)
        require(len(counts)==1 and len(rows)==int(size) and len(set(k for k,_ in rows))==len(rows),
                "ambiguous binary result")
        status, passed, failed, skipped = counts[0]
        sums = Counter(v for k,v in rows)
        require((sums["ok"],sums["FAILED"],sums["ignored"])==tuple(map(int,(passed,failed,skipped)))
                and (status=="FAILED")==bool(sums["FAILED"]), "per-binary Rust verdict")
        units.append(dict(passed=int(passed),failed=int(failed),skipped=int(skipped)))
    return units


def skip_reasons(text, expected):
    items = re.findall(r"^\S+ \(([\w.]+)\) \.\.\. skipped '([^'\r\n]+)'$",text,re.M)
    require([name for name,_ in items]==expected, "unmatched Python skip reason")
    return dict(items)


def roster(job):
    return digest(sorted(job["passed"]+job["failed"]+job["skipped"]))


def verify_jobs(rec):
    fixed = {k:v for k,v in rec.items() if k not in ("jobs","started","finished","fixtures")}
    require(digest(fixed)=="81a8cf02702a5fc0945e0181a42f86e1fa1f4a820cdd6cb96962ef8ea12da9a8",
            "unrecognized host, packages, prepared source or durable inputs")
    evidence = []
    for key, j in sorted(rec["jobs"].items()):
        require(not j.get("blocked") and all(k in j for k in ("passed","failed","skipped")),
                "incomplete candidate result "+key)
        fields = set("command cwd elapsed_ns exit log_sha256 passed failed skipped".split())
        fields.update({"app":["pairs"], "engine":["inventory"], "idle":["ns"]}.get(key,[]))
        if key.startswith("dogfood"):
            fields.update(("lines","timings","output_sha256"))
            data = j["timings"]
            require(data["observe_collected"]==data["observe_notify"]==2
                    and data["timeout_ms"]==1500 and data["block_timeout_ms"]==4000
                    and 0<data["wall_s"]<j["elapsed_ns"]/1e9, "dogfood metadata")
            require(all(t["n"]==2 for p in data["pairs"] for t in p["series"]), "dogfood sample size")
        elif key.startswith("python-"):
            fields.add("reasons")
            require(set(j["reasons"])==set(j["skipped"]) and all(j["reasons"].values()),
                    "Python skip inventory")
        else:
            fields.add("units")
            require(j["units"] and all(set(unit)=={"passed","failed","skipped"}
                    and all(type(v) is int and v>=0 for v in unit.values()) for unit in j["units"]),
                    "binary results")
            for status in ("passed","failed","skipped"):
                require(sum(u[status] for u in j["units"])==len(j[status]), "binary totals")
        require(set(j)==fields, "unexpected job fields "+key)
        evidence.append([key,j["log_sha256"],roster(j)])
    require(digest(evidence)==ROSTERS, "changed log identity or named test multiset")
    require(digest(rec["jobs"])==OUTCOMES, "outcomes differ from archived receipts")


def rebuilds(host):
    result = {}
    for key, names in REBUILT.items():
        text = (host/(key+".log")).read_text(encoding="utf8")
        units = []
        for name, directory in re.findall(r"^\s*Compiling (coaptic\S*) v\S+ \((.+)\)$",text,re.M):
            source = Path(directory).resolve(strict=True)
            root = host.parent/"validation"
            expected = root/"crates/coaptic-plugtest" if name=="coaptic-plugtest" else root/"coaptic"
            require(source.is_relative_to(expected.resolve(strict=True)), "foreign rebuild path")
            if name=="coaptic":
                require(source==expected.resolve(), "wrong core path")
            units.append(name)
        require(sorted(units)==names, "missing fresh compilation "+key)
        result[key] = sorted(units)
    return result


def verify(doc, base):
    require(set(doc)=={"schema","suite","core","receipt","rebuilt","admission","summary","limits"}
            and doc["schema"]=="candidate-host/1" and doc["limits"]==LIMITS
            and doc["suite"]==SUITE and doc["core"]==CORE, "candidate identity")
    rec = doc["receipt"]
    require(rec["schema"]==2 and rec["source"]["suite"]["revision"]==SUITE
            and rec["source"]["core"]["revision"]==CORE and doc["rebuilt"]==REBUILT
            and rec["core_lock"]=="c507b3d8d6695eaab854dc903cd04075198675771953644499cfb2785e59e18b",
            "candidate source or build")
    require(rec["source"]["suite"]["prepared_checkpoint"]["report_sha256"]==
            "8a22e3b1c4e23e5ae277cb19875fc73a971df0ee63115774fff8aaebc3a25d11", "prepared report")
    require(rec["rustc"].splitlines()[0]=="rustc 1.99.1 (58cf8f9c3 2026-10-13)"
            and rec["cargo"].splitlines()[0]=="cargo 1.99.1 (5f94df478 2026-08-27)"
            and rec["esphome"]=="3.13.15 2026.9.1" and rec["python"]=="3.14.4"
            and rec["target"]=="AMD64" and rec["os"]=="Windows-11-10.0.26300-SP0", "host tools")
    start, end = (datetime.fromisoformat(rec[key]) for key in ("started","finished"))
    require(start.tzinfo==end.tzinfo==timezone.utc and start<end, "campaign clock")
    jobs = rec["jobs"]
    require(len(jobs)==30 and sum(j["elapsed_ns"] for j in jobs.values())<=
            (end-start).total_seconds()*1e9+20_000_000, "serial duration or job count")
    require(not any(k.endswith("_recheck") for k in rec), "unexpected recheck")
    verify_jobs(rec)
    current = existing.verify(rec)
    for key in ("engine","app"):
        def census(j):
            return Counter(j["passed"]+j["failed"]+j["skipped"])
        old = base["replay_plug"]["jobs"][key]
        require(census(jobs[key])==census(old) and sorted(jobs[key]["skipped"])==sorted(old["skipped"]),
                "changed Plugtest roster")
    for key, names in (("core-all",ACK),("fixed",FIXED)):
        job = jobs[key]
        if not job.get("blocked"):
            for name in names:
                require(sum(t.split("::")[-1]==name for t in job["passed"]+job["failed"])==1,
                        "missing or repeated candidate test "+name)
    if not jobs["durable"].get("blocked"):
        d = rec["durable"]
        require(d["core"]["commit"]==CORE and d["suite"]["commit"]==SUITE
                and d["lock"]=="3427f40960b43bc9ac65a9bc1df33cc6bc2da2001c800b444732898a47cf0f80"
                and d["manifest"]=="4905b507beb74de39b6266e412dc216ab0615bba654525329c04a7cbfe856c37",
                "durable preparation")
    a = doc["admission"]
    # This deterministic sidecar is written only after all Rust assertions.
    # Check stdout independently of the sidecar and the test function name.
    require(jobs["admission"]["passed"]==[CASE] and jobs["admission"]["exit"]==0
            and not jobs["admission"]["failed"] and not jobs["admission"]["skipped"] and
            sha256(json.dumps(a,indent=2,sort_keys=True).encode()).hexdigest()==
            "224b5d3d607d9c37df4f694748b63a220e94b91898df6bc554d0bd64c73eeafe"
            and doc["summary"]==[a["hostile_datagrams"],a["budget_refusals"],
                                 sum(a["protected_completions_per_owner"])], "admission disagreement")
    return current


def collect(host, report, base):
    rec = existing.collect(host, report)
    for name,job in rec["jobs"].items():
        if name.startswith("python-"):
            job["reasons"] = skip_reasons((host/(name+".log")).read_text(encoding="utf8"),job["skipped"])
        elif not name.startswith("dogfood") and not job.get("blocked"):
            job["units"] = rust_units((host/(name+".log")).read_text(encoding="utf8"))
    raw = (host/"admission.json").read_bytes()
    counts = re.findall(rb"^finite admission qualification: (\d+) hostile packets, (\d+) budget refusals, "
                        rb"(\d+) complete protected responses;", (host/"admission.log").read_bytes(), re.M)
    require(len(counts)==1, "admission log")
    doc = dict(schema="candidate-host/1", suite=SUITE, core=CORE, receipt=rec, rebuilt=rebuilds(host),
               admission=json.loads(raw), summary=list(map(int,counts[0])), limits=LIMITS)
    verify(doc, base)
    return doc


def view(doc, base):
    rows = verify(doc,base)
    rec = doc["receipt"]
    report = existing.summary(rec)
    jobs = report["jobs"]
    order = [name for name,_,_ in existing.run_existing.plan(existing.SUITE)]
    jobs.sort(key=lambda job:order.index(job["name"]))
    for job in jobs:
        job["reasons"] = rec["jobs"][job["name"]].get("reasons",{})
    counts = Counter(s for r in rows if r["group"]!="6LoWPAN" for s,_ in r["cells"][1:])
    earlier = existing.td_matrix(base["replay_plug"])
    return dict(core=CORE,suite=SUITE,evidence=KEY+".json",rows=rows,pairs=existing.PAIRS,
                counts=dict(matched=rows==earlier,appPass=counts["PASS"],appSkip=counts["NOT TESTED"],
                            appFail=counts["FAIL"],enginePassed=sum(r["cells"][0][0]=="PASS" for r in rows)),
                jobs=jobs,idle=report["idle"],trials=report["trials"],admission=doc["admission"],
                limits=LIMITS,started=rec["started"],finished=rec["finished"])


def recheck_document(folder, original):
    report = json.loads((folder/"receipt.json").read_bytes())
    existing.load_job(report,"python-esphome",folder/"python-esphome.log")
    doc = dict(schema="esphome-recheck/1", core=CORE, suite=SUITE,
               initial=original["receipt"]["jobs"]["python-esphome"]["log_sha256"],
               adjustment="Isolated pure Python aiocoap 0.4.16 and package metadata on PYTHONPATH.",
               result=report)
    verify_retry(doc,original)
    return doc


def verify_retry(doc,original):
    rec, retry = original["receipt"],doc["result"]
    first = rec["jobs"]["python-esphome"]
    require(doc["core"]==CORE and doc["suite"]==SUITE and doc["schema"]=="esphome-recheck/1"
            and doc["initial"]==first["log_sha256"] and first["exit"]==1
            and first["failed"]==["unittest.loader._FailedTest.test_read_ack_wire"],
            "different initial ESPHome failure")
    require(retry["versions"]=="3.13.15 2026.9.1 0.4.16" and retry["source"]==rec["source"]
            and retry["package"]=="2fd874717b9bfd5b31c854c334e1693cf61657d264bc124b29be4b8747abf663",
            "ESPHome environment")
    t0,t1,t2 = [datetime.fromisoformat(v) for v in (rec["finished"],retry["started"],retry["finished"])]
    require(t0.tzinfo==t1.tzinfo==t2.tzinfo==timezone.utc and t0<t1<t2
            and abs((t2-t1).total_seconds()-retry["elapsed_ns"]/1e9)<0.1,"ESPHome time")
    existing.validate_job("python-esphome",retry,first["cwd"],first["command"])
    old = Counter(first["passed"])
    actual = Counter(retry["passed"]+retry["failed"]+retry["skipped"])
    more = actual-old
    require(not retry.get("blocked") and retry["log_sha256"]!=doc["initial"] and old<=actual
            and more and all(name.startswith("test_read_ack_wire.") for name in more)
            and all(v==1 for v in actual.values()), "retry did not run equivalent jobs and ACK tests")
    require(digest(retry)=="18590e3be170841cbc2f55cb2a43ec513a87fb58d6c67aa93106e417100a1526",
            "ESPHome recheck outcome mismatch")
    return dict(name="esphome-recheck",passed=len(retry["passed"]),failed=retry["failed"],
                skipped=retry["skipped"],blocked=None,exit=retry["exit"],command=" ".join(retry["command"]),
                elapsed=retry["elapsed_ns"]/1e9,log=retry["log_sha256"],cwd=retry["cwd"],
                evidence="esphome-recheck-1.json")


def lines(candidate,recheck):
    c = candidate["counts"]
    a = candidate["admission"]
    out = ["## Candidate Plugtest and existing suites", "",
           f"[Host evidence]({KEY}.json) · Coaptic {CORE[:9]} · validation {SUITE[:9]}. "
           f"Grouped Engine scenarios passed {c['enginePassed']}. App directions passed {c['appPass']}, "
           f"failed {c['appFail']}, skipped {c['appSkip']}. The 29 6LoWPAN fixtures are untested. "
           "Earlier attempts remain in the original archive and the Existing jobs tab.", "",
           f"The in-memory admission test verified {sum(a['protected_completions_per_owner'])} protected "
           f"responses and {a['budget_refusals']} budget refusals. {LIMITS}", "",
           "| Job | Exit | Passed | Failed | Skipped | Seconds |", "|---|---:|---:|---:|---:|---:|"]
    for j in candidate["jobs"]:
        out.append(f"| {j['name']} | {j['exit']} | {j['passed']} | {len(j['failed'])} | "
                   f"{len(j['skipped'])} | {j['elapsed']:.2f} |")
    out.extend(["",f"[ESPHome recheck]({recheck['evidence']}) · {recheck['passed']} passed, "
                f"{len(recheck['failed'])} failed, {len(recheck['skipped'])} skipped. "
                "The earlier import failed because the ESPHome environment lacked aiocoap. "
                "Only the recheck added an isolated copy of 0.4.16. No device was flashed."])
    return out+[""]


if __name__=="__main__":
    from release_progress import load_release
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host",type=Path)
    parser.add_argument("report",type=Path)
    parser.add_argument("output",type=Path)
    args = parser.parse_args()
    data = collect(args.host,args.report,load_release())
    encoded = (json.dumps(data,allow_nan=False,sort_keys=True,separators=(",",":"))+"\n").encode()
    require(not re.search(rb"(?i)(?:[a-z]:\\\\|[/\\]users[/\\]|/home/|https?://)",encoded),
            "review local paths before export")
    with args.output.open("xb") as file:
        file.write(encoded)
    print(KEY,len(encoded),sha256(encoded).hexdigest())
