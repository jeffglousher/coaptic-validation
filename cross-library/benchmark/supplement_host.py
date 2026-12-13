"""Replay the Windows jobs outside the strict portable regression set."""
from datetime import datetime
from hashlib import sha256
import json
import re

import candidate_host
import existing
import portable_host
import run_existing
from replay import require

FILE = "host-windows-84c28d8.json"
SUITE = "84c28d8197fc1646e289447ee643e6b38f1a1e19"
PLAN = "f34a56869abf9a378ac5a8ebaf64a3e28c07c09291396b4a4fa4a6cdba762af9"
SUMMARY = "05200e5b8e3775f1c7b860daa68351d75685901af2d84b937eaaab634fb1dc9d"


def fingerprint(doc):
    raw = json.dumps(doc,sort_keys=True,indent=2,allow_nan=False)+"\n"
    return sha256(raw.encode()).hexdigest()


def selection():
    portable={k:set(modules) for k,_,modules,_ in portable_host.batches()}
    jobs=[]
    for name,cwd,cmd in run_existing.plan(portable_host.SUITE):
        if not name.startswith("python-"):
            continue
        require(cmd[:5]==["python","-B","-m","unittest","-v"],"unrecognized invocation")
        modules=set(cmd[5:])
        run=sorted(modules-portable.pop(name,set()))
        require(len(cmd)==len(modules)+5,"duplicate host module")
        if run:
            jobs.append(dict(name=name,cwd=cwd,modules=run))
    require(not portable,"lost portable family")
    return jobs


def transcript(name,log,row):
    raw=log.encode("utf8")
    require(sha256(raw).hexdigest()==row["sha256"] and len(raw)<=4*1024**2, "host log digest or size")
    require(row["exit"]==0 and not row["failed"] and 0<row["elapsed_ns"]<300*10**9,"host exit or time")
    verdicts=existing.parse_log(name,raw,row["exit"])
    text=log.replace("\r\n","\n")
    headers=re.findall(r"^(\S+) \(([\w.]+)\) \.\.\. ",text,re.M)
    # Two qualification tests print the outcome of their own simulated
    # matrix, including an intentional FAIL all. The enclosing unittest
    # must still finish successfully. Only the exact sealed logs qualify.
    names=row["passed"]+row["skipped"]
    require(all(row[k]==v for k,v in verdicts.items()) and len(names)==len(set(names))
            and sorted(key for _,key in headers)==sorted(names)
            and all(method==key.split(".")[-1] for method,key in headers),"changed host verdicts")
    reasons=candidate_host.skip_reasons(text,row["skipped"])
    diagnostics={
        "test_windows_profile.Tests.test_local_capture_refuses_before_source_or_process":
            "error: hosted required\nok",
        "test_host.HostEvidenceTests.test_matrix_checkpoints_each_case_without_false_final_pass":
            "PASS core\nPASS all\nPASS alloc\nPASS oscore\nPASS alloc,oscore\nPASS std\nok",
        "test_host.HostEvidenceTests.test_timeout_retains_partial_output_and_continues_matrix":
            "PASS core\nFAIL all\nPASS alloc\nPASS oscore\nPASS alloc,oscore\nPASS std\nok",
    }
    expected=[]
    for method,key in headers:
        result="skipped '"+reasons[key]+"'" if key in reasons else diagnostics.get(key,"ok")
        expected.append(f"{method} ({key}) ... {result}\n")
    elapsed=re.findall(r"^Ran \d+ tests in (\d+\.\d{3})s$",text,re.M)
    require(len(elapsed)==1 and int(elapsed[0].replace(".",""))*10**6<=row["elapsed_ns"]+500000,
            "invalid test duration")
    suffix=f" (skipped={len(reasons)})" if reasons else ""
    expected.append("\n"+"-"*70+f"\nRan {len(names)} tests in {elapsed[0]}s\n\nOK{suffix}\n")
    require("".join(expected)==text,"unexpected host diagnostic or contradictory result")
    return reasons


def verify(doc,original,recheck):
    plan,receipt,logs=doc["plan"],doc["summary"],doc["logs"]
    require(set(doc)=={"plan","summary","logs"} and fingerprint(plan)==receipt["plan"]==PLAN
            and fingerprint(receipt)==SUMMARY and plan["source"]==receipt["source"]==SUITE,
            "wrong host receipt or plan")
    require(selection()==plan["jobs"] and set(receipt["jobs"])==set(logs)==
            {item["name"] for item in plan["jobs"]},"incomplete Windows supplement")
    elapsed=(datetime.fromisoformat(receipt["finished"])-datetime.fromisoformat(plan["started"]))
    require(0<=elapsed.total_seconds()-sum(r["elapsed_ns"]/1e9 for r in receipt["jobs"].values())<10,
            "inconsistent host duration")
    rows=[]
    for task in plan["jobs"]:
        name=task["name"]
        row=receipt["jobs"][name]
        reasons=transcript(name,logs[name],row)
        old=recheck["result"] if name=="python-esphome" else original["receipt"]["jobs"][name]
        for field in ("passed","failed","skipped"):
            prior=[k for k in old[field] if k.split(".")[0] in task["modules"]]
            require(sorted(row[field])==sorted(prior),"prior supplement coverage changed")
        require({n.split(".")[0] for n in row["passed"]+row["skipped"]}==set(task["modules"]),
                "missing host module")
        interpreter="ESPHome Python 3.13.15" if name=="python-esphome" else "Python 3.14.4"
        rows.append(dict(name=name,exit=row["exit"],passed=len(row["passed"]),failed=row["failed"],
                         skipped=row["skipped"],reasons=reasons,elapsed=row["elapsed_ns"]/1e9,
                         cwd=task["cwd"],log=row["sha256"],modules=len(task["modules"]),
                         command=interpreter+" -B -m unittest -v "+" ".join(task["modules"])))
    return dict(source=SUITE,evidence=FILE,summary_sha256=SUMMARY,jobs=rows,
                passed=sum(r["passed"] for r in rows),skipped=sum(len(r["skipped"]) for r in rows),
                limits="Supplemental Windows harness tests. Skips remain open. No endpoint grades.")


def load(root):
    def read(name):
        return json.loads((root/name).read_bytes())
    return verify(read(FILE),read("candidate-host-1.json"),read("esphome-recheck-1.json"))


def lines(data):
    output=["## Additional Windows host tests", "",
            f"[Plan and raw outcomes]({data['evidence']}) at {data['source']}. "
            f"{data['passed']} passed and {data['skipped']} skipped. {data['limits']}","",
            "| Family | Modules | Passed | Skipped | Elapsed seconds |",
            "|---|---:|---:|---:|---:|"]
    for row in data["jobs"]:
        output.append(f"| {row['name']} | {row['modules']} | {row['passed']} | "
                      f"{len(row['skipped'])} | {row['elapsed']:.2f} |")
    output.extend(["","| Skipped check | Missing prerequisite |","|---|---|"])
    for row in data["jobs"]:
        output.extend(f"| {test} | {reason} |" for test, reason in row["reasons"].items())
    return output+[""]
