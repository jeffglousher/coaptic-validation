"""Reconcile the No-Response acquisition, linked feature receipts and old process controls."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path

import response_capture as capture
import response_rules as rules
from directory_view import digest
from replay import require

LABEL = "No-Response GET"
SUITE = "f1f1bc8d7ff65b823009ced7b2e831a69dd7c9e4"
RECORD = "3103fcc24838789d38c871c97f2df1830a99b7c8af277b3721fb63be781b54d0"
PLAN = "d72697009741b140ad05c053e7f7605413322fbd2e3c2fb1f2ada75246436b56"
CLEAN = "19011c838a0867d30775504dc3f60686a7196b7888006ff834fde35136a229bc"
LOCAL = "3249cf91eaa9ab4acb327e32860d42ee04fe35dd456c7cb99b87a5ab13f4f621"
LINKS = {LABEL:RECORD,LABEL+" plan":PLAN}
FEATURES = "b99c3bcc5e3d82d981eaaacdeb85d920e3142b42fe9263b6e22d34cdf1099d83"
ARCHIVE = "4698d57c5bd7f279c8b7199c3bbac718890a77284e99cc92dc0da787f6e5e671"
NAMES = {"no-response:coaptic":{"readback":"2"},"no-response-4:coaptic":{"visible":132},
         "no-response-5:coaptic":{"visible":160}}
COUNTS = {"core-all":31,"core-minimal":22,"core-alloc":25,"core-oscore":28,"core-alloc,oscore":31,"core-std":22}


def past():
    raw = (Path(__file__).parent/"evidence/windows-20261211/results.json").read_bytes()
    require(sha256(raw.replace(b"\r\n",b"\n")).hexdigest()==ARCHIVE,"changed process archive")
    source = json.loads(raw)
    rows = []
    for key in ("process_campaign","candidate_process"):
        obj = source[key]
        c = obj["capture"]
        roster = c["coverage"]["cases"]
        actual = c["cases"]
        scheduled = {r["case"]:(i,r["status"]) for i,r in enumerate(roster) if r["case"] in NAMES}
        require(len({r["name"] for r in actual})==len(actual)==181 and
                Counter(r["case"] for r in roster if r["case"] in NAMES)==Counter(NAMES.keys()) and
                c["coverage"]["complete"] and c["coverage"]["enabled_cases"]==181 and
                not c["dirty"] and not c["suite_dirty"],"changed process schedule")
        for i,row in enumerate(actual):
            name = row["name"]
            if name in NAMES:
                ordinal,status = scheduled[name]
                require(status=="passed" and row["passed"] is True and row["evidence"]==NAMES[name],
                        "changed earlier No-Response case")
                rows.append(dict(campaign=key,case=name,case_index=i,coverage_index=ordinal,
                    check=row["evidence"],status=status,core=c["source"],suite=c["suite_source"],
                    image=c["executables"]["coaptic"]["sha256"],capture=obj.get("sha256",obj.get("capture_sha256")),
                    pointer=f"#/{key}/capture/cases/{i}"))
    require(len(rows)==6,"missing process overlap")
    return rows


def local_tests(features,selected,expected,distinct):
    # current_features.verify has already reconciled the separate Cargo listing
    # and execution logs. Keep the owner and both log hashes in this projection.
    records = []
    for profile,job in features["jobs"].items():
        result = job["results"]
        for owner,exe in result["owners"].items():
            unit = result["units"][exe]
            for status in ("passed","failed","skipped"):
                for name in unit[status]:
                    if selected(owner,name):
                        records.append(dict(profile=profile,owner=owner,name=name,status=status,
                            executable_label=digest(exe),listing=job["list"]["sha256"],run=job["run"]["sha256"]))
    counts = Counter(r["profile"] for r in records)
    identities = {(r["name"],r["owner"]) for r in records}
    require(counts==expected and len(identities)==distinct and all(r["status"]=="passed" for r in records) and
            len({(r["name"],r["owner"],r["profile"]) for r in records})==len(records),"wrong feature overlap")
    return sorted(records,key=lambda r:(r["owner"],r["name"],r["profile"]))


def select(features):
    return local_tests(features,lambda owner,name: "no_response" in name or "no_response" in owner,COUNTS,31)


def sanitize(record):
    data = {k:record[k] for k in ("plan","begin","end","started","finished","freeze")}
    rows = []
    for item in record["rows"]:
        def scrub(p):
            return {key:p[key] for key in ("at","data","ack")}
        groups,late = capture.observations(item)
        events = [[dict(e,rx=[scrub(p) for p in e["rx"]]) for e in group] for group in groups]
        rows.append(dict(spec=item["spec"],start=item["start"],end=item["end"],
                         owner=digest([item["server"],item["final"]]),trace=digest(item),events=events,
                         late=[[scrub(p) for p in extra] for extra in late],
                         drains=[t["group"][0]["checked"] for t in item["sockets"]],
                         results=item["results"]))
    return dict(data,record=RECORD,rows=rows)


def check(data):
    trial = data["acquisition"]
    plan = trial["plan"]
    require(digest(trial)==CLEAN and plan["suite"]==SUITE and trial["record"]==RECORD and trial["freeze"]==PLAN
            and plan["sources"]==capture.hashes() and plan["policy"]==rules.POLICY and
            digest(plan["servers"])==capture.io.pace_replay.PROOF and plan["schedule"]==rules.schedule(),
            "wrong sanitized No-Response trial")
    require(digest(data["local"])==LOCAL and data["past"]==past(),"changed overlapping evidence")
    capture.io.envelope(trial)
    for row,spec in zip(trial["rows"],rules.schedule(),strict=True):
        require(row["spec"]==spec and rules.grade(spec,plan["nonce"],row["events"],row["late"])==row["results"],
                "unreproduced No-Response observations")


def load(folder,proof,host):
    raw = capture.review(folder,RECORD)
    require(raw["plan"]["servers"]==proof,"different server images")
    data = dict(acquisition=sanitize(raw),local=select(host),past=past())
    check(data)
    return data
