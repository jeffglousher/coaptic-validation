"""One evidence row per listed Cargo test, keeping profile and attempt boundaries."""
from collections import Counter, defaultdict
from hashlib import sha256
import json

import current_features as features
import response_evidence as ev
from replay import require

FILES = {"Features":"features","Earlier host attempt":"adapters","Host adapters":"supplement"}
PIN = "24498bd7d583bbc5bca331bd926d1bdde20182ff430dc62aefc007ef0f6ccc71"
NO_LIST = "NOT LISTED"
BLOCKED = "BLOCKED"


def unit(owner,exe,result,roster):
    status=result["units"][exe]
    require(status.keys()=={"passed","failed","skipped"} and not status["skipped"],"unreviewed skipped unit")
    names=[n for n in status["passed"]+status["failed"]]
    require(len(names)==len(set(names)) and len(roster)==len(set(roster)),"duplicate test identity")
    mapped=[features.listed_name(name,roster) for name in names]
    require(Counter(mapped)==Counter(roster),"listing differs from execution")
    return dict(owner=owner,executable_label=ev.digest(exe),passed=status["passed"],failed=status["failed"],
                listed_as={n:m for n,m in zip(names,mapped,strict=True) if n!=m})


def units(result,listed,expected):
    owners=result["owners"]
    require(set(expected)==owners.keys() and len(owners)==len(set(owners.values()))
            and set(owners.values())==result["units"].keys()==listed.keys(),"unbound Cargo test owner")
    items=[]
    for owner,exe in sorted(owners.items()):
        roster=[line[:-6] for line in listed[exe] if line.endswith(": test")]
        require(bool(roster)==expected[owner],"changed feature gate")
        items.append(unit(owner,exe,result,roster))
    require(all(sum(len(item[k]) for item in items)==result[k] for k in ("passed","failed")),
            "different host job counts")
    return items


def project(directory,source,digest):
    folder=directory/FILES[source]
    raw=(folder/"record.json").read_bytes()
    require(sha256(raw).hexdigest()==digest,"different host receipt")
    saved=json.loads(raw)
    plan=saved["plan"]
    order=features.PROFILES if source=="Features" else features.EXTRA
    require(set(order)==saved["jobs"].keys()==plan["commands"].keys(),"missing host profile")
    rows=[]
    for name in order:
        job=saved["jobs"][name]
        require(plan["commands"][name]==job["commands"]==features.commands(name),"different host invocation")
        first=source=="Earlier host attempt"
        blocked=first and name=="admission"
        # The earlier host check formerly replayed only Tokio and peers.
        # Reconcile the other units with the same rules as the later run.
        item=dict(source=source,receipt=digest,profile=name,core=plan["core"],suite=plan["suite"],
                  prepared=plan["prepared"]["suite"]["commit"] if name in features.PEERS else None,
                  commands=job["commands"],listing=job["list"],run=job["run"],original_error=job.get("error"),
                  features=features.FEATURES[name],blocked=blocked,units=[])
        rows.append(item)
        for phase in ("list","run"):
            log=(folder/f"{name}-{phase}.log").read_bytes()
            require(sha256(log).hexdigest()==job[phase]["sha256"],"host log mismatch")
            if phase=="list":
                listing=log
        if blocked:
            require("results" not in job and job["list"]["exit"]==job["run"]["exit"]==101 and job.get("error"),
                    "different admission blocker")
            continue
        if first:
            result=features.check_job(folder,name,job)
            if name=="peers":
                require("results" not in job and job["error"]=="ambiguous Rust test verdict",
                        "earlier parser issue disappeared")
            else:
                require(result==job["results"],"changed earlier host result")
        else:
            # current_features.verify already replayed both streams.
            result=job["results"]
        library,listed,owners=features.split(listing,name)
        require(owners==result["owners"] and library==result["source"],"listing owner changed")
        item["units"]=units(result,listed,features.expected(name))
    return rows


def collect(folder,links):
    return [row for source in FILES for row in project(folder,source,links[source]["sha256"])]


def linked(doc):
    result={}
    for section in ("response","methods","contracts"):
        for i,r in enumerate(doc[section]["local"]):
            identity=r["profile"],r["owner"],r["name"]
            require(identity not in result,"duplicated feature trial")
            result[identity]=(r,f"#/{section}/local/{i}")
    return result


def occurrences(jobs):
    """Map label to one position in an executable. Retain empty executable receipts too."""
    rows={}
    for j,job in enumerate(jobs):
        for i,part in enumerate(job["units"]):
            for outcome in ("passed","failed"):
                for n,name in enumerate(part[outcome]):
                    key=j,part["owner"],name
                    require(key not in rows,"repeated test under one owner")
                    rows[key]=dict(outcome=outcome,unit=i,index=n,
                        pointer=f"#/local_jobs/{j}/units/{i}/{outcome}/{n}",
                        listed=part["listed_as"].get(name,name))
    return rows


def check(doc):
    jobs=doc["local_jobs"]
    require(ev.digest(jobs)==PIN,"modified host tests or jobs")
    for job in jobs:
        source=job["source"]
        require(job["receipt"]==doc["links"][source]["sha256"],"host evidence receipt mismatch")
        if source=="Earlier host attempt":
            prev=doc["prior"]
            require((job["core"],job["suite"])==(prev["core"],prev["suite"]) and
                    (not job["blocked"] or prev["admission"]==BLOCKED),"earlier job mismatch")
            continue
        original=doc["host" if source=="Features" else "adapters"]
        plan=original["plan"]
        require((job["core"],job["suite"])==(plan["core"],plan["suite"]) and
                job["commands"]==plan["commands"][job["profile"]] and
                {k:sum(len(unit[k]) for unit in job["units"]) for k in ("passed","failed")}
                ==original["results"][job["profile"]],"feature counts or revision differ")
    actual=occurrences(jobs)
    links=linked(doc)
    for (profile,owner,name),(r,_) in links.items():
        j=features.PROFILES.index(profile)
        job=jobs[j]
        found=actual.get((j,owner,name))
        require(found and found["outcome"]==r["status"] and
                r["listing"]==job["listing"]["sha256"] and r["run"]==job["run"]["sha256"] and
                r["executable_label"]==job["units"][found["unit"]]["executable_label"],
                "existing feature trial disagrees with full inventory")
    for group in doc["related"]:
        for example in group["tests"]:
            lookup=actual.get((0,group["target"],example["name"]))
            require(lookup and lookup["outcome"]=="passed" and example["status"]=="PASS",
                    "related test not run under named owner")
    require(len(actual)==8264 and len(links)==1688,"different local coverage")


def profiles(jobs):
    """Only compare names within one attempt and an explicitly targeted owner."""
    targets=defaultdict(list)
    names=defaultdict(set)
    for j,job in enumerate(jobs):
        for i,item in enumerate(job["units"]):
            pair=job["source"],item["owner"]
            targets[pair].append((j,i))
            names[pair].update(item["passed"]+item["failed"])
    for pair,positions in targets.items():
        for name in sorted(names[pair]):
            yield pair[0],pair[1],name,positions


def roster(doc):
    jobs=doc["local_jobs"]
    actual=occurrences(jobs)
    links=linked(doc)
    related=defaultdict(list)
    for group in doc["related"]:
        for r in group["tests"]:
            related[group["target"],r["name"]].append(group["case"])
    for source,owner,name,positions in profiles(jobs):
        for j,i in positions:
            job=jobs[j]
            profile=job["profile"]
            found=actual.get((j,owner,name))
            pointer=links.get((profile,owner,name),(None,""))[1] if source=="Features" else ""
            yield dict(job=j,unit=i,owner=owner,test=name,
                       empty_target=not (job["units"][i]["passed"] or job["units"][i]["failed"]),
                       status={"passed":"PASS","failed":"FAIL"}[found["outcome"]] if found else NO_LIST,
                       listed_as=found["listed"] if found else "",execution=found["pointer"] if found else "",
                       trial=pointer,related_cases=" ".join(related[owner,name]) if j==0 else "")


def receipts(jobs):
    for j,job in enumerate(jobs):
        for i,item in enumerate(job["units"] or [None]):
            yield dict(job=j,unit=i if item else None,attempt=job["source"],profile=job["profile"],
                       owner=item["owner"] if item else "",executable_label=item["executable_label"] if item else "",
                       status=BLOCKED if not item else ("FAIL" if item["failed"] else "PASS" if item["passed"] else "EMPTY"),
                       passed=len(item["passed"]) if item else None,failed=len(item["failed"]) if item else None,
                       issue=job["original_error"] or "",core=job["core"],runner=job["suite"],
                       prepared_suite=job["prepared"],features=" ".join(job["features"]),
                       receipt=job["receipt"],list_sha256=job["listing"]["sha256"],run_sha256=job["run"]["sha256"],
                       list_exit=job["listing"]["exit"],run_exit=job["run"]["exit"],
                       pointer=f"#/local_jobs/{j}"+(f"/units/{i}" if item else ""))
