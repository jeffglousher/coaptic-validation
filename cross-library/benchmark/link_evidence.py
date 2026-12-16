"""Account for all LINK captures and enrich existing discovery trials without counting them twice."""
import json
import re

import link_capture as first
import link_comparison as second
import link_wire as oracle
from conditional_evidence import fingerprint
from replay import require

build = first.build
BEFORE,AFTER = "LINK original build","LINK comparison build"
FOLDERS = {BEFORE:"link-1",AFTER:"link-2"}
LINKS = {BEFORE:"b06c520c157fd766ef0fbaa8a8517ed6bf0b736d9511bc8845e6670adf783587",
         AFTER:"430f0c15390399614fba449549257367024cae361427f428a22e68b047c68425"}
REVS = {BEFORE:"41e010c4ee7cb32f1db46cc0b263113ae173b5e5",AFTER:"a6df3c49e8da5e6afc037fe82c61be8c4cd600ef"}
HIST,REPEAT,TYPED,PLAIN = "LINK original","LINK repeat","LINK typed","LINK without Block2"
RUNS = {HIST:(BEFORE,"historical"),REPEAT:(AFTER,"historical"),TYPED:(AFTER,"typed"),PLAIN:(AFTER,"plain")}
ARCHIVES = ("discovery-roles-1","discovery-queries-1")
CLEAN = "efdb138fadf074638eba597e1d95a2037a4f506e4c40d51afc41f7b5078a6326"


def receipts(folder):
    return {label:folder/name/"record.json" for label,name in FOLDERS.items()}


def roster(profile):
    pairs = [("coap-rs","coaptic"),("coaptic","coap-rs"),("coaptic","coaptic"),("coap-rs","coap-rs")]
    return [(case,*pair) for case in (oracle.SIZE if profile=="plain" else oracle.WORK|oracle.SIZE) for pair in pairs]


def coverage(rows,profile):
    require([(r["case"],r["client"],r["server"]) for r in rows]==roster(profile),"changed execution order")
    require(all(r["profile"]==profile and r["start"]<r["end"] for r in rows) and
            all(a["end"]<b["start"] for a,b in zip(rows,rows[1:])),"different profile or overlapping PCAP")
    require(len({r["pcap"] for r in rows})==len(rows),"repeated PCAP")


def result(log,rows,exit_code):
    failed = [r for r in rows if r["status"]=="FAIL"]
    status = "FAILED" if failed else "ok"
    require(log.count("running 1 test")==log.count("test result:")==1 and
            f"test {first.TEST} ... {status}\n" in log and exit_code==(101 if failed else 0) and
            f"test result: {status}. {int(not failed)} passed; {int(bool(failed))} failed; 0 ignored;" in log,
            "missing discovery result or unaccounted failure")
    lines = log.splitlines()
    expect = ["discovery "+("checked" if r["status"]=="PASS" else "failed")+
              " "+r["case"]+" "+r["client"]+" "+r["server"] for r in rows]
    require([s for s in lines if s.startswith("discovery ")]==expect,"application and wire verdicts disagree")
    errors = []
    for r in failed:
        if r["steps"][0]["code"]=="4.00":
            reason = "got 4.00, expected one of [Code(69)]"
        else:
            targets = [r["expected"]] if r["expected"] else []
            reason = f'expected {json.dumps(targets)}, received {json.dumps([r["actual"]])}'
        errors.append(f'{r["case"]} {r["client"]}→{r["server"]}: link: {reason}')
    require([s for s in lines if "→" in s]==errors,"application failure detail changed")


def load_one(folder,label):
    return inspect_run(folder,label,LINKS[label])


def inspect_run(folder,label,receipt):
    """Review an externally pinned run. Only load_one can select release receipts."""
    path = folder/"record.json"
    require(build.digest(path)==receipt,"unknown LINK receipt")
    raw = json.loads(path.read_bytes())
    plan,inputs = raw["plan"],raw["inputs"]
    original = label==BEFORE
    schedule = {k:[first.name(x) for x in roster(k)] for k in second.PROFILES}
    require(schedule==second.schedule() and first.CASES==roster("historical"),"collector inventory drift")
    require(plan==json.loads((folder/"plan.json").read_bytes()) and
            plan["cases"]==(schedule["historical"] if original else schedule) and
            plan["schema"]==("coap4-link/1" if original else "coap4-link/2") and
            plan["driver"]==build.source_hash(first.__file__ if original else second.__file__) and
            plan["builder"]==build.source_hash(build.__file__) and plan["build"]==build.command()
            and plan["args"]==first.ARGS and plan["policy"]==(first.RULE if original else second.POLICY),
            "unexpected LINK collector, arguments or policy")
    require(inputs==json.loads((folder/"inputs.json").read_bytes()) and
            inputs["suite"]["commit"]==inputs["catalog"]["commit"]==plan["suite"]==REVS[label] and
            inputs["core"]["commit"]==plan["core"]==build.CORE and
            inputs["selected_lock_sha256"]==build.prep.SELECTED and inputs["source_lock_sha256"]==build.prep.SOURCE and
            inputs["catalog"]["inputs"]==list(build.TD) and inputs["suite"]["inputs"]==list(build.prep.SUITE_INPUTS),
            "wrong LINK sources or lock")
    tree,_,units = build.artifacts((folder/"cargo.log").read_bytes())
    require(tree.parent.parent.name==FOLDERS[label] and units==raw["units"] and
            re.fullmatch("[a-f0-9]{64}",raw["executable"]),"wrong LINK runner or build")
    files = {"plan.json","inputs.json","cargo.log"}
    require(raw["files"]==build.files(folder),"changed LINK file before decoding")
    jobs = {"historical":{k:raw[k] for k in ("start_ns","end_ns","exit")}} if original else raw["jobs"]
    require(list(jobs)==(["historical"] if original else list(second.PROFILES)),"missing profile")
    groups = {}
    for profile,job in jobs.items():
        stem = "captures" if original else profile
        name = "test.log" if original else profile+".log"
        files.add(name)
        files.update(stem+"/"+p for p in schedule[profile])
        rows = [oracle.decode((folder/stem/first.name(k)).read_bytes(),job,profile,k) for k in roster(profile)]
        coverage(rows,profile)
        result((folder/name).read_text(encoding="utf8"),rows,job["exit"])
        groups[profile] = dict(rows=rows,**job)
    require(set(raw["files"])==files,"missing or changed LINK sidecar")
    return dict(receipt=receipt,groups=groups,**{k:raw[k] for k in ("plan","inputs","units","executable","files")})


def archives():
    """Verify the two already counted campaigns, keeping the exact samples and role-specific builds."""
    import release_progress as p
    base = p.load_release()
    trials,seen,owners = {},set(),set()
    for name,verify in zip(ARCHIVES,[p.discovery_roles.verify,p.discovery_roles.verify_queries],strict=True):
        raw = (p.ROOT/(name+".json")).read_bytes()
        doc = p.pinned(name,raw)
        digest,suite = p.PINS[name]
        verify(doc,suite,base)
        rows = []
        for item in doc["rows"]:
            trace = fingerprint(item["packets"])
            require(trace not in seen,"repeated socket trace across campaigns")
            seen.add(trace)
            for side in ("client","server"):
                if side in item:
                    owner = item[side]["owner"]
                    require(owner not in owners,"reused process identity")
                    owners.add(owner)
            rows.append(dict(spec=item["spec"],verdict=item["verdict"],trace=trace,
                packets=[pkt["hex"] for pkt in item["packets"]],receipt=item.get("result"),
                images={k:item[k]["image"] for k in ("client","server") if k in item},
                marks_ns=[t-item["start"] for t in item["marks"]]))
        trials[name] = dict(digest=digest,rows=rows,**{k:doc[k] for k in
                ("suite","driver","policy","original","client_build","query_build","sources","original_cli") if k in doc})
    return trials


def assemble(folder):
    return dict(builds={k:load_one(path.parent,k) for k,path in receipts(folder).items()},archives=archives())


def groups(data):
    for label,(source,profile) in RUNS.items():
        job = data["builds"][source]
        yield label,job,job["groups"][profile]


def check(data):
    require(fingerprint(data)==CLEAN,"changed discovery evidence")
    oracle.conditional_wire.distinct_exchanges(r for _,_,run in groups(data) for r in run["rows"])
    seen,previous = set(),0
    for _,job,run in groups(data):
        require(run["start_ns"]>previous and run["end_ns"]>run["start_ns"],"overlapping runs")
        previous = run["end_ns"]
        coverage(run["rows"],run["rows"][0]["profile"])
        for row in run["rows"]:
            require(row["pcap"] not in seen,"copied evidence across runs")
            seen.add(row["pcap"])
    a,b = (data["builds"][k] for k in FOLDERS)
    require(a["inputs"]["core"]==b["inputs"]["core"] and a["executable"]!=b["executable"],"build identity")
    for x,y in zip(a["groups"]["historical"]["rows"],b["groups"]["historical"]["rows"],strict=True):
        require(all(x[k]==y[k] for k in ("status","issue","actual","query","expected")),"historical behavior changed")


def load(folder):
    data = assemble(folder)
    check(data)
    return data


def repeat(folder,receipt):
    """Check a separately captured run at one of the two reviewed source revisions."""
    from collections import Counter
    label = next((k for k,v in FOLDERS.items() if folder.name==v),None)
    require(label is not None,"expected a link-1 or link-2 capture under a fresh private parent")
    job = inspect_run(folder,label,receipt)
    archives = {
        BEFORE:("6a58bab7403ade9ffb43d7bc6178c555c980a9fd1700bc3cee7c7913072d3cc1",
                "2d3ae9bd13f214511ff5f5e00112ae343fcbe3c810d52d26dbd384d2e2d1e339"),
        AFTER:("b23c61e78c4142753437de5badb47ce572ed39aab1c3f2e1388cebb608844a6d",
               "217999e4ad409032ce4ab605a9ae9311bb6548120e5fa30c4c25b9e3a6bd7971")}
    require(tuple(job["inputs"][k]["archive_sha256"] for k in ("suite","catalog","core"))==
            (*archives[label],"041a00bd94972957fb0bd0ec61c26aed1debd0fe260320b93f811d5a4b781dbc"),
            "different Git source archives")
    groups = job["groups"]
    previous = 0
    oracle.conditional_wire.distinct_exchanges(row for run in groups.values() for row in run["rows"])
    for run in groups.values():
        require(previous<run["start_ns"]<run["end_ns"],"overlapping LINK jobs")
        previous = run["end_ns"]
    return dict(suite=REVS[label],receipt=receipt,executable=job["executable"],release_credit=False,
                observations={k:dict(workflows=len(g["rows"]),exchanges=sum(len(r["steps"]) for r in g["rows"]),
                    outcomes=Counter(r["status"] for r in g["rows"]),
                    failures=[[r["case"],r["client"],r["server"],r["issue"]] for r in g["rows"] if r["issue"]])
                    for k,g in groups.items()})


if __name__=="__main__":
    from pathlib import Path
    import argparse
    cli = argparse.ArgumentParser(description="Check a separately receipted LINK run without changing release pins")
    cli.add_argument("folder",type=Path)
    cli.add_argument("receipt")
    args = cli.parse_args()
    print(json.dumps(repeat(args.folder,args.receipt),indent=2))
