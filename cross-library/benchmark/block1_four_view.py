"""Hold the five-server schedule fixed and isolate explicit four-slot controls."""
from datetime import datetime, timezone
from pathlib import Path

import block1_four as study
from block1_four import original, earlier, baseline, x, require, hold
from block1_reclaim_view import checks, digest, phase

FILE = "block1-four.json.gz"
SUITE = "9ca2ef96ee9320dfccc12923855ef80f34ad7d7e"
CHECKOUT = "08b200c0d8bdfb9a84fd6dc327a6804196e88d3f"
BUILD = "321ec55715adf0d52bb3081968624b8e794c7ca2538f6fbb4497f9b4c67b711d"
END = "718d8d76b7c719f72df622bb041eee146cbd6fcae921a243619ff6441c04981b"
PACKED = "88dcc61d8dbb6e1970037c48f89a7f346dc1d9a18a805227ea009a6b1e2b8f5d"


def check_build(build,previous):
    require(study.SOURCE.read_text(encoding="utf8")==study.example() and
            x.c.observe.digest(study.OLD.SOURCE)==previous["source"],"changed peer example")
    require(build["suite"]==SUITE and build["core"]==baseline.current.CORE
            and build["checkout"]==CHECKOUT and build["changed"]==["PLAN.md"] and
            build["previous"]==baseline.current.BUILD and build["args"]==[*previous["args"][:-1],study.NAME]
            and build["source"]==x.c.observe.digest(study.SOURCE)
            and build["builder"]==x.c.observe.digest(Path(study.__file__)),"source or compiler arguments")
    require(all(build[k]==previous[k] for k in ("lock","rust","cargo","jobs","incremental"))
            and build["modes"]==study.MODES and build["sizes"]["three"]==previous["sizes"]["three"]
            and set(build["sizes"])==set(study.MODES),"changed control")
    units = build["units"]
    for name,old in (("coaptic","coaptic"),(study.NAME,study.OLD.NAME)):
        now,prior = units[name],previous["units"][old]
        require(now["features"]==prior["features"] and now["profile"]==prior["profile"],
                "different build features")
        if name=="coaptic":
            require(now["files"]==prior["files"],"different library")
        else:
            require(now["fresh"] is False and now["files"][0]==build["binary"]!=prior["files"][0],
                    "different example image")
    require(digest(build)==BUILD,"unsealed build")


def wire(r):
    return [(lane,tx,rx) for lane,_,tx,_,rx in r["events"]]


def compare(rows,raw,prior):
    control = {}
    for r in prior["windows"]:
        control[r["arm"],tuple(r["lanes"])] = wire(r)
    for r,w in zip(rows,raw,strict=True):
        key = (r["arm"],tuple(r["lanes"]))
        r["evidence"] = FILE+f"#/windows/{r['index']}"
        if key in control:
            r["matched"] = wire(w)==control[key]
        else:
            require(r["arm"] in ("four","short4"),"unknown treatment")
            r["matched"] = None
    unchanged = [r for r in rows if r["matched"] is not None]
    require(len(unchanged)==10,"wrong controls")
    return dict(same=sum(r["matched"] for r in unchanged),controls=len(unchanged),
                observed=sum(r["requests"] for r in unchanged),
                identical=sum(r["requests"] for r in unchanged if r["matched"]))


def verify(record,root):
    prior = phase.read(root/earlier.FILE,earlier.PACKED)
    old = earlier.verify(prior,root)
    original_build = phase.read(root/baseline.current.FILE,baseline.current.PACKED)["plan"]["build"]
    plan,end,raw = (record[k] for k in ("plan","finish","windows"))
    build = plan["build"]
    check_build(build,original_build)
    earlier_plan = prior["plan"]
    images = dict(earlier_plan["images"],coaptic=build["binary"])
    wanted = dict(policy=study.POLICY,order=study.ORDER,baseline=earlier.PACKED,build=build,
                  source=x.c.observe.digest(Path(original.__file__)),harness=hold.source(),
                  images=images,versions=earlier_plan["versions"],python=earlier_plan["python"],
                  started=plan["started"])
    x.equal(plan,wanted,"different capacity inputs")
    require(len(raw)==14 and set(record)=={"plan","finish","windows"} and
            digest(plan)==end["plan"] and [digest(r,True) for r in raw]==end["hashes"],
            "missing or altered window")
    start = datetime.fromisoformat(plan["started"])
    require(start.tzinfo==datetime.fromisoformat(end["finished"]).tzinfo==timezone.utc
            and datetime.fromisoformat(prior["finish"]["finished"])<start,"campaign order")
    active = dict(server=images,python_image=plan["python"])
    rows,span = checks.trials(record,active,study.MODES,earlier.replay)
    changes = compare(rows,raw,prior)
    require(digest(end)==END,"unsealed experiment")
    costs = {arm:build["sizes"][arm]-old["sizes"][control]
             for arm,control in (("four","three"),("short4","short"))}
    return dict(rows=rows,core=build["core"],suite=SUITE,policy=study.POLICY,sizes=build["sizes"],
                versions=plan["versions"],span_s=span,points=earlier.POINTS,sha256=PACKED,evidence=FILE,
                delta=costs,**changes)


def load(root):
    return verify(phase.read(root/FILE,PACKED),root)


def markdown(doc):
    shifts = doc["delta"]
    text = earlier.markdown(doc).replace("## Reuse after a single release",
                                        "## Explicit four-slot profiles",1)
    return text+"\n"+doc["policy"]["acceptance"]+"\n\n"+(
        f"{doc['same']} of {doc['controls']} repeated controls matched all exchanges "
        f"({doc['identical']} in matching windows of {doc['observed']} observed). "
        f"A fourth 4096-byte slot changed the bound App by {shifts['four']:+,} bytes. "
        f"A fourth 1024-byte slot changed it by {shifts['short4']:+,} bytes. "
        "Compare these deltas separately. Process readings include shared runtime costs. "
        "A fresh success while three older requests remain does not prove saturation or "
        "the identity of an internal slot.\n")
