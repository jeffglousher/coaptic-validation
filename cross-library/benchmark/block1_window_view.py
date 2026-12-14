"""Compare every trial against the archived receipt build and matched upstream controls."""
from datetime import datetime
from pathlib import Path

import block1_window as study
from block1_window import anchor, q, require, x
from block1_q_view import base, digest, phase

FILE = "block1-window.json.gz"
PACKED = "0dd245f0dd774b277a95763acb72f0de1c0e53ffd846f8a9cd7a80367985c724"
END = "2760af8d5f228d86274deb9719ec2e3573c1fc71d204f83f4086e57b96ddddb7"
BUILD = "7d0aecfcaacb4dcc2f7a9788217c3ea53480036d36d8fc437006f87b028c7890"
SUITE = "b1b9b9f94de4941b90899dd8c57aa1737c17d8e1"
CORE = "18909fa73a92b9ee328a08359ddd6bb5708e8f4f"


def verify_build(build, old):
    require(build["original"]==anchor.BUILD and build["previous"]==anchor.PACKED
            and build["core"]==CORE and build["suite"]==SUITE
            and sorted(build["changed"])==study.CHANGES
            and build["driver_window"]==x.c.observe.digest(Path(study.__file__))
            and build["builder"]==old["builder"] and build["changed"]["src/storage/block.rs"]
            !=old["changed"]["src/storage/block.rs"],"unmatched source")
    for key in ("lock","args","rust","cargo","source","jobs","incremental","modes"):
        x.equal(build[key],old[key],"changed release input "+key)
    for name in ("coaptic",q.build.NAME):
        new,previous = build["units"][name],old["units"][name]
        require(new["fresh"] is False and new["files"]!=previous["files"]
                and new["profile"]==previous["profile"] and new["features"]==previous["features"],
                "stale unit or different build")
    require(build["binary"]==build["units"][q.build.NAME]["files"][0]
            and digest(build)==BUILD,"different build receipt")


def compare(rows,previous,results,prior,sizes):
    count = total = 0
    for r,old,now,then,(arm,_) in zip(rows,previous,results,prior["rows"],q.order(),strict=True):
        now.update(arm=arm,three=q.ref.grade(now))
        service = anchor.matches(now,{k:v for k,v in then.items() if k!="matched"})
        n = anchor.identical_exchanges(r["events"],old["events"])
        total += len(r["events"])
        count += n
        now.update(matched=service,identical=n,wire_match=n==len(old["events"])==len(r["events"]))
    saved = {k:prior["sizes"][k]-sizes[k] for k in q.build.MODES}
    target = {k:8*(rx+1) for k,(rx,_) in q.build.MODES.items()}
    ok = (all(r["matched"] and r["wire_match"] for r in results)
          and all(saved[k]>=target[k] for k in target))
    return dict(rows=results,identical=count,exchanges=total,saved=saved,required=target,
                status="PASS" if ok else "FAIL")


def verify(record,previous,prior,control):
    plan,finish,rows = record["plan"],record["finish"],record["windows"]
    old = previous["plan"]
    build = plan["build"]
    verify_build(build,old["build"])
    expected = dict(old,build=build,policy=study.POLICY,started=plan["started"],
                    reference=dict(old["reference"],suite=SUITE))
    x.equal(plan,expected,"changed offer or controls")
    require(len(rows)==14 and digest(finish)==END and digest(plan)==finish["plan"]
            and [digest(r,True) for r in rows]==finish["hashes"]
            and datetime.fromisoformat(previous["finish"]["finished"])<datetime.fromisoformat(plan["started"]),
            "incomplete or misplaced window run")
    original = control["active"]
    active = dict(original,server=dict(original["server"],coaptic=build["binary"]))
    results,elapsed = base.trials(record,active,q.build.MODES)
    verdict = compare(rows,previous["windows"],results,prior,build["sizes"])
    return dict(**verdict,core=CORE,suite=SUITE,span_s=elapsed,policy=study.POLICY,
                modes=q.build.MODES,versions=prior["versions"],evidence=FILE,
                sizes=build["sizes"],before=prior["sizes"])


def load(root):
    previous = phase.read(root/anchor.FILE,anchor.PACKED)
    depth = phase.read(root/q.ref.FILE,q.ref.PACKED)
    control = phase.read(root/phase.REUSE_ARCHIVE,phase.REUSE_SHA)["plan"]
    prior = anchor.verify(previous,depth,control)
    return verify(phase.read(root/FILE,PACKED),previous,prior,control)


def markdown(data):
    lines = ["## Window-relative Q-Block metadata on the classic Block1 workload","",
             f"Validation {SUITE}. Coaptic {CORE} against {anchor.CORE}. "
             f"[Current build and trials]({FILE}) · [earlier build and trials]({anchor.FILE}).","",
             data["policy"]["acceptance"],"",
             f"Storage regression target **{data['status']}**. "
             f"{sum(r['matched'] for r in data['rows'])} of 14 service results matched. "
             f"{data['identical']} of {data['exchanges']} request and response pairs matched. "
             "The bound App includes one transmit slot and all receive slots. "
             "The change in transfer size is included in this total.","",
             "| Receive slots | Earlier App B | Current App B | Saved B | Minimum B |",
             "|---|---:|---:|---:|---:|"]
    for k,(count,capacity) in data["modes"].items():
        lines.append(f"| {count} × {capacity} | {data['before'][k]} | {data['sizes'][k]} | "
                     f"{data['saved'][k]} | {data['required'][k]} |")
    return "\n".join(lines)+"\n\n"+q.ref.table(data)
