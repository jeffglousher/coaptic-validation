"""Read both 18909fa phases with the unchanged workload and independently sealed inputs."""
from datetime import datetime
from pathlib import Path

import block1_pace_view as history
from block1_pace_view import gate, slots, require, x
import block1_repeat as repeat
from block1_repeat import current, pace

SUITE = "94497f36144498c9281d2a7926be0061707b8568"
PILOT = "block1-repeat-pilot.json.gz"
PILOT_SHA = "28ef21beb69ba4d26bf3b12422de8c59a5d86797394bf1a5761d5ffb9a415379"
PILOT_FINISH = "f2cf6b80a315e5d8b143111e9964e34228b2915ddaf7f8fb281926c922493873"
FILE = "block1-repeat.json.gz"
SHA = "89fd9ac7aee096f565f6f0026e0c7375d8cf80a3a6ce2f1aa90e42a20fd68a7d"
FINISH = "e910e3a1cee831fc0d64dc751cdec82d8f8094228da9cf0c5c1178d55b704191"


def metadata(root):
    original = history.metadata(root)
    build = pace.phase.read(root/current.FILE,current.PACKED)["plan"]["build"]
    require(current.digest(build)==current.BUILD and build["core"]==current.CORE
            and build["sizes"]["three"]==40280,"changed window release")
    source = dict(original["source"])
    source["block1_repeat.py"] = x.c.observe.digest(Path(repeat.__file__))
    return dict(original,suite=SUITE,core=current.CORE,build=current.BUILD,
                reference=current.PACKED,policy=repeat.POLICY,source=source,
                images=dict(original["images"],coaptic=build["binary"]))


def check(pilot,full,meta):
    pilot_span = gate.verify_windows(pilot,meta,True)
    seal = slots.digest(pilot["finish"])
    span = gate.verify_windows(full,dict(meta,pilot_finish=seal),False)
    require(datetime.fromisoformat(pilot["finish"]["finished"]) <
            datetime.fromisoformat(full["plan"]["started"]),"out of order")
    continuity(pilot["windows"] + full["windows"])
    require(seal==PILOT_FINISH and slots.digest(full["finish"])==FINISH,"changed trial")
    return pilot_span,span


def continuity(rows):
    history.check_accounting(rows)
    require(len(rows)==18 and len({r["driver"] for r in rows})==1
            and len({(r["binding"]["worker"],r["born_us"]) for r in rows})==18,
            "driver or server identity changed")
    previous = 0
    for r in rows:
        require(all(type(r[k]) is int for k in ("index","round","start","ready","end","idle_ns",
                "elapsed_ns","exchanges","born_us")) and r["born_us"]>0 and previous<r["start"],
                "invalid or overlapping windows")
        previous = r["end"]
    slots.check_births([(r,dict(birth_us=r["born_us"])) for r in rows])


def partition(groups):
    late_start = late_finish = 0
    for i,(first,_,end) in enumerate(groups):
        deadline = (i+1)*pace.NS//pace.RATE
        if first>=deadline:
            late_start += 1
        elif end>=deadline:
            late_finish += 1
    return late_start,late_finish


def deadlines(result,full):
    for row,raw in zip(result["rows"],full["windows"],strict=True):
        first,after = partition(raw["groups"])
        require(row["misses"]==first+after,"unexplained miss")
        row.update(late_start=first,late_finish=after)
    for summary in result["overview"]:
        trials = [r for r in result["rows"] if r["actor"]==summary["actor"]]
        first = sum(r["late_start"] for r in trials)
        after = sum(r["late_finish"] for r in trials)
        require(len(trials)==8 and first+after==summary["misses"],"unexplained deadline total")
        summary.update(late_start=first,late_finish=after,deadline="FAIL" if first+after else "PASS")


def differences(rows):
    """Keep primary and repeat timing deltas on the same scale as the repeat gaps."""
    indexed = {(r["round"],r["arm"]):r for r in rows}
    require(len(indexed)==len(rows)==16,"missing round")
    pairs = []
    for turn in range(4):
        ordered = [indexed[turn,arm] for arm in pace.ARMS]
        a,b,ar,br = [r["p99"] for r in ordered]
        pairs.append(dict(round=turn,windows=[r["index"] for r in ordered],primary=a-b,
                          repeat=ar-br,coaptic=abs(a-ar),libcoap=abs(b-br)))
    return pairs


def load(root):
    pilot = pace.phase.read(root/PILOT,PILOT_SHA)
    full = pace.phase.read(root/FILE,SHA)
    meta = metadata(root)
    pilot_span,span = check(pilot,full,meta)
    result = history.report(pilot,full,meta,pilot_span,span,SUITE,PILOT,FILE)
    result["sensitivity_policy"] = result["sensitivity_policy"].replace(
        "Retrospective control","Same-image control")
    result["timing"] = differences(result["rows"])
    deadlines(result,full)
    return result


def markdown(data):
    lines = ["## Current Block1 timing against stock C","",
             "Full windows only. The timing target requires both uploads and the counter "
             "check before the next scheduled release in every group. A late group stays "
             "late even if it clears the secondary 125 ms threshold. A start is late here only "
             "if the first send timestamp is already at or past the next release. All other "
             "misses include work by both processes and scheduling. Group zero includes the "
             "initial counter read. This split does not establish cause.","",
             "| Server | Timing target | Late groups | Already late at first send | Late afterward | Verified uploads |",
             "|---|---|---:|---:|---:|---:|"]
    for r in data["overview"]:
        lines.append(f"| {r['actor']} | {r['deadline']} | {r['misses']} / {r['groups']} | "
                     f"{r['late_start']} | {r['late_finish']} | {r['uploads']} |")
    lines += ["","Scheduled p99 in milliseconds. Signed columns subtract libcoap from Coaptic. "
              "Gaps are absolute differences between runs of the same binary. Window numbers "
              "identify Coaptic, libcoap and their respective repeats.","",
              "| Round | Primary | Repeat | Coaptic gap | libcoap gap | Windows |",
              "|---|---:|---:|---:|---:|---|"]
    for r in data["timing"]:
        values = " | ".join(f"{r[k]/1e6:.4f}" for k in ("primary","repeat","coaptic","libcoap"))
        lines.append(f"| {r['round']} | {values} | {', '.join(map(str,r['windows']))} |")
    return "\n".join(lines+["","",history.markdown(data,title="## Windows and CPU at 18909fa")])
