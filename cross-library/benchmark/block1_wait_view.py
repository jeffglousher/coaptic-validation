"""Matched, per-round test of socket readiness at fixed Block1 upload capacity."""
from datetime import datetime
from hashlib import sha256
from pathlib import Path
import gzip
import json
from statistics import median

import block1_wait as collect
import block1_wait_build as compiler
import block1_slot_view as slots
from block1_slot_view import require, digest, check_births, x, NS

SUITE="46722eff5497862b78560ce325ab55232e9839ce"
FINISH="6d4624339f986b38bb226d6948a38b0ac916e55dc25d88a81dacd34ea9fe29a8"
ARCHIVE="block1-wait.json.gz"
SHA="2aee0d13eff2851d21b815118e19743431e106848ab4772cb4304d3f5e9375e5"
LABELS={"coaptic":"Coaptic ready","sleep":"Coaptic sleep",
        "repeat":"Coaptic ready repeat","sleep-repeat":"Coaptic sleep repeat"}


def direction(rows):
    indexed={(row["actor"],row["round"]):row for row in rows if row["actor"] in LABELS}
    require(len(indexed)==32 and sum(r["actor"] in LABELS for r in rows)==32,"paired population")
    eligible=True
    pairs=[]
    for turn in range(8):
        times={}
        for key in LABELS:
            row=indexed[key,turn]
            eligible &= (row["status"]=="PASS" and row["m_clear"]==0 and row["requests"]==309
                         and row["confirmed"]==row["atomic"]==18 and row["missed"]==0 and not row["refusals"]
                         and len(row["delays"])==10 and all(0<t<slots.STEP for t in row["delays"]))
            times[key]=max(row["delays"])
        a,b=times["coaptic"],times["sleep"]
        pairs.append(dict(round=turn,ns=times,difference_ns=a-b,pct=100*(a-b)/b,
                          control_ns=max(abs(times["repeat"]-a),abs(times["sleep-repeat"]-b))))
    floor=max(r["control_ns"] for r in pairs)
    effects=[r["difference_ns"] for r in pairs]
    resolved=eligible and (min(effects)>floor or max(effects)<-floor)
    outcome=("lower" if effects[0]<0 else "higher") if resolved else "unresolved"
    pct=[r["pct"] for r in pairs]
    return dict(pairs=pairs,eligible=eligible,control_ns=floor,median_ns=median(effects),median_pct=median(pct),
                range_pct=[min(pct),max(pct)],outcome=outcome,
                text=f"Readiness vs 1 ms sleep at two slots. Worst group time per window was {outcome}. "
                     f"Paired median change {median(pct):+.2f}% ({min(pct):+.2f}% to {max(pct):+.2f}%). "
                     f"Maximum identical-mode difference {floor/1e6:.3f} ms. No CPU rank.")


def validate_mode(row):
    mode=collect.MODES.get(row["actor"])
    if mode:
        require(row.get("mode")==mode and row.get("observed_worker")==row["binding"]["worker"],
                "wrong observed mode")
    else:
        require("mode" not in row and "observed_worker" not in row,"unexpected mode")


def verify(doc,control):
    plan,windows,end=doc["plan"],doc["windows"],doc["finish"]
    require(digest(end)==FINISH and digest(plan)==end["plan"] and
            [digest(row,True) for row in windows]==end["hashes"],"readiness receipt")
    require(plan["suite"]==SUITE and plan["policy"]==collect.POLICY and plan["pilot"] is False
            and plan["order"]==collect.order() and len(windows)==64,"changed readiness plan")
    require(len({(a,b) for (r,a),(s,b) in zip(plan["order"],plan["order"][1:]) if r==s})==56,
            "rotation adjacency")
    ref=plan["reference"]
    x.equal(ref,slots.pair.retry.header(SUITE,False),"changed peer controls")
    for path,sha in plan["source"].items():
        source=x.BASE/"block1-46722ef.py.txt" if path=="block1_wait.py" else Path(__file__).with_name(path)
        require(x.c.observe.digest(source)==sha,"changed collector")
    built=plan["build"]
    require(digest(built)==collect.BUILD and digest(control)==built["control"]==collect.slots.BUILD
            and built["core"]==control["core"] and built["units"]["coaptic"]["files"]==control["units"]["coaptic"]["files"]
            and built["sizes"]==dict(control["sizes"],ready=control["sizes"]["two"])
            and not built["units"][collect.build.NAME]["fresh"] and built["source"]==x.c.observe.digest(collect.build.SOURCE)
            and built["compiler_driver"]==x.c.observe.digest(Path(compiler.__file__)),
            "Coaptic or capacity changed")
    settings=ref["inputs"]
    require(plan["active"]==dict(settings,core=built["core"],server=dict(settings["server"],coaptic=built["binary"])),
            "substituted server")
    rows=[]
    seen=set()
    births=[]
    last=0
    for i,(row,(turn,arm)) in enumerate(zip(windows,plan["order"],strict=True)):
        ident=(row["binding"]["worker"],row["born_us"])
        require([row["index"],row["round"],row["actor"]]==[i,turn,arm] and last<row["start"] and
                row["driver"]==windows[0]["driver"] and ident not in seen,"reused window or worker")
        seen.add(ident)
        validate_mode(row)
        data=slots.window(row,"coaptic" if arm in LABELS else arm,plan["active"])
        rows.append(dict(data,actor=arm))
        births.append((dict(start=row["start"],ready=row["end"]-row["elapsed_ns"]-row["idle_ns"]),
                       dict(birth_us=row["born_us"])))
        last=row["end"]
    check_births(births)
    span=datetime.fromisoformat(end["finished"])-datetime.fromisoformat(plan["started"])
    require(0<=span.total_seconds()-(last-windows[0]["start"])/NS<30,"collection duration")
    return dict(name="polling",core=built["core"],suite=SUITE,evidence=ARCHIVE,sha256=SHA,finish=FINISH,
                policy=plan["policy"],servers=plan["active"]["server"],rows=rows,contrast=direction(rows),
                summary=[slots.aggregate(arm,rows,built,rounds=8,labels=LABELS) for arm in collect.ARMS])


def load(root):
    path=root/ARCHIVE
    require(path.stat().st_size<2*1024**2 and sha256(path.read_bytes()).hexdigest()==SHA,"wrong wire archive")
    with gzip.open(path,"rb") as stream:
        raw=stream.read(5*1024**2+1)
    require(len(raw)<=5*1024**2,"wrong capture size")
    control=json.loads((root/"block1-current.json").read_bytes())["plan"]["build"]
    return verify(json.loads(raw),control)


def lines(run):
    c=run["contrast"]
    parts=["## Fixed-capacity timing control","",c["text"],"",
           "The two-slot implementation, request schedule, compiler and Coaptic artifacts match. "
           "Readiness uses the Coaptic UDP wait helper. Linux and devices are outside this comparison. "
           "Each arm has eight windows. Compare the maximum delay over ten scheduled groups per window. "
           "The repeat bound is the largest absolute difference from an identical-mode control in either mode. "
           "A direction requires all eight signed differences to clear this bound on the same side of zero. "
           "All four Coaptic arms must complete every upload with correct signaling and no deadline miss.","",
           "| Round | Ready ms | Sleep ms | Ready repeat ms | Sleep repeat ms | Change ms | Change % | Repeat spread ms |",
           "|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for p in c["pairs"]:
        t=p["ns"]
        parts.append(f"| {p['round']} | {t['coaptic']/1e6:.3f} | {t['sleep']/1e6:.3f} | "
                     f"{t['repeat']/1e6:.3f} | {t['sleep-repeat']/1e6:.3f} | "
                     f"{p['difference_ns']/1e6:+.3f} | {p['pct']:+.2f} | {p['control_ns']/1e6:.3f} |")
    return parts+[""]
