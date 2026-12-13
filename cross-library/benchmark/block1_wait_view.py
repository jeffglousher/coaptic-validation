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


CANDIDATE="43c4b68e9c009160028fd1f708bade728dbb0709"
NEW_FINISH="a551f3d882192877455d5e1ca7b4b57aa87fe4e2125fd3d75a6610af2b815e0b"
NEW_ARCHIVE="block1-wait-candidate.json.gz"
NEW_SHA="5a96d6417c9fd776f5c1ce796ce4a7d042747e404e74d69fc0015810afc7b81e"


def validate_active(plan):
    settings=plan["reference"]["inputs"]
    built=plan["build"]
    x.equal(plan["active"],dict(settings,core=built["core"],server=dict(settings["server"],coaptic=built["binary"])),
            "substituted server or source label")


REUSE_SUITE="c827021392c79d100e4c53f0ef55b5762e8a198f"
REUSE_FINISH="83d72a5370a8b7ecd1d473986b52d3bf50d7e6ff07d99e3c773376f210c1174e"
REUSE_ARCHIVE="block1-wait-reuse.json.gz"
REUSE_SHA="df45de8ea96fff92e457527b180ab0ffc9bfd9b7e9e249b0e779d05fbea0239a"


def verify(doc,control,candidate=False,reuse=False):
    suite,finish,path_name,packed=(CANDIDATE,NEW_FINISH,NEW_ARCHIVE,NEW_SHA) if candidate else (SUITE,FINISH,ARCHIVE,SHA)
    if reuse:
        suite,finish,path_name,packed=REUSE_SUITE,REUSE_FINISH,REUSE_ARCHIVE,REUSE_SHA
    plan,windows,end=doc["plan"],doc["windows"],doc["finish"]
    require(digest(end)==finish and digest(plan)==end["plan"] and
            [digest(row,True) for row in windows]==end["hashes"],"readiness receipt")
    require(plan["suite"]==suite and plan["policy"]==collect.POLICY and plan["pilot"] is False
            and plan["order"]==collect.order() and len(windows)==64,"changed readiness plan")
    require(len({(a,b) for (r,a),(s,b) in zip(plan["order"],plan["order"][1:]) if r==s})==56,
            "rotation adjacency")
    ref=plan["reference"]
    x.equal(ref,slots.pair.retry.header(suite,False),"changed peer controls")
    for path,sha in plan["source"].items():
        source=Path(__file__).with_name(path)
        if not reuse and path=="block1_wait.py":
            source=x.BASE/("block1-wait-43c4b68.py.txt" if candidate else "block1-46722ef.py.txt")
        if path=="block1_paired.py":
            source=x.BASE/("block1-paired-25e0f37.py.txt" if reuse else "block1-paired-dbdb6f9.py.txt")
        if not reuse and path=="block1_refusal.py":
            source=x.BASE/"block1-refusal-451e3be.py.txt"
        require(x.c.observe.digest(source)==sha,"changed collector")
    built=plan["build"]
    if reuse:
        import block1_return_view as recovery
        recovery.verify_builds(dict(builds=dict(old=control,new=built)),control,reuse=True)
    elif candidate:
        import block1_return_view as recovery
        recovery.verify_builds(dict(builds=dict(old=control,new=built)),control)
        require(built["compiler_driver"]==x.c.observe.digest(x.BASE/"block1-refusal-build-9753e19.py.txt") and
                control["source"]==x.c.observe.digest(collect.build.SOURCE),"wrong rebuilt fixture")
    else:
        require(digest(built)==collect.BUILD and digest(control)==built["control"]==collect.slots.BUILD
                and built["core"]==control["core"] and built["units"]["coaptic"]["files"]==control["units"]["coaptic"]["files"]
                and built["sizes"]==dict(control["sizes"],ready=control["sizes"]["two"])
                and not built["units"][collect.build.NAME]["fresh"] and built["source"]==x.c.observe.digest(collect.build.SOURCE)
                and built["compiler_driver"]==x.c.observe.digest(Path(compiler.__file__)),
                "Coaptic or capacity changed")
    validate_active(plan)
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
    return dict(name="recovered" if reuse else "candidate" if candidate else "polling",
                core=built["core"],suite=suite,
                evidence=path_name,sha256=packed,finish=finish,
                policy=plan["policy"],servers=plan["active"]["server"],rows=rows,contrast=direction(rows),
                summary=[slots.aggregate(arm,rows,built,rounds=8,labels=LABELS) for arm in collect.ARMS])


def read(path,expected):
    require(path.stat().st_size<2*1024**2 and sha256(path.read_bytes()).hexdigest()==expected,"wrong wire archive")
    with gzip.open(path,"rb") as stream:
        raw=stream.read(5*1024**2+1)
    require(len(raw)<=5*1024**2,"wrong capture size")
    return json.loads(raw)


def load(root):
    control=json.loads((root/"block1-current.json").read_bytes())["plan"]["build"]
    return verify(read(root/ARCHIVE,SHA),control)


def latest(root):
    previous=read(root/ARCHIVE,SHA)
    new=read(root/NEW_ARCHIVE,NEW_SHA)
    for key in ("order","policy","reference"):
        if key=="reference":
            # The enclosing validation revision changes. All underlying
            # endpoint identities, options and host inputs stay the same.
            x.equal(previous["plan"][key]["inputs"],new["plan"][key]["inputs"],"peer controls drift")
        else:
            x.equal(previous["plan"][key],new["plan"][key],"different timing plan")
    return verify(new,previous["plan"]["build"],candidate=True)


def recovered(root):
    import block1_return_view as recovery
    prior=read(root/NEW_ARCHIVE,NEW_SHA)
    current=read(root/REUSE_ARCHIVE,REUSE_SHA)
    control=read(root/recovery.REUSE_FILE,recovery.REUSE_SHA)
    plan=current["plan"]
    for k in ("order","policy"):
        x.equal(prior["plan"][k],plan[k],"different timing plan")
    for ref in (prior,control):
        x.equal(plan["reference"]["inputs"],ref["plan"]["reference"]["inputs"],"peer drift")
    builds=control["plan"]["builds"]
    x.equal(plan["build"],builds["new"],"recovery and timing images differ")
    return verify(current,builds["old"],reuse=True)


def lines(run):
    c=run["contrast"]
    title="Candidate timing repeat" if run["name"]=="candidate" else "Fixed-capacity timing control"
    if run["name"]=="recovered":
        title="Recovery build timing repeat"
    parts=["## "+title,"",c["text"],"",
           ("Validation 7a02baf built Coaptic 472b188 for collection at c827021. " if run["name"]=="recovered"
            else "Validation 9753e19 built Coaptic 61683af for collection at 43c4b68. " if run["name"]=="candidate"
            else "Validation b565bb6 built Coaptic 801e306 for collection at 46722ef. ")+
           "Within this campaign all four Coaptic arms use one two-slot executable and the same schedule. "
           "The paired result describes the wait policy within that executable only. "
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
