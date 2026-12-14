"""Check the two new permutations against the exact shared-port control."""
from datetime import datetime
from functools import partial
from pathlib import Path
from statistics import median

import block1_order as study
import block1_axis_view as prior
from block1_axis_view import common, h, inspect_original, require, x

SUITE = "67648e7130063b929563fe62d379698bc81b3795"
RUNS = {
    "middle-first": ("7488919227b7287e9ea4c3888876c5bfabaea86ab264fde52c3e62754ee838d9",
                     "b03141152c00b5e0bedfd15aa193403fcc04395a351f5be77706202e95e01865"),
    "first-first": ("2254922a728af292cbdcb1d5731e3f42afafaa486df370b7db88f77f62bd2115",
                    "6bca6a944340c24f0a1b47b35b1f1780921b44bb866e5c4f027722e42cbca340"),
}
POSITIONS = [[2,1,0],[1,0,2],[0,2,1]]
NOTE = ("One UDP sender, three Request-Tags and three unfinished PUTs. Only one prefix "
        "belongs to the accepted body. Each cell shows how often that PUT alone received "
        "2.04 stored and advanced the counter. Each opening and finishing pair occurs twice. "
        "Wrong lane means another final received the sole success and effect. The counter "
        "does not reveal the bytes inside the server. Reuse and atomic service are separate. "
        "Atomic service also requires M set on Continue and successful reuse. "
        "The first 30 windows also appear under Upload identity. No release credit or CPU rank.")


def verify(name, doc, anchor, positions):
    plan, end, rows = doc["plan"], doc["finish"], doc["windows"]
    require(len(rows)==30 and common.digest(end)==RUNS[name][1]
            and common.digest(plan)==end["plan"]
            and [common.digest(r,True) for r in rows]==end["hashes"], "incomplete order run")
    old = anchor["plan"]
    ref = dict(old["reference"],suite=SUITE)
    x.equal(positions,study.POSITIONS[name],"wrong completion order")
    x.equal(plan,dict(old,suite=SUITE,reference=ref,policy=study.policy(name),rotation=name,
                      earlier=prior.RUNS["shared-port"][0],started=plan["started"],
                      driver_order=x.c.observe.digest(Path(study.__file__))),"changed peer or profile")
    layout = dict(doc,plan=dict(plan,order=[item[:2] for item in plan["order"]]))
    active = dict(server=old["images"],python_image=ref["python_worker"])
    inspect = partial(inspect_original,axis="shared-port",positions=positions)
    results,span = common.trials(layout,active,("three",),inspect)
    # Probe numbers stay in chronological order. Only the three PUTs can move.
    remap = list(range(73))
    remap[49:54:2] = [49+2*POSITIONS[0].index(pos) for pos in positions]
    for current,control in zip(rows,anchor["windows"],strict=True):
        for event,src in zip(current["events"],remap,strict=True):
            x.equal(event[:3:2],control["events"][src][:3:2],"changed request or sender")
    elapsed = [r["duration_ns"] for r in results]
    return dict(suite=SUITE,core=plan["core"],policy=prior.axis.reference.display_policy(plan["policy"]),versions=ref["versions"],
                evidence="block1-"+name+".json.gz",rows=results,span_s=span,
                duration_ns=[median(elapsed),min(elapsed),max(elapsed)],rotation=name)


def outcome(row):
    if row["attributed"]:
        return "correct"
    replies,counts = row["replies"][:3],row["counts"][:7]
    if replies==["4.00"]*3 and counts==[0]*7:
        return "no effect"
    for offset in range(3):
        if (replies==["4.00"]*offset+["stored"]+["4.00"]*(2-offset)
                and counts==[0]*(4+offset)+[1]*(3-offset)):
            return "wrong lane"
    return "other mismatch"


def grid(runs):
    cells = {}
    for i,(run,order) in enumerate(zip(runs,POSITIONS,strict=True)):
        if i==0:
            require(run.get("axis")=="shared-port","wrong reference")
        else:
            require(run.get("rotation")==list(RUNS)[i-1],"wrong rotation")
        for j,(row,(arm,lanes,selected)) in enumerate(zip(run["rows"],prior.study.order(),strict=True)):
            actor = "coaptic" if arm=="three" else arm
            x.equal([row["actor"],row["index"],row["lanes"],row["selected"]],
                    [actor,j,lanes,selected],"misplaced trial")
            opened = lanes.index(selected)
            expected = order.index(opened)
            replies,counts = row["replies"],row["counts"]
            correct = (replies[:3]==["4.00"]*expected+["stored"]+["4.00"]*(2-expected)
                       and counts[:7]==[0]*(4+expected)+[1]*(3-expected))
            reused = replies[3]=="stored" and counts[6]==counts[7]==counts[8]-1
            status = "PASS" if correct and reused and row["m_clear"]==0 else "FAIL"
            x.equal([row["attributed"],row["reused"],row["status"]],[correct,reused,status],
                    "inconsistent trial result")
            key = row["actor"],opened,order.index(opened)
            cells.setdefault(key,[]).append(dict(run=i,index=row["index"],outcome=outcome(row)))
    require(len(cells)==45 and all(len(v)==2 for v in cells.values()),"incomplete rotation")
    return [dict(actor=actor,opened=opened,finished=finished,trials=cells[actor,opened,finished])
            for actor in runs[0]["versions"] for opened in range(3) for finished in range(3)]


def load(root, shared):
    original = prior.axis.reference
    anchor = h.phase.read(root/"block1-shared-port.json.gz",prior.RUNS["shared-port"][0])
    control = h.phase.read(root/original.FILE,original.PACKED)
    x.equal(shared,prior.verify("shared-port",anchor,control),"mismatched opening control")
    extra = []
    last = anchor["finish"]["finished"]
    def workers(doc):
        return {(r["binding"]["worker"],r["born_us"]) for r in doc["windows"]}
    seen = workers(anchor)
    for (name,(pin,_)),order in zip(RUNS.items(),POSITIONS[1:],strict=True):
        doc = h.phase.read(root/("block1-"+name+".json.gz"),pin)
        require(datetime.fromisoformat(last)<datetime.fromisoformat(doc["plan"]["started"])
                and seen.isdisjoint(workers(doc)),"overlap or repeated server")
        last = doc["finish"]["finished"]
        seen.update(workers(doc))
        extra.append(verify(name,doc,anchor,order))
    return dict(extra=extra,cells=grid([shared,*extra]),positions=POSITIONS,boundary=NOTE)


def markdown(data,shared):
    runs = [shared,*data["extra"]]
    lines = ["## Does the order of completion change which PUT succeeds?", "",data["boundary"], "",
             "Positions in the table start at 1. Receipt indices and lane IDs start at 0. "
             "Replies are in completion order, then reuse. Counts include all nine probes.", ""]
    for i,run in enumerate(runs):
        p = run["policy"]
        lines += [f"**{p['id']}** · validation {run['suite']} · Coaptic {run['core']} · "
                  f"[receipts]({run['evidence']}) · {run['span_s']:.3f} s including startup and quiet intervals.",
                  "",p["procedure"],""]
    lines += ["| Server | Opened | Finished | Outcome | File | Window | Open lanes | Final lanes | Expected lane | Replies | Counts | Reuse | M clear | Atomic |",
              "|---|---:|---:|---|---|---:|---|---|---:|---|---|---|---:|---|"]
    for cell in data["cells"]:
        for t in cell["trials"]:
            run = runs[t["run"]]
            r = run["rows"][t["index"]]
            final = [r["lanes"][j] for j in data["positions"][t["run"]]]
            lines.append(f"| {r['actor']} | {cell['opened']+1} | {cell['finished']+1} | {t['outcome']} | "
                         f"{run['evidence']} | {r['index']} | {r['lanes']} | {final} | {r['selected']} | "
                         f"{r['replies']} | {r['counts']} | {r['reused']} | {r['m_clear']} | {r['status']} |")
    return "\n".join(lines)+"\n"
