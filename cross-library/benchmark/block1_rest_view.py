"""Recheck private memory observations, exact original traffic and post-idle use."""
from datetime import datetime, timezone
from pathlib import Path

import block1_rest as study
from block1_rest import f, control, require, x, NS
from block1_field_view import slots

SUITE = "751cd811c7b03a88014d6986fae11eef9f449030"
FILE = "block1-rest.json.gz"
SHA = "23ee75131b8e5da74f6710bc7981aff7bf72d701f1b6e9e73a4d609bd42de4d3"
SOURCE = "a70ea9d758765348b99444ae61c57ab9235737c907412d993ae6a528266cca02"


def verify(doc,meta):
    row = doc["trial"]
    require(doc["suite"]==SUITE and doc["source"]==x.c.observe.digest(Path(study.__file__))
            and doc["control"]==control.SHA,"changed inputs")
    x.equal(doc["policy"],study.POLICY,"changed conditions")
    require(row["actor"]==study.NAME and row["label"]=="observation" and row["complete"] is True
            and "error" not in row and "failure" not in row and row["index"]==row["round"]==0,
            "incomplete or changed worker")
    control.identity(row,meta,set())
    control.timings(row)
    control.check_accounting([row])
    require(len(row["groups"])==f.N and row["exchanges"]==17409 and
            row["transcript"]==f.EXPECTED[study.NAME],"unexpected workload")
    start,end = (datetime.fromisoformat(doc[k]) for k in ("started","finished"))
    anchor = row["observe"]
    require(start.tzinfo==end.tzinfo==timezone.utc and
            0<=(end-start).total_seconds()-(row["end"]-row["start"])/NS<1
            and row["start"] <= row["ready"] < anchor and row["end"]-row["start"]<=study.POLICY["phase_ns"]
            and anchor-row["ready"]>=row["idle_ns"]+row["elapsed_ns"]+f.POLICY["quiet_ns"]
            and start.timestamp()*1e6-20000<=row["born_us"]<=start.timestamp()*1e6+
                (row["ready"]-row["start"])/1000+20000,"changed observation clock")
    samples = row["samples"]
    require(len(samples)==len(study.SECONDS)+1,"incomplete samples")
    previous = anchor
    prior = row["after"]["server"]
    for r,label in zip(samples,[*study.SECONDS,"reused"],strict=True):
        if label!="reused":
            require(anchor+label*NS<=r["start"]<=r["finish"]<=anchor+label*NS+
                    study.POLICY["tolerance_ns"],"wrong sample time")
        v = r["values"]
        require(r["label"]==label and r["ports"]==row["owned"]["server"]
                and previous<r["start"]<=r["finish"]<row["end"] and
                len(v)==4 and all(slots.integer(n) for n in v) and v[2]>0 and
                all(v[n]>=prior[n] for n in (0,1,3)),"worker or counter drift")
        prior,previous = v,r["finish"]
    probe = row["probe"]
    require(len(probe)==34,"missing reuse exchanges")
    i,last = 0,samples[-2]["finish"]
    for g,step,lanes in f.schedule():
        if g<0:
            continue
        if g>0:
            break
        batch = probe[i:i+len(lanes)]
        first = batch[0]["start"]
        require(last<first and batch[-1]["start"]<batch[0]["finish"],"wrong request order")
        require([event["start"] for event in batch]==sorted({event["start"] for event in batch}),
                "out of order sends")
        for lane,event in zip(lanes,batch,strict=True):
            tx,rx = f.expected(study.NAME,f.N,step,lane)
            require(event["lane"]==lane and event["port"]==row["port"] and
                    event["local"]==row["ports"][lane] and event["request"]==tx.hex()
                    and event["reply"]==rx.hex() and first<=event["start"]<event["finish"]
                    and last<event["finish"]<=first+f.LIMIT,"different reuse exchange")
            last = event["finish"]
        i += len(lanes)
    require(i==34 and samples[-1]["start"]>=last+f.POLICY["quiet_ns"],"incomplete quiet check")
    require(slots.digest(doc)==SOURCE,"unsealed observation")


def describe(doc):
    row = doc["trial"]
    baseline = row["before"]["server"][2]
    active = row["after"]["server"][2]
    idle = row["samples"][-2]["values"][2]
    require(active>baseline,"no active increase in this record")
    series = []
    for label,key in (("Before","before"),("After uploads","after")):
        series.append(dict(label=label,private=row[key]["server"][2],elapsed=None,
                           path=FILE+"#/trial/"+key+"/server"))
    for i,r in enumerate(row["samples"]):
        label = "After reuse" if r["label"]=="reused" else str(r["label"])+" s"
        series.append(dict(label=label,private=r["values"][2],elapsed=r["start"]-row["observe"],
                           path=FILE+f"#/trial/samples/{i}"))
    for r in series:
        r["change"] = r["private"]-baseline
    return dict(policy=study.POLICY,suite=SUITE,evidence=FILE,sha256=SHA,started=doc["started"],
                finished=doc["finished"],series=series,reuse="PASS",misses=sum(control.partition(row["groups"])),
                groups=len(row["groups"]),initial_effects=1024,
                final_effects=1026,remaining_pct=100*(idle-baseline)/(active-baseline))


def load(root):
    doc = control.current.phase.read(root/FILE,SHA)
    verify(doc,control.metadata(root))
    return describe(doc)


def markdown(data):
    p = data["policy"]
    lines = ["## Private memory after a quiet interval","",
             f"{p['id']} at validation {data['suite']}. {p['question']}","",
             p["procedure"],"",p["threshold"],"",
             "| Sample | From quiet start, s | Private KiB | Change from before, KiB |",
             "|---|---:|---:|---:|"]
    for r in data["series"]:
        elapsed = "—" if r["elapsed"] is None else f"{r['elapsed']/NS:.4f}"
        lines.append(f"| [{r['label']}]({r['path']}) | {elapsed} | {r['private']/1024:,.0f} | "
                     f"{r['change']/1024:+,.0f} |")
    lines += ["",f"At 260 s the net increase was {data['remaining_pct']:.2f}% of the active "
              f"increase. The initial window missed {data['misses']} of {data['groups']} pair "
              f"deadlines. Reuse **{data['reuse']}**. The counters moved from "
              f"{data['initial_effects']} to {data['final_effects']} during the fresh pair. "
              "This observation does not change the timed service result.","",p["limits"],""]
    return "\n".join(lines)
