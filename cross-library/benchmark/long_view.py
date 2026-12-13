"""Pinned sustained server experiment, independent of the original short windows."""
from hashlib import sha256
import gzip
import json

import check_long_blocks as check
from replay import require

SUITE = "ebdf7dd2f913d73da499d6b561018b3a492b2bd1"
PIN = "ece603db0844468e69065df8e00ab55c8b13877d32d871137afdd4a0994ddf09"
FOLDER = "long-blocks"


def timeline(blob):
    digest=sha256()
    pos=count=0
    while pos<len(blob):
        header=check.run.HEADER
        _,_,_,size=header.unpack_from(blob,pos)
        if count>=check.run.WARM*32:
            digest.update(blob[pos:pos+header.size-2])
        count+=1
        pos+=header.size+size
    return digest.digest()


def supplemental_checks(root,windows):
    # The same recorder runs throughout. Across windows its counters can
    # only increase. Look for copied timestamps even with distinct ACKs.
    previous=None
    seen=set()
    for w in windows:
        stem=root/f"{w['index']:02}"
        if w["status"]!="COMPLETE":
            continue
        d=json.loads(stem.with_suffix(".json").read_bytes())
        if previous:
            require(all(d["idle_start"]["driver"][i]>=previous[i] for i in (0,1,3)),
                    "driver process discontinuity")
        previous=d["after"]["driver"]
        with gzip.open(stem.with_suffix(".bin.gz")) as stream:
            data=stream.read(6*1024**2+1)
        require(len(data)<=6*1024**2,"unbounded trace")
        key=timeline(data)
        require(key not in seen,"shared timestamps across windows")
        seen.add(key)


def load(root,base):
    directory=root/FOLDER
    doc=check.replay(directory,base,SUITE,PIN)
    supplemental_checks(directory,doc["windows"])
    from server_workloads import label
    for row in doc["rows"]:
        row["label"]=label(row["actor"],doc["inputs"]["versions"],doc["inputs"]["core"])
    doc["finish_sha256"]=PIN
    doc["evidence"]=FOLDER+"/finish.json"
    for w in doc["windows"]:
        stem=FOLDER+f"/{w['index']:02}"
        w.update(counters=stem+".json",trace=stem+".bin.gz")
    return doc


def markdown(doc):
    p=doc["policy"]
    inputs=doc["inputs"]
    lines=["# Sustained two-client Block2 comparison", "",
           f"Validation {inputs['suite']}, Coaptic {inputs['core']}. "
           "Repeat is the identical Coaptic executable. See the [inputs](long-blocks/plan.json) "
           "and [sealed window index](long-blocks/finish.json).", "",
           p["topology"]+" "+p["procedure"],"",p["timing"]+" "+p["expected"],"",p["limits"],"",
           "## Timing under scheduled load", "",
           "Counts sum complete windows only. Any partial prefix is listed separately. "
           "Triples show median [minimum, maximum] across windows. "
           "Scheduled time includes queueing and verification. Service starts with the first send.", "",
           "| Server | Complete / 6 | Verified | Prefix | Late | ≥200 ms | Useful/s | Scheduled p99 ms | Service p99 ms | Jitter ms |",
           "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
    def span(values,scale=1):
        if not values:
            return "—"
        m,lo,hi=values
        return f"{m/scale:.3f} [{lo/scale:.3f}, {hi/scale:.3f}]"
    for r in doc["rows"]:
        lines.append(f"| {r['label']} | {r['complete']} | {r['verified']} | {r['partial_prefix']} | "
                     f"{r['late']} | {r['stalled']} | {span(r['rate'])} | {span(r['scheduled'],1e6)} | "
                     f"{span(r['service'],1e6)} | {span(r['jitter'],1e6)} |")
    lines+=["","## Process CPU per verified download","","Predeclared requirements. "+p["budget"],"",
            "The direction refers to Coaptic server CPU relative to this row. Paired differences "
            "subtract the row from Coaptic in each round. Positive means more Coaptic CPU. "
            "Intervals are observed ranges. Cycle counts stay in cycles. "
            "A separated difference in this configuration cannot establish feature parity.", "",
            "| Server | Both ≥20 ticks | Server µs | Driver µs | Paired Δ µs | Paired Δ % | Paired Δ cycles % | Direction |",
            "|---|---:|---:|---:|---:|---:|---:|---|"]
    for r in doc["rows"]:
        lines.append(f"| {r['label']} | {r['at_floor']} | {span(r['cpu'])} | {span(r['driver'])} | "
                     f"{span(r['delta'])} | {span(r['margin'])} | {span(r['cycles'])} | {r['direction']} |")
    lines+=["","## Every scheduled window", "", "Each pair shows server / driver. "
            "Idle counts cover the recorded idle interval. End private bytes and peak process "
            "working sets include runtime overhead. Both overlap. The linked traces retain "
            "the exact ordered ACKs. "+p["wire"],"",
            "| Round | Stack | Work | s | Late | Late starts | p99 ms | Residual p99 ms | Active ticks | Idle ticks | End private KiB | Peak KiB | Schedule maintained | Evidence |",
            "|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|---|"]
    for w in doc["windows"]:
        prefix=f"| {w['round']+1} | {w['actor']} | "
        links=f"[counters]({w['counters']}) · [wire]({w['trace']}) |"
        if w["status"]!="COMPLETE":
            lines.append(prefix+f"{w['verified_prefix']} prefix | {w['error']} | "+"— | "*9+links)
            continue
        def pair(k,scale=1):
            return " / ".join(str(w[role][k]//scale) for role in ("server","driver"))
        lines.append(prefix+f"{w['verified']} | {w['active_ns']/1e9:.4f} | {w['late']} | "
                     f"{w['late_starts']} | {w['p99_ns']/1e6:.3f} | {w['residual_p99_ns']/1e6:.3f} | "
                     f"{pair('ticks')} | {pair('idle_ticks')} | {pair('private',1024)} | "
                     f"{pair('peak',1024)} | {w['maintained']} | "+links)
    return "\n".join(lines)+"\n"
