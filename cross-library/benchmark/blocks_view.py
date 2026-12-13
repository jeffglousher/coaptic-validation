"""Verify the current campaign against its own plan and sealed inputs."""
from datetime import datetime,timezone
from hashlib import sha256
import gzip
import json
from pathlib import Path

import blocks_current as current
from blocks_current import build,run,check,require
import long_view
import server_workloads

FOLDER="blocks-current"
SUITE="143dc56b5b249ff0a441587b4e9943bd3c14fa9e"
PIN="acb3615215459681fa5f6a4ea9f32ae18d15d11c0f235912ca46e65505becd10"


def normalized(value):
    return json.dumps(value,allow_nan=False,sort_keys=True,separators=(",",":"))


def verify_build(doc,base):
    old=base["udp_features"]
    require(doc["suite"]=="f3ae173b4e534105c48f474c6e510a3e27dd0097"
            and doc["core"]==build.CORE and doc["checkout"]==build.CHECKOUT and doc["args"]==build.ARGS
            and doc["jobs"]==2 and doc["incremental"] is False
            and doc["source"]==run.observe_peer.digest(Path(build.__file__))
            and doc["fixture"]==run.observe_peer.digest(run.b.PEERS/"coaptic-udp/src/main.rs")
            and all(doc[k]==old[k] for k in ("rust","cargo","lock","graph")),
            "wrong candidate build profile")
    for name,features in (("coaptic",["oscore","std"]),("coaptic-udp",[])):
        unit=doc["build"][name]
        require(unit["profile"]==old["build"][name]["profile"] and unit["features"]==features
                and unit["fresh"] is False and unit["package"]==old["build"][name]["package"],
                "wrong release artifacts")
    require(doc["build"]["coaptic-udp"]["sha256"]==current.RUST,"wrong candidate executable")


def compare(windows):
    rows=check.compare(windows)
    for r in rows:
        cycles=r["cycles"]
        sign=r["direction"]
        if sign in ("lower","higher"):
            agree=(cycles and (cycles[2]<0 if sign=="lower" else cycles[1]>0))
            if not agree:
                r["direction"]="unresolved"
        if sign=="control":
            r["reason"]="Same program or repeat control."
            continue
        cohort=[w for w in windows if w["actor"] in {"coaptic","repeat",r["actor"]}]
        reasons=[]
        if any(w["status"]!="COMPLETE" for w in cohort):
            reasons.append("interrupted window")
        complete=[w for w in cohort if w["status"]=="COMPLETE"]
        if any(not w["at_floor"] for w in complete):
            reasons.append("CPU clock floor")
        if any(not w["maintained"] for w in complete):
            reasons.append("offered schedule")
        if not reasons and sign=="unresolved":
            reasons.append("direction or repeat variation")
        if sign!=r["direction"]:
            reasons.append("cycle sign")
        require((r["direction"]=="unresolved")==bool(reasons),"misstated comparison direction")
        r["reason"]=", ".join(reasons) if reasons else "All six paired rounds cleared the diagnostic guards."
    return rows



def partial(row,raw,cpus):
    """Check the evidence available before a timed interruption.

    A timeout has no final process snapshot. Retain the wire observations
    without inferring CPU, the exact timeout instant or which endpoint stalled.
    """
    require(row.get("complete") is False and row.get("error") in
            ("ValueError service timeout","ValueError overrun") and
            not any(k in row for k in ("owner_after","driver_after","after","elapsed_ns")),
            "unsupported interrupted phase")
    sockets=row.get("ports",[])
    ports=[row.get("server_port"),*sockets]
    owners=row.get("owner_before",[])+row.get("driver_before",[])
    require(len(ports)==len(set(ports))==3 and all(type(x) is int and 0<x<65536 for x in ports+owners)
            and row.get("owner_before")==ports[:1] and row.get("driver_before")==sorted(sockets),
            "prefix socket ownership")
    require(type(row.get("idle_ns")) is type(row.get("warm_ns")) is int
            and run.CLOCK<=row["idle_ns"]<=run.CLOCK+100_000_000
            and 0<row["warm_ns"]<=run.WARM*run.DEADLINE,
            "invalid prefix setup")
    require(type(cpus) is int and 0<cpus<=1024,"bad host")
    for role in ("driver","server"):
        limit=cpus if role=="server" and row["actor"] in ("go-coap","coap-rs","aiocoap") else 1
        last=None
        for phase in ("idle_start","idle_end","before"):
            snap=row.get(phase,{}).get(role,[])
            require(len(snap)==4 and type(snap[0]) in (int,float) and snap[0]>=0
                    and (snap[0]*64.0).is_integer()
                    and all(type(n) is int and 0<n<2**64 for n in snap[1:])
                    and all(n%4096==0 for n in snap[2:])
                    and (not last or all(snap[i]>=last[i] for i in (0,1,3))),
                    "bad prefix counters")
            if last:
                # Same two-tick idle allowance and adjacent sample allowance
                # as the complete-window counter bounds.
                ns=(row["idle_ns"]+2*check.TICK if phase=="idle_end"
                    else row["warm_ns"]+50_000_000)
                require((snap[0]-last[0])*run.CLOCK<=limit*ns
                        and snap[1]-last[1]<=limit*ns*10,"implausible prefix CPU")
            last=snap
    samples=check.scan(raw,run.N,False,row["warm_ns"])
    pos=n=end=0
    while pos<len(raw):
        _,sent,end,size=run.HEADER.unpack_from(raw,pos)
        if n%32==0:
            first=sent
        elif n%32==1:
            first=min(first,sent)
        pos+=run.HEADER.size+size
        n+=1
        if n==run.WARM*32:
            require(end<=row["warm_ns"],"prefix warmups exceed warm interval")
    require(samples and len(samples)<2*run.N and n%2==0
            and (row["error"]=="ValueError service timeout" or n%32==0),
            "unexpected prefix boundary")
    # After each completed pair the driver checks the group deadline.
    # The later overrun check itself can run after that deadline, so a
    # short measured span alone cannot disprove a reported overrun.
    if row["error"]=="ValueError service timeout":
        require(end-first<=run.DEADLINE,"overrun precedes reported timeout")
    late=sum(e-t>=run.STEP for t,_,e in samples)
    stalled=sum(e-t>=run.DEADLINE for t,_,e in samples)
    return dict(verified_prefix=len(samples),prefix_late=late,prefix_stalled=stalled,
                observed_ns=end)


def account(folder,windows,pin,rows):
    final=check.read_small(folder/"finish.json",pin)
    plan=check.read_small(folder/"plan.json",final["plan"])
    previous=None
    active=0
    ports=set()
    stamps=set()
    for w in windows:
        i=w["index"]
        row=check.read_small(folder/f"{i:02}.json",final["digests"][i])
        require((row["actor"],row["round"],row["index"],row["complete"])==
                (w["actor"],w["round"],i,w["status"]=="COMPLETE"),"wrong window")
        with gzip.open(folder/f"{i:02}.bin.gz","rb") as stream:
            raw=stream.read(6*1024**2+1)
        require(len(raw)<=6*1024**2,"oversize trace")
        stamp=long_view.timeline(raw)
        require(stamp not in stamps,"reused timed events")
        stamps.add(stamp)
        if row["complete"]:
            active+=row["elapsed_ns"]+120_000_000  # trailing quiet interval
        else:
            counts=partial(row,raw,plan["inputs"]["cpus"])
            require(counts["verified_prefix"]==w["verified_prefix"],"changed prefix")
            w.update(counts)
            active+=w["observed_ns"]
        active+=row["idle_ns"]+row["warm_ns"]
        for port in row["ports"]:
            pair=(row["server_port"],port)
            require(pair not in ports,"reused UDP association")
            ports.add(pair)
        if previous:
            require(all(row["idle_start"]["driver"][k]>=previous[k] for k in (0,1,3)),
                    "driver discontinuity")
        previous=row.get("after",row["before"])["driver"]
    start,end=(datetime.fromisoformat(t) for t in (plan["started"],final["finished"]))
    require(start.tzinfo==end.tzinfo==timezone.utc and active<=(end-start).total_seconds()*run.CLOCK,
            "short campaign")
    for r in rows:
        interrupted=[w for w in windows if w["actor"]==r["actor"] and w["status"]!="COMPLETE"]
        r["prefix_late"]=sum(w["prefix_late"] for w in interrupted)
        r["prefix_stalled"]=sum(w["prefix_stalled"] for w in interrupted)
        r["planned"]=6*2*run.N
        r["unverified"]=r["planned"]-r["verified"]-r["partial_prefix"]
        require(r["unverified"]>=0,"more deliveries than planned")


def prefix_table(doc):
    lines=["## Interrupted windows","",
           "The driver reports the stop reason. Only verified downloads count. Delays start at "
           "scheduled release and include queueing. No final process snapshot exists for a prefix. "
           "Unverified work includes releases the driver may never have sent.","",
           "| Server | Round | Stop | Verified prefix | Late in prefix | At least 200 ms | Unverified of 3,048 | Last observed ACK (s) |",
           "|---|---:|---|---:|---:|---:|---:|---:|"]
    for w in doc["windows"]:
        if w["status"]!="COMPLETE":
            lines.append(f"| [{w['actor']}]({w['trace']}) | {w['round']+1} | {w['error']} | "
                         f"{w['verified_prefix']} | {w['prefix_late']} | {w['prefix_stalled']} | "
                         f"{2*run.N-w['verified_prefix']} | {w['observed_ns']/1e9:.4f} |")
    return "\n".join(lines)+"\n"


def load(root,base,previous):
    folder=root/FOLDER
    receipt=check.read_small(folder/"build.json",current.BUILD)
    verify_build(receipt,base)
    finish=check.read_small(folder/"finish.json",PIN)
    plan=check.read_small(folder/"plan.json",finish["plan"])
    inputs=plan["inputs"]
    require(plan["diagnostic"] is False and plan["plan"]==run.order() and type(plan["count"]) is int
            and plan["count"]==run.N and normalized(plan["policy"])==normalized(current.POLICY)
            and inputs["suite"]==SUITE and inputs["sources"]==current.sources()
            and all(inputs[k]==v for k,v in current.expected(base).items()),
            "unrecognized current experiment")
    require(inputs["package"]==run.observe_peer.PACKAGE_SHA256 and inputs["worker"]==inputs["hashes"]["aiocoap"]
            and inputs["os"].startswith("Windows-") and inputs["python"].startswith("3.14.4 ")
            and inputs["psutil"]=="7.2.2" and inputs["cpu"] and len(inputs["driver"])==64
            and inputs["cpus"]==previous["inputs"]["cpus"],"wrong platform or Python worker")
    require({actor for actor,h in inputs["hashes"].items() if h!=previous["inputs"]["hashes"][actor]}
            =={"coaptic","repeat","go-coap"},"changed comparator set")
    names={f"{i:02}.{suffix}" for i in range(36) for suffix in ("json","bin.gz")}
    require(len(finish["digests"])==36 and
            {p.name for p in folder.iterdir()}==names|{"finish.json","build.json","plan.json"}
            and sum(p.stat().st_size for p in folder.iterdir())<=48*1024**2,"window set or storage budget")
    windows=[]
    for i,(turn,actor) in enumerate(run.order()):
        path=folder/f"{i:02}.json"
        row=check.read_small(path,finish["digests"][i])
        require(type(row["index"]) is type(row["round"]) is int and
                (row["index"],row["round"],row["actor"])==(i,turn,actor)
                and row["binary"]==inputs["hashes"][actor],"window order or image mismatch")
        binary=folder/f"{i:02}.bin.gz"
        require(binary.stat().st_size<=2*1024**2 and sha256(binary.read_bytes()).hexdigest()==row["wire"],
                "wrong trace")
        bound=(run.WARM+run.N)*32*(run.HEADER.size+96)
        with gzip.open(binary,"rb") as stream:
            raw=stream.read(bound+1)
        require(len(raw)<=bound,"unexpected trace size")
        record=check.grade(row,raw,inputs["cpus"],run.N)
        windows.append(dict(index=i,round=turn,actor=actor,**record,
            counters=f"{FOLDER}/{i:02}.json",trace=f"{FOLDER}/{i:02}.bin.gz"))
    rows=compare(windows)
    account(folder,windows,PIN,rows)
    for row in rows:
        row["label"]=server_workloads.label(row["actor"],inputs["versions"],inputs["core"])
    return dict(inputs=inputs,policy=plan["policy"],rows=rows,windows=windows,started=plan["started"],
                finished=finish["finished"],finish_sha256=PIN,evidence=FOLDER+"/finish.json")



def summary(doc):
    lines=["## Current two-client Block2 measurements","",
           "[All 36 windows and controls](CURRENT-BLOCK2.md) · "
           "[Earlier campaign](SUSTAINED.md). Different versions, separate results.","",
           doc["policy"]["limits"],"",
           "| Server | Windows | Verified | Late in full windows | Prefix | Late in prefix | Server µs/body median [range] | Coaptic CPU | Reason |",
           "|---|---:|---:|---:|---:|---:|---:|---|---|"]
    for r in doc["rows"]:
        span="—" if not r["cpu"] else "{:.2f} [{:.2f}, {:.2f}]".format(*r["cpu"])
        lines.append(f"| {r['label']} | {r['complete']}/6 | {r['verified']} | {r['late']} | "
                     f"{r['partial_prefix']} | {r['prefix_late']} | {span} | {r['direction']} | {r['reason']} |")
    return lines+[""]


def markdown(doc):
    body=long_view.markdown(doc).replace("](long-blocks/","]("+FOLDER+"/")
    body+="\n"+prefix_table(doc)
    return body.replace("# Sustained two-client Block2 comparison",
            "# Current two-client Block2 comparison\n\n"+doc["policy"]["changes"]+
            "\n\n"+doc["policy"]["controls"]+"\n\n[Coaptic build]("+FOLDER+"/build.json) and "
            "[Go build](go-loss-392.json). Full-window and partial-prefix counts are separate.")
