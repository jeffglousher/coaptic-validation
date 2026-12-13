"""Release replay for the two independently pinned plgd 3.9.2 runs."""
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path

import plgd_native as p
from replay import require

ROOT=Path(__file__).resolve().parent/"evidence/windows-20261211/extended"
RUNS=(
    ("plgd-before.json","55f3b27f0e07f8694bbf3b67aacda044e7f00a90",
     "fb34d929964bbf77f0375f142df00156848a62c9aad2a0cb89b099fb0775eac4"),
    ("plgd-after.json","2240ba6dd0d2b505b91627bf168c0d7344c0ec99",
     "7c49c74c283757fb189a2fc6c26bd20be851a09e107d502cf267b7ff065fdc83"))
EXIT=p.GO+"->coaptic/upload"
LABELS={"upload":"Q-Block1 POST","large":"Q-Block2 GET","oscore":"OSCORE GET, PUT, GET"}
LIMITS=("Positive interoperability and stock unit tests only. These are separate from plgd 3.6.0, "
        "the Aquilliam composite and CPU timing. The same Go and C executables ran both times. "
        "The Coaptic comparison uses the same Rust fixture, lock, features and build flags.")



def check_go_blocks(row,interrupted):
    step=row["steps"][1]
    packets=step["trace"]
    first,second=(p.q.decode(bytes.fromhex(packets[i]["hex"])) for i in (0,2))
    # The stock Go sender creates a fresh token per block. The common tag
    # identifies the transfer. This is a native control, not a general rule.
    require(first.token!=second.token,"reused Go token")
    if interrupted:
        p.check_exit(row)
        require(12*10**9<=step["finish"]-step["start"]<=16*10**9 and
                packets[-1]["time_ns"]-packets[2]["time_ns"]>=2*10**9,
                "inconsistent native retry or timeout")



def fixture(row,client):
    for step in row["steps"]:
        require(type(step["start"]) is type(step["finish"]) is int,"invalid process timestamp")
        if client!=p.GO:
            result=step["result"]
            fields=set("schema code event payload_hex clock host_total_ns host_total_us elapsed_ns elapsed_us exit_code".split())
            if client==p.APP:
                fields.add("echo_retries")
                require(type(result.get("echo_retries")) is int and result["echo_retries"]==0,"unexpected Echo")
            clock=(dict(name="std::time::Duration",resolution_ns=None) if client==p.APP
                   else dict(name="QueryPerformanceCounter",resolution_ns=100))
            require(set(result)==fields and p.encoded(result["clock"])==p.encoded(clock),"clock or receipt drift")
        for event in step["trace"]:
            if event["direction"]!="request":
                continue
            msg=p.q.decode(bytes.fromhex(event["hex"]))
            if client==p.GO and msg.code:
                require(len(msg.token)==8,"wrong stock Go token")
            if client==p.APP and step["operation"]=="upload":
                require(p.q.tag(msg)==[b"upload-1"],"wrong fixture tag")


def documents(root=ROOT):
    docs=[]
    for (name,suite,digest),policy in zip(RUNS,(p.POLICY,p.RECHECK),strict=True):
        path=root/name
        require(0<path.stat().st_size<=512*1024,"native record bounds")
        raw=path.read_bytes().replace(b"\r\n",b"\n")
        require(sha256(raw).hexdigest()==digest,"different native receipt")
        doc=json.loads(raw)
        inputs=doc["inputs"]
        sources=p.sources()
        if not docs:
            sources.update({
              "cross-library/benchmark/plgd_native.py":"12fbaa9fadfff4efc999321a8da684e13cb179390448611a679ca8ddeb5cd0e1",
              "cross-library/benchmark/plgd_rust.py":"f78919887943f38ea7f7d93cc6563e7e4beaa0ce04c1b9a96b25b60a848e3338"})
        for client,server in p.DIRECTIONS:
            for flow in p.STEPS:
                fixture(doc["runs"][client+"->"+server+"/"+flow],client)
        for server in (p.APP,p.C):
            check_go_blocks(doc["runs"][p.GO+"->"+server+"/upload"],not docs and server==p.APP)
        require(raw==p.encoded(doc) and inputs["suite"]==suite and inputs["sources"]==sources
                and datetime.fromisoformat(doc["finished"]).tzinfo==timezone.utc
                and p.encoded(doc["policy"])==p.encoded(policy)
                and inputs["rust"]["binary"]==policy["binaries"][p.APP]
                and inputs["rust"]["core"]==policy["rust"]
                and p.encoded(p.summarize(doc))==p.encoded(doc["summary"]),"native replay mismatch")
        docs.append(doc)
    a,b=(doc["inputs"] for doc in docs)
    require({k for k in set(a)|set(b) if a.get(k)!=b.get(k)}=={"sources","suite","rust"} and
            {k for k in set(a["rust"])|set(b["rust"]) if a["rust"].get(k)!=b["rust"].get(k)}
            =={"sources","core","binary","log"} and
            a["rust"]["sources"]["suite"]==b["rust"]["sources"]["suite"] and
            a["rust"]["sources"]["core"]!=b["rust"]["sources"]["core"] and
            all(not unit["fresh"] for unit in a["rust"]["units"].values()),"different fixture controls")
    return docs


def load(root=ROOT):
    docs=documents(root)
    runs=[dict(core=d["policy"]["rust"],suite=suite,evidence=name,sha256=digest,
               finished=d["finished"],inputs=d["inputs"]) for d,(name,suite,digest) in zip(docs,RUNS,strict=True)]
    rows=[]
    for before,after in zip(*(d["summary"]["results"] for d in docs),strict=True):
        key=before["id"]
        flow=before["flow"]
        require(key==after["id"],"different cases")
        direction=f"{before['client']} -> {before['server']}"
        details=[]
        for entry,doc,run in zip((before,after),docs,runs,strict=True):
            row=doc["runs"][key]
            if entry["status"]=="PASS":
                observed=dict(upload="2.01 and 0:0 to 1:1. One accepted upload, one handler call.",
                    large="2.05 and 2,000 verified bytes. Stable ETag, Size2 and final ACK where required.",
                    oscore="Authenticated 2.05, 2.01, 2.05. Exact alpha readback.")[flow]
            else:
                require(entry is before and key==EXIT,"unreviewed failed receipt")
                observed=("Empty ACK for block 0. Block 1 retried. Server exited with MissingIdentity. "
                          "No 2.01 or final counter. Upload effect unknown.")
            details.append(dict(status=entry["status"],actual=observed,datagrams=entry["datagrams"],
                evidence=run["evidence"]+"#/runs/"+key.replace("/","~1"),
                steps=[dict(operation=step["operation"],packets=len(step["trace"]),
                            client_exit=step["result"]["exit_code"]) for step in row["steps"]]))
        rows.append(dict(id=key,label=LABELS[flow],direction=direction,results=details,
            rfc=p.RECHECK["oscore" if flow=="oscore" else "qblock"]))
    for a,b in zip(*(d["summary"]["cases"] for d in docs),strict=True):
        require(a["id"]==b["id"] and a["scope"]==b["scope"],"different upstream cases")
        rows.append(dict(id=a["id"],label="RFC 8613 "+a["rfc"].split("-")[-1],
            direction="Go package test",rfc=[a["rfc"]],
            results=[dict(status=row["status"],actual=row["scope"],datagrams=None,
                          evidence=run["evidence"]+"#/vectors/events",steps=[])
                     for row,run in zip((a,b),runs,strict=True)]))
    return dict(runs=runs,rows=rows,limits=LIMITS,policy=p.RECHECK)


def markdown(doc):
    first,second=doc["runs"]
    lines=["## Native plgd 3.9.2 on Windows loopback","",doc["limits"],"",
           "Build columns identify Coaptic. The Go and C controls and unit tests ran independently in each campaign.",
           "",doc["policy"]["procedure"],"",doc["policy"]["expected"],"",
           "| Flow | Client to server | "+first["core"][:7]+" | "+second["core"][:7]+" | Observed |",
           "|---|---|---|---|---|"]
    for row in doc["rows"]:
        a,b=row["results"]
        actual=b["actual"] if a["actual"]==b["actual"] else a["actual"]+" Then "+b["actual"]
        lines.append(f"| {row['label']} | {row['direction']} | [{a['status']}]({a['evidence']}) | "
                     f"[{b['status']}]({b['evidence']}) | {actual} |")
    return lines+[""]
