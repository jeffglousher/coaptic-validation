"""Separate the native Block2 retry, delivery, and RFC 7959 sender verdict."""
from datetime import datetime
from hashlib import sha256
import json

import plgd_loss as current
from plgd_loss import loss,go,require

BEFORE=("go-loss-1.json","bc4c7270ee87176664ab7a9b50ea2713ce3a19f7",
        "5f290585d04f049fc047f2e5766268c322b1121183748e2dedc06fafeaae0709")
AFTER=("go-loss-392.json","5dc97953ed3466f157bece80b270e3ed4682b794",
       "e6f9b3d1f0bd4dcfdc9cbe720ba9d59ae52b6f0fed1d8014f27b7778dd301d8b")
LIMITS=("Five Go client checks per version. Origins are controls. The reference is a fixture. Go 3.6.0 received one 64-byte block and delivered no complete body. "
        "Same common-coap adapter source and four server binaries. Versions include dependency and "
        "toolchain differences. No throughput, CPU, independent server grade or causal attribution.")
NOTE=("Suppress the first request for Block2 NUM 1 on a 1,024-byte GET. Check the same request "
      "arrives within the fixture window of 1 to 6 seconds. This does not test timer randomization. Read the complete body at the client. The sender must clear M on "
      "every Block2 request. Receivers ignore this bit. Count the retransmission separately.")


def read(root,record):
    name,_,pin=record
    raw=(root/name).read_bytes().replace(b"\r\n",b"\n")
    require(0<len(raw)<160*1024 and sha256(raw).hexdigest()==pin,"wrong Go loss capture")
    return json.loads(raw)


def observed(origin,row):
    actual=loss.replay(origin,row)
    trace=row["trace"]
    require(trace[-1]["end"]<=24_000_000_000 and trace[-1]["end"]<=row["stop"]-row["start"],"short process span")
    requests=[e for e in trace if e["action"]=="client"]
    wires=[bytes.fromhex(e["value"]) for e in requests]
    retried,=(e for e in trace if e["action"]=="retry")
    attempts=len(wires)+(retried["value"] is not None)
    require(len(set(b[4:12] for b in wires))==1 and
            len({b[2:4] for b in wires})==len(wires),"native token or MID profile")
    flags=[i for i,b in enumerate(wires) if loss.request(b,i)[2]]
    bad=len(flags)
    if retried["value"] is not None:
        require(requests[1]["value"]==retried["value"],"different retry request")
        bad+=int(1 in flags)
    require(flags==actual["m_set"] and go.encoded(actual)==go.encoded(row["verdict"]),
            "wrong observed M bits or verdict")
    return dict(origin=origin,status=actual["status"],retry_ns=actual["retry_ns"],timely=actual["timely"],
                blocks=actual["blocks"],useful=actual["useful"],delivered=actual["delivered"],
                flagged=flags,attempts=attempts,violations=bad,observed_ns=trace[-1]["end"])


def matched_adapter(new,base):
    recorded=base["candidate_common"]["implementations"]["go-coap"]["bundled_adapter_source_sha256"]
    require(new["source"]==current.SOURCE==recorded,"Go adapter drift")
    wall=(datetime.fromisoformat(new["finished"])-datetime.fromisoformat(new["started"])).total_seconds()
    elapsed=new["rows"][loss.ORIGINS[-1]]["stop"]-new["rows"][loss.ORIGINS[0]]["start"]
    require(abs(wall*1e9-elapsed)<=1_000_000,"Go clock mismatch")


def load(root,base):
    old,new=(read(root,pin) for pin in (BEFORE,AFTER))
    loss.verify(old,BEFORE[1],base)
    current.verify(new,base,AFTER[1])
    matched_adapter(new,base)
    for k in ("core","original","adapter","package_sha256","sources","driver_sha256","python"):
        require(new[k]==old[k],"unmatched Go control "+k)
    for k in ("binaries","versions"):
        require({key for key in new[k] if old[k][key]!=new[k][key]}=={current.KEY},"origin drift")
    require(new["compiler"]==["common-coap.exe: go1.26.9",*base_build(root)[1:]],"changed Go build")
    rows=[]
    for origin in loss.ORIGINS:
        for doc,(file,suite,_) in ((old,BEFORE),(new,AFTER)):
            row=observed(origin,doc["rows"][origin])
            version=doc["versions"][current.KEY]
            case=loss.POLICY["cases"][int(origin!="reference")]
            rows.append(dict(**row,version=version,case=case,id=f"{case}/plgd-{version}/{origin}",suite=suite,
                evidence=file+"#/rows/"+origin))
    return dict(rows=rows,limits=LIMITS,procedure=NOTE,core=old["core"],
                references=["7959#section-2.2","7959#section-2.3","7252#section-4.2"])


def base_build(root):
    import plgd_report
    return plgd_report.documents(root)[1]["inputs"]["builds"]["qmatch"]


def markdown(doc):
    lines=["### Classic Block2 under a single lost request","",doc["procedure"],"",doc["limits"],"",
           "[RFC 7959 section 2.3](https://www.rfc-editor.org/rfc/rfc7959.html#section-2.3) "
           "defines the sender requirement. Coaptic server "+doc["core"][:7]+".","",
           "| Origin | Go | Sender | Retry ms | Completed blocks | Complete body bytes | Requests with M / sent |",
           "|---|---|---|---:|---:|---:|---:|"]
    for r in doc["rows"]:
        wait="None in 12.5 s" if r["retry_ns"] is None else f"{r['retry_ns']/1e6:.3f}"
        lines.append(f"| {r['origin']} | {r['version']} | [{r['status']}]({r['evidence']}) | {wait} | "
                     f"{r['blocks']} | {r['useful']} | {r['violations']} / {r['attempts']} |")
    return lines+[""]
