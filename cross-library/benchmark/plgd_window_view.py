"""Check the direct Q-Block and protected wire campaigns at the compact-window revision."""
from datetime import datetime
from hashlib import sha256
import json

import plgd_window as study
from plgd_window import previous, require, w, p
from plgd_ack_view import same, source

FILE = "plgd-window.json.gz"
SHA = "5f3bd659e0af61bca56f79d968802e16d702c8da601c2cdb3d02585d45e79e73"
PACKED = "c68bcef78f420fddbd060b2fb819b06498db2b433c66a9d063caec9d1d1fbf92"
SUITE = "da77dbe129e6f6bd7f47d725c6ad4ab157dfd6dd"


def verify(doc, prior):
    require(set(doc)=={"inputs","runs","finished","summary","started","policy"},"wire schema")
    require(sha256(p.encoded(prior)).hexdigest()==previous.ack.WIRE
            and datetime.fromisoformat(prior["finished"])<datetime.fromisoformat(doc["started"]),
            "wrong reference or sequence")
    proof = doc["inputs"]["rust"]
    old = prior["inputs"]["rust"]
    same(doc["inputs"],dict(rust=proof,suite=SUITE,images=study.BINS,collector=source(w),
                            window=source(study),control=previous.ack.WIRE),"wrong controls")
    require(sha256(json.dumps(proof,sort_keys=True).encode()).hexdigest()==study.RECEIPT
            and all(u["fresh"] is False for u in proof["units"].values())
            and proof["sources"]["core"]!=old["sources"]["core"],"unverified build")
    same(proof,dict(old,core=study.CORE,binary=study.IMAGE,log=proof["log"],
                    sources=dict(old["sources"],core=proof["sources"]["core"])),"different Rust inputs")
    same(doc["policy"],study.POLICY,"wrong policy")
    same(doc["summary"],w.regrade(doc["runs"]),"incorrect summaries")
    last = 0
    rows = []
    for entry,before in zip(doc["summary"],prior["summary"],strict=True):
        key = entry["id"]
        row = doc["runs"][key]
        require(key==before["id"] and entry["status"]=="PASS","unreviewed outcome")
        previous.check_row_fields(row)
        for step in row["steps"]:
            previous.check_step(step)
        last = row["steps"][-1]["finish"]
        steps = [dict(operation=s["operation"],packets=len(s["trace"]),client_exit=s["result"]["exit_code"])
                 for s in row["steps"]]
        actual = dict(upload="2,000 bytes. Counter advanced once.",large="Exact 2,000 bytes and stable ETag.",
                      oscore="Initial GET, PUT and authenticated alpha readback.")[entry["flow"]]
        if key==previous.ack.CASE:
            require(before["status"]=="FAIL","lost previous failure")
            actual += " Final ACK present this time. Earlier missing ACK remains unexplained."
        rows.append(dict(id=key,status=entry["status"],actual=actual,steps=steps,
                         datagrams=entry["datagrams"],evidence=FILE+"#/runs/"+key.replace("/","~1")))
    previous.span(doc,doc["runs"][rows[0]["id"]]["steps"][0]["start"],last)
    require(sha256(p.encoded(doc)).hexdigest()==SHA,"unsealed wire observation")
    return dict(core=study.CORE,suite=SUITE,evidence=FILE,sha256=SHA,finished=doc["finished"],
                rows=rows,limits=study.POLICY["coverage"])


def load(root):
    from block1_phase import read
    return verify(read(root/FILE,PACKED),previous.read(root/previous.WIRE,previous.ack.WIRE))


def markdown(data):
    lines = ["## Native wire recheck after the window change", "",
             f"Coaptic {study.CORE} at validation {SUITE}. {data['limits']}", "",
             "| Client → server / operation | Verdict | Datagrams | Observed |",
             "|---|---|---:|---|"]
    for row in data["rows"]:
        lines.append(f"| [{row['id']}]({row['evidence']}) | {row['status']} | "
                     f"{row['datagrams']} | {row['actual']} |")
    return lines+[""]
