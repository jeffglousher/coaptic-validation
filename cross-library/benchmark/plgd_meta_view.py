"""Bind the new Go wire record to its build and independently grade each direction."""
from datetime import datetime
from hashlib import sha256
import json

from block1_phase import read
import plgd_meta as study
import plgd_window_view as prior
from plgd_window_view import p, previous, require, same, source, w

SUITE = "3c1fc9371d8c6fc4501b0a9acb22d7a356d43a5d"
FILE = "plgd-meta.json.gz"
PACKED = "668456ec613af2e5638bf364cad842da02a2144dcb38e6c2625eb77a3631ff02"
SHA = "aa20159323833cbe6065cd7a0d8c7d49973985bf6ceb2bf675232ac469ecb50c"


def verify(doc,control):
    require(set(doc)=={"inputs","runs","finished","summary","started","policy"} and
            sha256(p.encoded(control)).hexdigest()==prior.SHA and
            datetime.fromisoformat(control["finished"])<datetime.fromisoformat(doc["started"]),
            "different prior run or sequence")
    proof = doc["inputs"]["rust"]
    old = control["inputs"]["rust"]
    same(doc["inputs"],dict(rust=proof,suite=SUITE,images=study.BINS,collector=source(w),
         window=source(study.base),metadata=source(study),control=previous.ack.WIRE),"wrong inputs")
    require(sha256(json.dumps(proof,sort_keys=True).encode()).hexdigest()==study.RECEIPT
            and proof["sources"]["core"]!=old["sources"]["core"]
            and all(u["fresh"] is False for u in proof["units"].values()),"wrong build")
    same(proof,dict(old,core=study.CORE,binary=study.IMAGE,log=proof["log"],
                    sources=dict(old["sources"],core=proof["sources"]["core"])),"changed features or peer")
    same(doc["policy"],study.POLICY,"changed policy")
    same(doc["summary"],w.regrade(doc["runs"]),"verdict disagrees with trace")
    rows = []
    times = []
    for entry,before in zip(doc["summary"],control["summary"],strict=True):
        key = entry["id"]
        require(key==before["id"],"different order")
        trial = doc["runs"][key]
        steps = []
        if "incomplete" not in trial:
            previous.check_row_fields(trial)
            for step in trial["steps"]:
                previous.check_step(step)
                times.extend((step["start"],step["finish"]))
                steps.append(dict(operation=step["operation"],packets=len(step["trace"]),
                                  client_exit=step["result"]["exit_code"]))
        actual = entry["reason"]
        if entry["status"]=="PASS":
            actual = dict(upload="2,000 bytes. One new effect.",large="Exact 2,000 bytes and stable ETag.",
                          oscore="Authenticated GET, PUT and alpha readback.")[entry["flow"]]
            if key==previous.ack.CASE:
                actual += " Final ACK observed. Earlier missing ACK remains unexplained."
        rows.append(dict(id=key,status=entry["status"],actual=actual,steps=steps,
                         datagrams=entry["datagrams"],evidence=FILE+"#/runs/"+key.replace("/","~1")))
    if times:
        previous.span(doc,times[0],times[-1])
    require(sha256(p.encoded(doc)).hexdigest()==SHA,"unsealed campaign")
    return dict(core=study.CORE,suite=SUITE,evidence=FILE,sha256=SHA,finished=doc["finished"],
                rows=rows,limits=study.POLICY["coverage"])


def load(root):
    return verify(read(root/FILE,PACKED),read(root/prior.FILE,prior.PACKED))


def markdown(doc):
    lines = prior.markdown(doc)
    lines[0] = "## Native wire recheck with shared metadata"
    lines[2] = f"Coaptic {doc['core']} at validation {doc['suite']}. {doc['limits']}"
    return lines
