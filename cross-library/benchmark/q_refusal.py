"""Revisit first replies under one refusal rule. Historical results stay intact."""
from hashlib import sha256
import json

from existing import need
import q1_server
import q1_small
import q2_server
import q_ext
from qblock_campaign import decode

ARCHIVES = {
    "q1-server-1.json":(q1_server,"406030b39df7275194523c7778328926ea4e072f6a01ae67755a6683d62bb7f2"),
    "q1-small-1.json":(q1_small,"05efbece367055cc736cf00205c7fdfb8a34388091cecd84868fc609b91ef242"),
    "q-critical-1.json":(q_ext,"249acb28cfbb3c4c1858ac2f97f4580ce610a15a904eff61579c89238893bfbf"),
    "q2-server-1.json":(q2_server,"8feb1a2dda3eee9e39200f6973d284d2b1d5123ae85d8085c14f3d59166a5c4a"),
}


def refusal(request, replies, option):
    """Require a correlated 4.02. Neither diagnostic text nor a stack name decides the code."""
    req = decode(bytes.fromhex(request))
    need(req.type == 0 and req.code == (3 if option == 19 else 1) and option in (19,31)
         and len(req.options.get(option, [])) == 1 and len(replies) in (1,2), "wrong Q probe")
    msg = decode(bytes.fromhex(replies[-1]))
    need(msg.token == req.token and msg.code >> 5 in (2,4,5), "response token or code")
    if len(replies) == 1:
        need(msg.type == 2 and msg.mid == req.mid, "missing matching piggyback")
    else:
        need(replies[0] == "6000"+req.mid.hex() and msg.type == 1, "wrong separate response")
    rejected = msg.code == 130
    attribution = ""
    if rejected:
        if msg.body == f"unknown critical option(s): {option}".encode():
            attribution = f"Diagnostic names {option}"
        elif msg.options.get(option) == req.options[option]:
            attribution = f"Echoed {option}"
        else:
            attribution = "No verified option attribution"
    note = ""
    if rejected and 31 in msg.options and 28 not in msg.options:
        note = "Q-Block2 echo without Size2 on diagnostic. No representation transfer."
    return dict(code=f"{msg.code >> 5}.{msg.code & 31:02}", refused=rejected,
                attribution=attribution, note=note, option=option,
                request=sha256(bytes.fromhex(request)).hexdigest(), replies=replies)


def collect():
    rows = []
    for filename, (module, digest) in ARCHIVES.items():
        raw = (q_ext.BASE/filename).read_bytes().replace(b"\r\n",b"\n")
        need(sha256(raw).hexdigest() == digest, "different Q control")
        doc = json.loads(raw)
        module.verify(doc, doc["suite"])
        if module == q2_server:
            for i, item in enumerate(doc["rows"]):
                for j, event in enumerate(item["events"]):
                    if event["phase"].startswith("q-") and event["number"] == 0:
                        path = filename+f"#/rows/{i}"
                        rows.append(dict(parent=path, server=item["peer"], phase=event["phase"],
                                         source=digest, pointer=path+f"/events/{j}",
                                         **refusal(event["request"],[e["hex"] for e in event["rx"]],31)))
        else:
            for key, item in sorted(doc["rows"].items()):
                if key.endswith("/client"):
                    continue
                event = item.get("q1",item)["events"][1]
                path = filename+"#/rows/"+key.replace("/","~1")
                part = "/q1" if "q1" in item else ""
                rows.append(dict(parent=path, server=key.split("/")[0], phase="first", source=digest,
                                 pointer=path+part+"/events/1", **refusal(event["request"],[event["reply"]],19)))
    need(len(rows) == len({r["pointer"] for r in rows}) == 17 and len({r["parent"] for r in rows}) == 12,
         "Q control population")
    return rows


def describe(row):
    result = "refused" if row["refused"] else "no 4.02"
    return " · ".join(x for x in (row["phase"],row["code"],result,row["attribution"],row["note"],row["pointer"]) if x)


def enrich(ledger, rows):
    """Extend the existing server observations. Never add executions for a retrospective reading."""
    targets = {r["evidence"]:r for r in ledger if r["evidence"] in {e["parent"] for e in rows}}
    need(len(targets) == 12, "unmatched prior refusal cases")
    for e in rows:
        r = targets[e["parent"]]
        need(r["server"] == e["server"] and r["role"] == "server", "wrong refusal actor")
        r["actual"] += "\nFirst response recheck · "+describe(e)
    for r in targets.values():
        r["references"] += " · RFC 7252 §5.4.1 · RFC 9177 §4.3 · 9177-605-1"
        r["limits"] += " Diagnostic text and echoes provide separate clues. A 4.02 earns no transfer credit."
