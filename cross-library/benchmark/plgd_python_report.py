"""Replay the separate Go and Python run without assigning it to either Coaptic build."""
from datetime import datetime,timezone
from hashlib import sha256
import json
from pathlib import Path
import plgd_python as x
from plgd_native import require,encoded

FILE="plgd-python.json"
PIN="d72b097576aac813cdc1b39cbc7bdc2b5f4fd03df83d1e109226052691eae3ab"
SUITE="696af26d8d2c4a1a98adcecf620c38b6ce782da6"


def verify(doc):
    identity=doc["identity"]
    paths=[Path(m.__file__) for m in (x.p.pyclient,x.p.pyserver,x.p.oracle,x.p.audit,x.p,x.n,x.n.q,x.n.run,x)]
    sources={p.name:sha256(p.read_bytes().replace(b"\r\n",b"\n")).hexdigest() for p in paths}
    require(identity==dict(suite=SUITE,sources=sources,system="Windows-11-10.0.26300-SP0",arch="AMD64",
            python="3.14.4 (tags/v3.14.4:23116f9, Apr  7 2026, 14:10:54) [MSC v.1944 64 bit (AMD64)]",
            python_hash="4b8c3912806b3c1591ba3cb403bff77ad309c3fe5756f87c20b7a6f8f0174262"),
            "unexpected sources, interpreter or platform")
    x.verify(doc)
    start,finish=(datetime.fromisoformat(doc[k]) for k in ("start","finish"))
    first=None
    rows=[]
    for client,peer in x.DIRECTIONS:
        key=client+"->"+peer
        row=doc["runs"][key]
        require(set(row)==({"steps","port","effects"}|({"alive"} if peer==x.GO else set())),
                "unexpected server fields")
        for step in row["steps"]:
            if first is None:
                first=step["start"]
            require(step["closed"]-step["finish"]>=50_000_000,"relay drain too short")
            token=x.n.q.decode(bytes.fromhex(step["trace"][0]["hex"])).token
            if client==x.PY:
                # The first token from a fresh aiocoap 0.4.16 TokenManager
                # is the initial uint16 plus one, with leading zeros removed.
                require(token and token[0] and 1<=int.from_bytes(token,"big")<=65536,
                        "wrong aiocoap client token")
        rows.append(dict(id=key+"/oscore",direction=client+" -> "+peer,status="PASS",
                    packets=sum(len(step["trace"]) for step in row["steps"]),
                    effects=row["effects"],evidence=FILE+"#/runs/"+key,
                    actual="2.05 core-test-payload, empty 2.01, 2.05 alpha. Three authenticated exchanges."))
    require(start.tzinfo==finish.tzinfo==timezone.utc and
            (finish-start).total_seconds()*1e9+1_000_000>=step["closed"]-first,"campaign clock")
    return dict(rows=rows,suite=SUITE,policy=doc["policy"])


def load(root):
    path=root/FILE
    require(0<path.stat().st_size<65536,"unexpected Python capture length")
    data=path.read_bytes().replace(b"\r\n",b"\n")
    require(sha256(data).hexdigest()==PIN,"changed Python-Go capture")
    doc=json.loads(data)
    require(encoded(doc)==data,"noncanonical Python capture")
    return verify(doc)


def markdown(doc):
    lines=["### Native Go and Python OSCORE","",doc["policy"]["procedure"],"",doc["policy"]["limits"],"",
           "| Direction | Status | Datagrams | Observed |","|---|---|---|---|"]
    for row in doc["rows"]:
        lines.append(f"| {row['direction']} | [{row['status']}]({row['evidence']}) | "
                     f"{row['packets']} | {row['actual']} |")
    return lines+[""]
