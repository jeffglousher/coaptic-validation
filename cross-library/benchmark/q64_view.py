"""Replay the 32-block native Go client profile from its retained datagrams."""
from hashlib import sha256
import json

from block1_wait_view import read
from plgd_ack_view import check_row_fields, check_step, same, span
import q64 as plan
from q64 import p, require, w

FILE = "q64.json.gz"
PACKED = "879a549640a487806ddba23cecc39d5a91dd5a7dcd5b014ddc5beee9263e14f3"
SHA = "eb80acfb18b5a69a85e7c5725bf9da8b2f39a2e64ab8fbba3a7ad367cb198867"
SUITE = "855782920b2cf28f4e754cfc14ef1f0d82373b92"
IMAGE = "a991375b90b97ff8b325c2d0966e94a2829425fce0bfd9236334641929a88525"


def upload(x):
    tokens = set()
    tag = None
    for num in range(32):
        req = x.take("request",0,2)
        tag = tag or p.q.tag(req)
        require(len(tag[0])==8 and len(req.token)==8 and req.token not in tokens,
                "native Go identities")
        tokens.add(req.token)
        value = (num<<4) | (10 if num<31 else 2)
        block = value.to_bytes(1 if value<256 else 2,"big")
        require(req.options=={11:[b"upload"],12:[b"*"],19:[block],31:[b"\x0a"],
                              60:[b"\x07\xd0"],292:tag},"Q-Block1 options")
        require(req.body==p.q.BODY[num*64:(num+1)*64],"wrong body fragment")
        x.ack(req,0 if num<31 else 65)
    return tag[0]


def check_row(row, name, previous):
    check_row_fields(row)
    server = p.C if name==p.C else p.APP
    port = row["server"]["port"]
    ready = dict(schema=p.run.SCHEMA,event="ready",peer=server,port=port,
                 transport="udp",stack="coaptic UDP")
    if server==p.C:
        ready.update(stack="libcoap 4.3.5b",libcoap_patch_sha256="none")
    same(row["server"],ready,"wrong server")
    require(row["alive"] is True and row["server_exit"] is None and row["server_events"]==[],
            "server exit or diagnostic")
    for step,op in zip(row["steps"],p.STEPS["upload"],strict=True):
        check_step(step)
        require(step["operation"]==op,"changed operation")
        x = p.q.Exchange(step,port,previous)
        require(type(step["start"]) is type(step["finish"]) is int and
                previous<step["start"]<=step["trace"][0]["time_ns"]<=x.last<=step["finish"]
                and step["finish"]-step["start"]<=16*10**9,"operation timing")
        previous = step["finish"]
        code,body = p.q.ANSWERS[op]
        if op=="upload":
            tag = upload(x)
        else:
            p.control(x,p.GO,server,body)
        require(not x.items,"additional datagram")
        p.check_profile(step,p.GO,server,False)
        same(step["result"],dict(exit_code=0,line=f"RESULT {code} {body.hex()}",diagnostic=None),
             "different client result")
    w.fixture(row,p.GO)
    return previous,tag


def build(doc):
    same(doc["policy"],plan.POLICY,"policy")
    old = w.documents()[-1]["inputs"]
    base = {k:old[k] for k in ("platform","arch","python","sources")}
    same(doc["inputs"],dict(base,suite=SUITE,collector=plan.source(plan)),"different host or suite")
    meta = old["builds"]["qmatch"]
    same(doc["metadata"],[meta[0].replace("qmatch.exe","q64.exe"),*meta[1:]],"Go build flags or deps")
    same(doc["files"],plan.hashes(plan.client_sources()),"Go sources")
    require(doc["go"]==IMAGE and set(doc["rust"])==set(plan.ORDER[:2]),"wrong executables")
    for name,digest in zip(plan.ORDER[:2],plan.POLICY["rust_receipts"],strict=True):
        proof = doc["rust"][name]
        require(sha256(json.dumps(proof,sort_keys=True).encode()).hexdigest()==digest
                and proof["core"]==name and proof["binary"]==plan.SERVERS[name]
                and all(u["fresh"] is False for u in proof["units"].values()),"Rust provenance")


def outcomes(doc):
    require(set(doc["runs"])==set(plan.ORDER),"arm population")
    rows, tags, previous = [],set(),0
    for name in plan.ORDER:
        row = doc["runs"][name]
        previous,tag = check_row(row,name,previous)
        require(tag not in tags,"reused trial")
        tags.add(tag)
        rows.append(dict(server="libcoap 4.3.5" if name==p.C else "Coaptic "+name[:7],
                         status="PASS",blocks=len(row["steps"][1]["trace"])//2,
                         datagrams=sum(len(s["trace"]) for s in row["steps"]),
                         actual="2,000 bytes, 31 Empty ACKs, 2.01, 0:0 to 1:1",
                         evidence=FILE+"#/runs/"+name))
    span(doc,doc["runs"][plan.ORDER[0]]["steps"][0]["start"],previous)
    return rows


def load(root):
    doc = read(root/FILE,PACKED)
    build(doc)
    rows = outcomes(doc)
    require(sha256(p.encoded(doc)).hexdigest()==SHA,"unsealed 64-byte trial")
    return dict(suite=SUITE,client=IMAGE,policy=plan.POLICY,rows=rows,sha256=SHA,
                detail="ACKs verified across NUM 9 to 10, 19 to 20 and 29 to 30. "
                       "The option grew from fa at NUM 15 to 010a at 16 and ended at 01f2.")


def markdown(data):
    policy = data["policy"]
    lines = ["## Go 3.9.2 client across Q-Block1 boundaries","",
             f"{policy['case']} at validation {data['suite']}. {policy['applicability']}",
             "",policy["procedure"],"",data["detail"],"",
             "| Server | Verdict | Blocks | Datagrams including controls | Observed |",
             "|---|---|---:|---:|---|"]
    for r in data["rows"]:
        lines.append(f"| [{r['server']}]({r['evidence']}) | {r['status']} | {r['blocks']} | "
                     f"{r['datagrams']} | {r['actual']} |")
    return [*lines,"",policy["limits"],""]
