"""Verify both response modes for the pinned 32-block Q-Block2 download."""
from hashlib import sha256

import q64_get as plan
from q64_get import p, source, previous, require
from plgd_ack_view import check_step, same, span

SUITE = "0d0fc6f86d80717a6d645253caeb810101b21599"
SHA = "5c03527cee4b672d6cd9cceb51a7b0ff4e0ac011a53277bb41028fa5e8cf4672"
PACKED = "bf81b08c7132ca4524dcad2091f8a4da9bde24e0b5c5580e93b4fd935b0916d4"
FILE = "q64-get.json.gz"
NS = 1_000_000_000


def encoded(num, more):
    value = num*16 + 8*more + 2
    return value.to_bytes(1 if value<256 else 2,"big")


def transfer(x, server):
    # These are the two native pathways in the same executables' short
    # control. Neither mode is mandatory for other implementations.
    non = server==p.APP
    metadata = {4:[b"lg-1"]} if non else {4:[b"\x01"],12:[b"*"],14:[b"<"]}
    tags,tokens = None,set()
    for n in range(32):
        if n==0 or (non and n%10==0):
            req = x.take("request",0 if n==0 else 1,1)
            tags = tags or p.q.tag(req)
            require(len(tags[0])==len(req.token)==8 and req.token not in tokens and
                    not req.body and req.options=={11:[b"large"],31:[encoded(n,True)],292:tags},
                    "GET identity or selection")
            tokens.add(req.token)
            if non and n==0:
                x.ack(req)
        kind = 1 if non else (2 if n==0 else 0)
        block = x.take("response",kind,69)
        require(block.token==req.token and (kind!=2 or block.mid==req.mid) and
                block.options=={**metadata,28:[b"\x07\xd0"],31:[encoded(n,n<31)]} and
                block.body==p.q.BODY[n*64:(n+1)*64],"block data, token or metadata")
        if kind==0:
            x.ack(block,direction="request")
    require(not x.items,"extra datagram")
    return tags[0]


def check(st, name, last):
    check_step(st,True)
    server = p.C if name==p.C else p.APP
    port = st["server"]["port"]
    ready = dict(peer=server,stack="coaptic UDP",port=port,schema=p.run.SCHEMA,
                 event="ready",transport="udp")
    if server==p.C:
        ready.update(stack="libcoap 4.3.5b",libcoap_patch_sha256="none")
    same(st["server"],ready,"server identity")
    require(st["alive"] is True and st["clean"] is True and st["operation"]=="large",
            "server diagnostics or wrong operation")
    trace = st["trace"]
    x = p.q.Exchange(st,port,last)
    start,returned,drained,finish = (st[k] for k in ("start","returned","drained","finish"))
    require(all(type(n) is int for n in (start,returned,drained,finish)) and
            last<start<=trace[0]["time_ns"]<=returned<drained<=finish and x.last<=drained and
            drained-returned>=plan.POLICY["drain_ns"] and
            returned-start<=plan.POLICY["guard_s"]*NS,"client exit or observation period")
    tag = transfer(x,server)
    # The relay timestamp on a final client ACK can trail process return.
    # A data block must already have reached the relay before client exit.
    last_data = trace[-2 if server==p.C else -1]["time_ns"]
    require(last_data<=returned,"data after client exit")
    p.check_profile(st,p.GO,server,False)
    same(st["result"],dict(exit_code=0,line="RESULT 69 "+p.q.BODY.hex(),diagnostic=None),
         "client receipt")
    counts = {d:sum(len(e["hex"])//2 for e in trace if e["direction"]==d)
              for d in ("request","response")}
    reply = ("Piggyback + 31 CON, 31 client ACKs" if server==p.C else
             "Empty ACK + 32 NON, 3 follow-up GETs")
    row = dict(server="libcoap 4.3.5" if server==p.C else "Coaptic "+name[:7],mode=reply,
               blocks=32,status="PASS",datagrams=len(trace),payload=2000,**counts,
               after_return=x.last>returned,drain_ns=drained-returned,evidence=FILE+"#/runs/"+name)
    return row,tag


def outcomes(doc):
    require(set(doc["runs"])==set(source.ORDER),"changed population")
    rows,tags,last = [],set(),0
    for name in source.ORDER:
        st = doc["runs"][name]
        row,tag = check(st,name,last)
        require(tag not in tags,"repeated transfer")
        tags.add(tag)
        rows.append(row)
        last = st["finish"]
    span(doc,doc["runs"][source.ORDER[0]]["start"],last)
    return rows


def verify(doc,control):
    same(doc["policy"],plan.POLICY,"changed experiment")
    previous.build(control)
    previous.outcomes(control)
    require(sha256(p.encoded(control)).hexdigest()==previous.SHA,"wrong image control")
    same(doc["inputs"],dict(control=dict(control["inputs"],suite=SUITE),
                             collector=source.source(plan)),"wrong collector or suite")
    rows = outcomes(doc)
    require(sha256(p.encoded(doc)).hexdigest()==SHA,"unsealed observation")
    return dict(policy=plan.POLICY,suite=SUITE,sha256=SHA,client=previous.IMAGE,rows=rows,
                detail="Every block carried the token of its selecting GET. The Coaptic path "
                "kept one Request-Tag and changed token at NUM 10, 20 and 30. The C path used "
                "one token. Bytes count each CoAP datagram once, including ACKs in its "
                "direction. The two modes offer different delivery guarantees. "
                f"Final ACKs observed after process return · {sum(r['after_return'] for r in rows)}.")


def load(root):
    return verify(previous.read(root/FILE,PACKED),previous.read(root/previous.FILE,previous.PACKED))


def markdown(doc):
    policy = doc["policy"]
    lines = ["## Go 3.9.2 client across Q-Block2 boundaries","",
             f"{policy['case']} at validation {SUITE}. {policy['applicability']}","",
             policy["procedure"],"",policy["expected"],"",doc["detail"],"",
             "| Server | Result | Response path | Blocks | Datagrams | Client bytes | Server bytes |",
             "|---|---|---|---:|---:|---:|---:|"]
    for r in doc["rows"]:
        lines.append(f"| [{r['server']}]({r['evidence']}) | {r['status']} | {r['mode']} | "
                     f"{r['blocks']} | {r['datagrams']} | {r['request']} | {r['response']} |")
    return [*lines,"",policy["limits"],""]
