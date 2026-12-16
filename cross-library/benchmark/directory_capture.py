"""Bounded unprotected UDP discovery and Block2 comparison on sealed loopback servers."""
import argparse
from collections import Counter
from contextlib import ExitStack
from hashlib import sha256
from pathlib import Path
import re
import secrets
import select
from time import perf_counter_ns as clock

import directory_oracle as rules
import discovery_roles as compact
import origin_capture as base
from origin_capture import benchmark,clean,encoded,src,utc,pace_replay,wire
from replay import require


def hashes():
    paths = [Path(__file__),*(Path(mod.__file__) for mod in (rules,compact,base,compact.discovery))]
    return {**base.code_hashes(),**{p.name:clean.pins.code_hash(p) for p in paths}}


def identity(stage):
    commands,info = base.identities(stage)
    base.check_plan(info)
    src.clean(src.SUITE,info["observer"])
    return commands,dict(servers=info["proof"],suite=info["observer"],python=info["python"],host=info["host"],
        launcher=info["launcher"],receipt=info["receipt"],sources=hashes(),policy=rules.POLICY,schedule=rules.schedule())


def acknowledgment(raw,events):
    for e in events:
        ack = base.rules.ack_for(raw,bytes.fromhex(e["tx"])[4:12])
        if ack:
            return ack
    return b""


def receive(sock,peer,events,arrivals):
    data,addr = sock.recvfrom(rules.POLICY["max_wire"]+1)
    item = dict(data=data.hex(),at=clock(),source=addr[1])
    arrivals.append(item)
    require(addr==peer and len(data)<=rules.POLICY["max_wire"],"foreign or oversized response")
    ack = acknowledgment(data,events)
    if ack:
        require(sock.sendto(ack,peer)==len(ack),"short acknowledgment")
    item["ack"] = ack.hex()


def challenge(sock,peer,packet,events):
    event = dict(tx=packet.hex(),start=clock(),rx=[])
    events.append(event)
    require(sock.sendto(packet,peer)==len(packet),"short request")
    event["sent"] = clock()
    arrivals = event["rx"]
    deadline = event["sent"]+rules.POLICY["wait_ns"]
    while len(arrivals)<rules.POLICY["max_arrivals"]:
        remaining = deadline-clock()
        if remaining<=0:
            break
        if not select.select([sock],[],[],remaining/rules.NS)[0]:
            continue
        receive(sock,peer,events,arrivals)
        if len(arrivals)==1:
            deadline = arrivals[0]["at"]+rules.WINDOW
    event["end"] = clock()
    return event


def exercise(sock,port,nonce,spec,pos,events,guard):
    size,name = spec["order"][pos]
    query = rules.QUERIES[name][0]
    offset = 0
    for step in range(rules.POLICY["max_blocks"]):
        guard()
        tx = rules.request(nonce,30*spec["index"]+pos,step,query,size,offset)
        event = challenge(sock,(benchmark.LOOPBACK,port),tx,events)
        if len(event["rx"])!=1:
            break
        try:
            block = rules.answer(tx,bytes.fromhex(event["rx"][0]["data"]),step,size,offset,
                                 spec["order"][pos][0] is None and step==1)
        except wire.Mismatch:
            break
        if not block["more"]:
            break
        offset += len(block["body"])//2
        size = block["size"]


def process(command,spec,nonce,row,guard):
    row.update(start=clock(),spec=spec,events=[],late=[],clients=[],diagnostic={})
    with benchmark.server(command,row["diagnostic"],include_pid=True) as (port,pid),ExitStack() as stack:
        row["server"] = compact.owner(pid,port,command+["benchmark-serve"],"server")
        sockets = []
        for pos in range(len(spec["order"])):
            sock = stack.enter_context(benchmark.datagram_socket())
            sockets.append(sock)
            row["clients"].append(sock.getsockname()[1])
            row["events"].append([])
            exercise(sock,port,nonce,spec,pos,row["events"][-1],guard)
        for sock,events in zip(sockets,row["events"],strict=True):
            guard()
            late = []
            row["late"].append(late)
            while len(late)<rules.POLICY["max_arrivals"] and select.select([sock],[],[],0)[0]:
                receive(sock,(benchmark.LOOPBACK,port),events,late)
        row["final"] = compact.owner(pid,port,command+["benchmark-serve"],"server")
    row.update(end=clock(),results=rules.grade(spec,nonce,row["events"],row["late"]))


def arrivals(packets,events,last,port):
    require(type(packets) is list and len(packets)<=rules.POLICY["max_arrivals"],"arrival budget")
    for p in packets:
        require(set(p)=={"at","source","data","ack"} and type(p["source"]) is int and p["source"]==port and
                type(p["at"]) is int and last<p["at"] and len(p["data"])<=2*rules.POLICY["max_wire"] and
                bytes.fromhex(p["data"]).hex()==p["data"] and
                p["ack"]==acknowledgment(bytes.fromhex(p["data"]),events).hex(),"invalid response or acknowledgment")
        last = p["at"]
    return last


def check_event(item,previous,port,events=None):
    require(set(item)=={"start","sent","end","tx","rx"} and
            all(type(item[k]) is int for k in ("start","sent","end")) and
            previous<item["start"]<=item["sent"]<item["end"]<=item["start"]+rules.POLICY["max_event_ns"],
            "overlap or impossible timing")
    packets = item["rx"]
    last = arrivals(packets,events or [item],item["sent"],port)
    require(last<item["end"],"impossible response time")
    require((not packets and item["end"]-last>=rules.POLICY["wait_ns"]) or
            (packets and packets[0]["at"]-item["sent"]<=rules.POLICY["wait_ns"] and
             (len(packets)==rules.POLICY["max_arrivals"] or item["end"]-packets[0]["at"]>=rules.WINDOW)),
            "missing observation window")
    return item["end"]


def envelope(record):
    elapsed = (pace_replay.utc(record["finished"])-pace_replay.utc(record["started"])).total_seconds()
    require(type(record["begin"]) is type(record["end"]) is int and 0<elapsed<=901 and
            abs(elapsed-(record["end"]-record["begin"])/rules.NS)<0.1,
            "invalid wall-clock envelope")


def validate(record):
    envelope(record)
    plan = record["plan"]
    require(encoded(plan["policy"])==encoded(rules.POLICY) and encoded(plan["schedule"])==encoded(rules.schedule())
            and plan["sources"]==hashes() and plan["receipt"]==clean.pins.RECEIPT
            and sha256(encoded(plan["servers"])).hexdigest()==pace_replay.PROOF,"unknown build, policy or sources")
    require(re.fullmatch("[0-9a-f]{40}",plan["suite"]) and re.fullmatch("[0-9a-f]{64}",plan["launcher"]) and
            plan["suite"]!="0"*40 and plan["launcher"]!="0"*64
            and re.fullmatch("[0-9a-f]{8}",plan["nonce"]) and plan["python"] and plan["host"],"missing collector")
    require(0<record["begin"]<record["end"]<=record["begin"]+rules.POLICY["max_job_ns"] and
            len(record["rows"])==len(plan["schedule"]),"incomplete run")
    previous = record["begin"]
    owners,requests = set(),set()
    for row,spec in zip(record["rows"],plan["schedule"],strict=True):
        actor = spec["actor"]
        marker = row["server"]
        require(encoded(row["spec"])==encoded(spec) and
                set(row)=={"spec","start","end","server","final","clients","late","events","results","diagnostic"} and
                not set(row["diagnostic"])-{"server_stderr"} and len(row["diagnostic"].get("server_stderr",""))<=4096
                and type(row["start"]) is type(row["end"]) is int
                and previous<row["start"]<marker["at"]<row["final"]["at"]<row["end"]<record["end"],
                "wrong schedule, diagnostics or process lifetime")
        port = marker["port"]
        require(len(row["clients"])==len(row["events"])==len(row["late"])==30
                and len(set(row["clients"]+[port]))==31
                and all(type(p) is int and 0<p<65536 for p in [port,*row["clients"]])
                and marker["image"]==plan["servers"]["images"][actor]
                and type(marker["at"]) is type(row["final"]["at"]) is int
                and set(marker)=={"at","owner","image","binding","port"}
                and re.fullmatch("[0-9a-f]{64}",marker["owner"]) and marker["owner"]!="0"*64
                and marker["owner"] not in owners and marker["binding"]==compact.binding("server",marker)
                and row["final"]==dict(marker,at=row["final"]["at"],binding=compact.binding("server",row["final"])),
                "wrong socket or server ownership")
        owners.add(marker["owner"])
        last = marker["at"]
        for events in row["events"]:
            for i,item in enumerate(events):
                last = check_event(item,last,port,events[:i+1])
                require(item["tx"] not in requests,"reused challenge")
                requests.add(item["tx"])
        for extra,events in zip(row["late"],row["events"],strict=True):
            last = arrivals(extra,events,last,port)
        require(last<row["final"]["at"],"wrong final process interval")
        require(encoded(row["results"])==encoded(rules.grade(spec,plan["nonce"],row["events"],row["late"])),"unreproduced result")
        previous = row["end"]
    return Counter(r["verdict"] for row in record["rows"] for r in row["results"])


def review(folder,pin):
    require({p.name for p in folder.iterdir()}=={"plan.json","record.json"} and
            sum(p.stat().st_size for p in folder.iterdir())<=rules.POLICY["max_bytes"] and
            src.digest(folder/"record.json")==pin,"untrusted discovery evidence")
    record = src.read(folder/"record.json")
    require(record["plan"]==src.read(folder/"plan.json") and record["freeze"]==src.digest(folder/"plan.json"),
            "changed acquisition plan")
    validate(record)
    return record


def collect(stage,folder):
    commands,meta = identity(stage)
    require(not folder.exists(),"use a fresh directory")
    folder.mkdir()
    plan = dict(meta,nonce=secrets.token_hex(4))
    src.save(folder/"plan.json",plan)
    record = dict(plan=plan,freeze=src.digest(folder/"plan.json"),begin=clock(),started=utc(),rows=[])
    try:
        limit = rules.POLICY["max_bytes"]-(folder/"plan.json").stat().st_size
        used = len(encoded(record))
        # Keep space for four maximum datagrams and termination diagnostics.
        def guard():
            require(clock()+rules.POLICY["max_event_ns"]<record["begin"]+rules.POLICY["max_job_ns"],
                    "job budget exhausted")
            require(used+len(encoded(row))+131072<=limit,"evidence budget exhausted")

        for spec in plan["schedule"]:
            row = {}
            record["rows"].append(row)
            guard()
            process(commands[spec["actor"]],spec,plan["nonce"],row,guard)
            used += len(encoded(row))+1
            print(spec["actor"],spec["turn"],Counter(t["verdict"] for t in row["results"]),flush=True)
        record.update(end=clock(),finished=utc())
        require(encoded(identity(stage)[1])==encoded(meta),"collector changed")
        validate(record)
        require(len(encoded(record))<=limit,"record budget")
    except BaseException:
        with (folder/"interrupted.json").open("xb") as stream:
            stream.write(encoded(record))
        raise
    with (folder/"record.json").open("xb") as stream:
        stream.write(encoded(record))
    digest = src.digest(folder/"record.json")
    review(folder,digest)
    print("Retain separately",digest)


if __name__=="__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("folder",type=Path)
    group = cli.add_mutually_exclusive_group(required=True)
    group.add_argument("--stage",type=Path)
    group.add_argument("--verify")
    opt = cli.parse_args()
    if opt.verify:
        print(validate(review(opt.folder,opt.verify)))
    else:
        collect(opt.stage.resolve(strict=True),opt.folder.resolve())
