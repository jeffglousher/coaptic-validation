"""Replay and collect supplemental unprotected RFC 6690 search controls."""
import argparse
from collections import Counter
from contextlib import ExitStack
from hashlib import sha256
from pathlib import Path
import re
import secrets
import select
from time import perf_counter_ns as clock

import directory_capture as cap
import directory_search as rules
from directory_capture import benchmark,compact,encoded,src,utc
from replay import require


def hashes():
    return {**cap.hashes(),**{p.name:cap.clean.pins.code_hash(p) for p in
                              (Path(__file__),Path(rules.__file__))}}


def identity(stage):
    commands,meta = cap.identity(stage)
    return commands,dict(meta,sources=hashes(),policy=rules.POLICY,schedule=rules.schedule())


def process(command,spec,nonce,row,guard):
    row.update(spec=spec,start=clock(),events=[],clients=[],late=[],diagnostic={})
    with benchmark.server(command,row["diagnostic"],include_pid=True) as (port,pid),ExitStack() as stack:
        row["server"] = compact.owner(pid,port,command+["benchmark-serve"],"server")
        peer = (benchmark.LOOPBACK,port)
        sockets = []
        for i in range(len(spec["order"])):
            guard()
            sock = stack.enter_context(benchmark.datagram_socket())
            sockets.append(sock)
            row["clients"].append(sock.getsockname()[1])
            row["events"].append([])
            cap.challenge(sock,peer,rules.request(nonce,spec,i),row["events"][-1])
        for sock,events in zip(sockets,row["events"],strict=True):
            guard()
            group = []
            row["late"].append(group)
            while len(group)<rules.POLICY["timing"]["max_arrivals"] and select.select([sock],[],[],0)[0]:
                cap.receive(sock,peer,events,group)
        row["final"] = compact.owner(pid,port,command+["benchmark-serve"],"server")
    row.update(end=clock(),results=rules.grade(spec,nonce,row["events"],row["late"]))


def validate(record):
    cap.envelope(record)
    plan = record["plan"]
    require(encoded(plan["policy"])==encoded(rules.POLICY) and encoded(plan["schedule"])==encoded(rules.schedule())
            and plan["sources"]==hashes() and plan["receipt"]==cap.clean.pins.RECEIPT
            and sha256(encoded(plan["servers"])).hexdigest()==cap.pace_replay.PROOF,"wrong search receipt")
    for k,n in [("suite",40),("launcher",64),("nonce",8)]:
        require(re.fullmatch("[0-9a-f]+",plan[k]) and len(plan[k])==n and plan[k]!="0"*n,"bad capture identity")
    limit = rules.POLICY["timing"]
    require(plan["python"] and plan["host"] and 0<record["begin"]<record["end"]<=record["begin"]+limit["max_job_ns"],
            "missing identity or unbounded job")
    previous = record["begin"]
    owners,requests = set(),set()
    for row,spec in zip(record["rows"],rules.schedule(),strict=True):
        marker = row["server"]
        port = marker["port"]
        require(encoded(row["spec"])==encoded(spec) and
                set(row)=={"spec","start","end","server","final","events","clients","late","diagnostic","results"} and
                not set(row["diagnostic"])-{"server_stderr"} and len(row["diagnostic"].get("server_stderr",""))<=4096
                and all(type(v) is int for v in (row["start"],row["end"],marker["at"],row["final"]["at"]))
                and previous<row["start"]<marker["at"]<row["final"]["at"]<row["end"]<record["end"],"job envelope")
        ports = row["clients"]+[port]
        require(len(ports)==len(set(ports))==len(spec["order"])+1 and all(type(p) is int and 0<p<65536 for p in ports)
                and marker["image"]==plan["servers"]["images"][spec["actor"]]
                and set(marker)=={"at","owner","image","binding","port"}
                and re.fullmatch("[0-9a-f]{64}",marker["owner"]) and marker["owner"]!="0"*64
                and marker["owner"] not in owners and marker["binding"]==compact.binding("server",marker)
                and row["final"]==dict(marker,at=row["final"]["at"],binding=compact.binding("server",row["final"])),
                "wrong socket or server ownership")
        owners.add(marker["owner"])
        last = marker["at"]
        for group in row["events"]:
            item, = group
            last = cap.check_event(item,last,port)
            require(item["tx"] not in requests,"reused request")
            requests.add(item["tx"])
        for extra,group in zip(row["late"],row["events"],strict=True):
            last = cap.arrivals(extra,group,last,port)
        require(last<row["final"]["at"],"owner ended early")
        require(encoded(row["results"])==encoded(rules.grade(spec,plan["nonce"],row["events"],row["late"])),
                "changed search results")
        previous = row["end"]
    return Counter(r["verdict"] for row in record["rows"] for r in row["results"])


def review(folder,pin):
    require({p.name for p in folder.iterdir()}=={"plan.json","record.json"} and
            sum(p.stat().st_size for p in folder.iterdir())<=rules.POLICY["timing"]["max_bytes"] and
            src.digest(folder/"record.json")==pin,"untrusted search evidence")
    record = src.read(folder/"record.json")
    require(record["plan"]==src.read(folder/"plan.json") and record["freeze"]==src.digest(folder/"plan.json"),
            "changed search plan")
    validate(record)
    return record


def collect(stage,folder):
    commands,meta = identity(stage)
    require(not folder.exists(),"use a new folder")
    folder.mkdir()
    plan = dict(meta,nonce=secrets.token_hex(4))
    src.save(folder/"plan.json",plan)
    record = dict(plan=plan,freeze=src.digest(folder/"plan.json"),begin=clock(),started=utc(),rows=[])
    budget = rules.POLICY["timing"]
    limit = budget["max_bytes"]-(folder/"plan.json").stat().st_size
    used = len(encoded(record))
    try:
        def guard():
            require(clock()+budget["max_event_ns"]<record["begin"]+budget["max_job_ns"] and
                    used+len(encoded(row))+131072<=limit,"job or evidence limit")

        for spec in rules.schedule():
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
