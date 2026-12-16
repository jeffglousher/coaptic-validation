"""Run a frozen set of single-request UDP observations on the clean local images."""
import argparse
from collections import Counter
from contextlib import ExitStack
from hashlib import sha256
from pathlib import Path
import re
import secrets
import select
from time import perf_counter_ns as clock

import directory_capture as io
from directory_capture import benchmark,compact,encoded,src,utc
from replay import require
import response_rules as rules


def hashes():
    paths = [Path(__file__),Path(rules.__file__)]
    return {**io.hashes(),**{p.name:io.clean.pins.code_hash(p) for p in paths}}


def identity(stage):
    commands,meta = io.identity(stage)
    return commands,dict(meta,sources=hashes(),policy=rules.POLICY,schedule=rules.schedule())


def binding(client,item):
    return sha256(encoded([client,item["tx"],item["start"],item["sent"],item["end"],
                           item["rx"],item["drained"],item["checked"]])).hexdigest()


def process(command,spec,nonce,row,guard):
    row.update(spec=spec,start=clock(),sockets=[],diagnostic={})
    with benchmark.server(command,row["diagnostic"],include_pid=True) as (port,pid),ExitStack() as stack:
        def owner():
            return compact.owner(pid,port,command+["benchmark-serve"],"server")
        row["server"] = owner()
        peer = (benchmark.LOOPBACK,port)
        sockets = []
        for i in range(len(spec["order"])):
            guard()
            sock = stack.enter_context(benchmark.datagram_socket())
            sockets.append(sock)
            group = []
            row["sockets"].append(dict(client=sock.getsockname()[1],group=group))
            io.challenge(sock,peer,rules.request(nonce,spec,i),group)
        for sock,trace in zip(sockets,row["sockets"],strict=True):
            guard()
            item, = trace["group"]
            late = item["drained"] = []
            cap = rules.TIMING["max_arrivals"]
            while len(late)<cap and select.select([sock],[],[],0)[0]:
                io.receive(sock,peer,trace["group"],late)
            item["checked"] = clock()
            trace["binding"] = binding(trace["client"],item)
        row["final"] = owner()
    row.update(end=clock(),results=grade(spec,nonce,row))


def observations(row):
    groups = []
    late = []
    for trace in row["sockets"]:
        item, = trace["group"]
        groups.append([{k:item[k] for k in ("tx","start","sent","end","rx")}])
        late.append(item["drained"])
    return groups,late


def grade(spec,nonce,row):
    return rules.grade(spec,nonce,*observations(row))


def check_event(item,last,port):
    # A delayed wake-up can put a packet in the receive queue after the
    # planned boundary. Keep it for grading, but never credit it on time.
    limit = rules.TIMING
    arrivals = item["rx"]
    require(all(type(item[k]) is int for k in ("start","sent","end"))
            and last<item["start"]<=item["sent"]<item["end"]<=item["start"]+limit["max_event_ns"],
            "overlap or impossible timing")
    require(io.arrivals(arrivals,[item],item["sent"],port)<item["end"],"impossible response time")
    finish = (arrivals[0]["at"]+limit["quiet_ns"] if arrivals else item["sent"]+limit["wait_ns"])
    require(len(arrivals)==limit["max_arrivals"] or item["end"]>=finish,"short observation")
    return item["end"]


def check_row(plan,spec,row,owners,previous):
    marker,final = row["server"],row["final"]
    port = marker["port"]
    require(set(row)=={"spec","start","end","server","final","sockets","diagnostic","results"} and
            encoded(row["spec"])==encoded(spec) and len(row["sockets"])==len(spec["order"]) and
            not set(row["diagnostic"])-{"server_stderr"} and len(row["diagnostic"].get("server_stderr",""))<=4096,
            "wrong server pass")
    require(all(type(v) is int for v in (row["start"],row["end"],marker["at"],final["at"])) and
            previous<row["start"]<marker["at"]<final["at"]<row["end"],"invalid process envelope")
    require(marker["image"]==plan["servers"]["images"][spec["actor"]]
            and set(marker)=={"at","owner","image","binding","port"}
            and re.fullmatch("[0-9a-f]{64}",marker["owner"]) and marker["owner"]!="0"*64
            and marker["owner"] not in owners and marker["binding"]==compact.binding("server",marker)
            and final==dict(marker,at=final["at"],binding=compact.binding("server",final)),
            "server image or socket changed")
    owners.add(marker["owner"])
    ports = [t["client"] for t in row["sockets"]]+[port]
    require(len(ports)==len(set(ports)) and all(type(p) is int and 0<p<65536 for p in ports),
            "client socket overlap")
    groups,late = observations(row)
    last = marker["at"]
    for trace,group in zip(row["sockets"],groups,strict=True):
        item, = trace["group"]
        require(set(trace)=={"client","group","binding"} and set(item)==set(group[0])|{"drained","checked"}
                and trace["binding"]==binding(trace["client"],item),"changed request socket trace")
        last = check_event(group[0],last,port)
    for trace,group,extra in zip(row["sockets"],groups,late,strict=True):
        observed = io.arrivals(extra,group,last,port)
        last = trace["group"][0]["checked"]
        require(type(last) is int and observed<last,"wrong drain order")
    require(last<final["at"] and encoded(row["results"])==encoded(rules.grade(spec,plan["nonce"],groups,late)),
            "unverified request outcomes")
    return row["end"]


def validate(record):
    io.envelope(record)
    plan = record["plan"]
    require(encoded(plan["policy"])==encoded(rules.POLICY) and encoded(plan["schedule"])==encoded(rules.schedule())
            and plan["sources"]==hashes() and plan["receipt"]==io.clean.pins.RECEIPT
            and sha256(encoded(plan["servers"])).hexdigest()==io.pace_replay.PROOF,"wrong origin campaign")
    for k,n in [("suite",40),("launcher",64),("nonce",8)]:
        require(re.fullmatch("[0-9a-f]+",plan[k]) and len(plan[k])==n and plan[k]!="0"*n,"bad capture identity")
    require(plan["python"] and plan["host"] and
            0<record["begin"]<record["end"]<=record["begin"]+rules.TIMING["max_job_ns"],"missing identity or time")
    last,owners = record["begin"],set()
    for spec,row in zip(rules.schedule(),record["rows"],strict=True):
        last = check_row(plan,spec,row,owners,last)
    counts = Counter(r["verdict"] for row in record["rows"] for r in row["results"])
    require(last<record["end"] and counts.total()==400,"incomplete schedule")
    return counts


def review(folder,pin):
    require({p.name for p in folder.iterdir()}=={"plan.json","record.json"} and
            sum(p.stat().st_size for p in folder.iterdir())<=rules.POLICY["timing"]["max_bytes"] and
            src.digest(folder/"record.json")==pin,"untrusted No-Response evidence")
    record = src.read(folder/"record.json")
    require(encoded(record["plan"])==encoded(src.read(folder/"plan.json"))
            and record["freeze"]==src.digest(folder/"plan.json"),"different acquisition plan")
    validate(record)
    return record


def collect(stage,folder):
    commands,meta = identity(stage)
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
    mode = cli.add_mutually_exclusive_group(required=True)
    mode.add_argument("--stage",type=Path)
    mode.add_argument("--verify")
    opt = cli.parse_args()
    if opt.verify:
        print(validate(review(opt.folder,opt.verify)))
    else:
        collect(opt.stage.resolve(strict=True),opt.folder.resolve())
