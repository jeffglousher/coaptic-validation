"""Freeze, capture and independently replay the native token direction schedule."""
import argparse
from collections import Counter
from datetime import datetime,timezone
from hashlib import sha256
import json
from pathlib import Path
import re
from time import perf_counter_ns as clock

from fresh_sources import clean, digest, read, save
from replay import require
import roles_token_pairs as pairs
import roles_token_run as base
import rs_length_build as rs

READERS = (pairs,base,base.server,base.server.window,pairs.prior,pairs.wire,pairs.b,rs)
FIELDS = ("client","server","profile","length")
FIRST = "b0890611c4669a74373c89ad6bb9522b33b9347d"
FIRST_PIN = "502bceab4514523073bde621c69a59ba5f7545234dfe393bf7449e2c385650d8"
FIRST_DRIVER = "efb6e698230ce7c9a87cbafa758b476de079282f1eed39f4c27d7f6388d8331a"
FIRST_READER = "1638084d871ba49820eecc122424d409e45f9ab7f8024ad11493ad9b7e78e695"


def inputs(stage,roles,receipt,more,build,previous,revision=None):
    original,common,clients = base.inputs(stage,roles,receipt,base.ACQUIRED)
    prior = base.verify(roles/"lengths-1",original,base.SEALED,base.baseline(previous))
    record = rs.verify(stage,more/"matched",build)
    wide = {k:clients[k] for k in pairs.WIDE}
    clients["coap-rs"] = [str(more/"matched/rs-lengths.exe")]
    observer = revision or rs.run(rs.src.SUITE,"git","rev-parse","HEAD")
    require(re.fullmatch("[a-f0-9]{40}",observer) and int(observer,16)>0,"invalid revision")
    # Images in this stage are from the original clean role build, even
    # after the working suite client learned to report GET errors.
    frozen_files = pairs.prior.sources()
    frozen_files[pairs.prior.CLIENT_SOURCE] = pairs.prior.ORIGINAL_CLIENT
    frozen_files[pairs.prior.FILES[0]] = FIRST_READER
    for f,value in frozen_files.items():
        require(rs.pins.code_hash(stage/"suite"/f)==value,"retained source mismatch "+f)
    plan = dict(policy=pairs.POLICY,observer=observer,driver=rs.pins.code_hash(Path(__file__)),
                readers={m.__name__:rs.pins.code_hash(Path(m.__file__)) for m in READERS},
                previous=base.SEALED,build=receipt,builder=original["builder"],proof=original["proof"],
                client={**original["hashes"],"coap-rs":record["image"]},
                common=original["proof"]["images"],wide={k:original["hashes"][k] for k in pairs.WIDE},
                client_build=build,client_source=record["revision"],client_files=record["files"])
    if revision==FIRST:
        plan["driver"] = FIRST_DRIVER
        plan["readers"]["extended_profile"] = FIRST_READER
    require(len(set(plan["client"].values()))==5 and record["image"]!=original["hashes"]["coap-rs"],
            "client alias")
    return plan,clients,dict(common=common,wide=wide,fixture={}),prior


def images(plan,slot):
    client,server,profile,_ = slot
    return dict(client=plan["client"][client],server=None if profile=="fixture" else plan[profile][server])


def name(i):
    return f"trial-{i:03}.json"


def fingerprint(row):
    return sha256((json.dumps(row,indent=2,sort_keys=True,allow_nan=False)+"\n").encode()).hexdigest()


def legacy_times(row):
    pending = None
    spans = []
    guards = []
    for e in row["events"]:
        if e["side"]=="client":
            pending = e["at"]
        if e["guard"] is not None:
            guards.append(e["write"]-e["guard"])
        if pending is not None and (row["profile"]=="fixture" or e["side"]=="server"):
            spans.append(e["end"]-pending)
            pending = None
    return row["ns"],tuple(spans),tuple(guards)


def distinct(rows,history):
    # A legacy sample can be rewrapped with a new nonce and socket window.
    # Check the elapsed time and the derived intervals the readers share.
    earlier = [(r["ns"],tuple(e["ns"] for e in r["events"]),
                tuple(e["guard_ns"] for e in r["events"] if "guard_ns" in e))
               for r in base.original("wide-1")["rows"]]
    nonces = {r["nonce"] for r in history}
    durations = {(r["ns"],r["events"][0]["start"] if r["events"] else None) for r in history}
    intervals = {tuple((e["start"],e["end"]) for e in r["events"]) for r in history if r["events"]}
    evidence = set()
    for r in rows:
        span = tuple((e["at"],e["end"]) for e in r["events"])
        timing = (r["ns"],span[0][0] if span else None)
        guard = (r["output"]["eof"],r["window"]["ns"])
        require(r["nonce"] not in nonces and timing not in durations and guard not in evidence
                and (not span or span not in intervals),"copied client trace")
        total,spans,guards = legacy_times(r)
        for old,events,waits in earlier:
            require(not (spans and spans==events and
                         (old==total or len(spans)>1 or guards and guards==waits)),"copied wide intervals")
        earlier.append((total,spans,guards))
        nonces.add(r["nonce"])
        durations.add(timing)
        evidence.add(guard)
        intervals.add(span)


def check(data,history,*,redacted=False):
    plan = data["plan"]
    rows = data["rows"]
    require(plan["policy"]==pairs.POLICY and set(data)==
            {"plan","rows","spans","captures","started","finished","elapsed_ns"},"wrong campaign")
    require([tuple(r[k] for k in FIELDS) for r in rows]==pairs.SLOTS,"incomplete or reordered coverage")
    names = {name(i) for i in range(len(rows))}
    require(set(data["spans"])==set(data["captures"])==names and data["elapsed_ns"]<=pairs.POLICY["max_ns"],
            "schedule census or budget")
    end = 0
    for i,(slot,row) in enumerate(zip(pairs.SLOTS,rows,strict=True)):
        a,b = data["spans"][name(i)]
        require(type(a) is type(b) is int and end<=a<b<=data["elapsed_ns"]
                and b-a>=row["ns"]+row["window"]["ns"],"overlapping slots")
        end = b
        require(set(row)=={*FIELDS,"images","ns","exit","killed","events","nonce","output","window","result"}
                and row["images"]==images(plan,slot) and row["result"]==pairs.verified(row),"changed verdict")
        require(redacted or data["captures"][name(i)]==fingerprint(row),"changed sidecar")
    distinct(rows,history)
    base.check_time(dict(data,uploads=[dict(elapsed_ns=r["ns"]+r["window"]["ns"]) for r in rows],isolation={}))


def verify(out,plan,receipt,prior):
    if plan["observer"]==FIRST:
        require(receipt==FIRST_PIN,"changed frozen direction record")
    require(digest(out/"record.json")==receipt and read(out/"plan.json")==plan,"wrong receipt or plan")
    data = read(out/"record.json")
    require(data["plan"]==plan,"changed sources")
    check(data,prior["clients"]+base.original("token-1")["rows"])
    require({p.name for p in out.iterdir()}==set(data["captures"])|{"record.json","plan.json"}
            and sum(p.stat().st_size for p in out.iterdir())<=pairs.POLICY["max_bytes"],"artifact census")
    for key,value in data["captures"].items():
        require(digest(out/key)==value,"altered sidecar "+key)
    return data


def report(data):
    for profile in ("common","wide","fixture"):
        rows = [r for r in data["rows"] if r["profile"]==profile]
        print(profile,len(rows),dict(Counter(r["result"]["status"] for r in rows)),flush=True)


def acquire(paths,settings,out):
    plan,clients,servers,prior = settings
    clean(rs.src.SUITE,plan["observer"])
    out.mkdir()
    save(out/"plan.json",plan)
    data = dict(plan=plan,rows=[],spans={},captures={},started=datetime.now(timezone.utc).isoformat())
    start = clock()
    interrupted = []
    for i,slot in enumerate(pairs.SLOTS):
        client,server,profile,_ = slot
        key = name(i)
        row = dict(zip(FIELDS,slot),images=images(plan,slot))
        a = clock()-start
        try:
            pairs.trial(row,clients[client],servers[profile].get(server))
            row["result"] = pairs.verified(row)
        except (ValueError,OSError,pairs.b.Blocked,pairs.subprocess.TimeoutExpired,pairs.wire.Mismatch) as exc:
            interrupted.append(key)
            row["interruption"] = type(exc).__name__
            print(key,type(exc).__name__,str(exc)[:128],flush=True)
        finally:
            data["spans"][key] = [a,clock()-start]
            save(out/key,row)
        data["captures"][key] = digest(out/key)
        data["rows"].append(row)
        if i%10==9:
            print(i+1,"slots retained",flush=True)
        require(clock()-start<=pairs.POLICY["max_ns"],"campaign budget")
    data.update(elapsed_ns=clock()-start,finished=datetime.now(timezone.utc).isoformat())
    if interrupted:
        save(out/"interrupted.json",dict(data,interrupted=interrupted))
        raise ValueError("interrupted "+str(interrupted))
    save(out/"record.json",data)
    receipt = digest(out/"record.json")
    print("Retain separately",receipt,flush=True)
    require(inputs(*paths)[0]==plan,"changed images during run")
    clean(rs.src.SUITE,plan["observer"])
    report(verify(out,plan,receipt,prior))


if __name__=="__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("stage",type=Path)
    cli.add_argument("roles",type=Path)
    cli.add_argument("receipt")
    cli.add_argument("more",type=Path)
    cli.add_argument("build")
    cli.add_argument("previous",type=Path)
    cli.add_argument("out",type=Path)
    mode = cli.add_mutually_exclusive_group()
    mode.add_argument("--preflight",action="store_true")
    mode.add_argument("--verify")
    args = cli.parse_args()
    paths = args.stage.resolve(),args.roles.resolve(),args.receipt,args.more.resolve(),args.build,args.previous
    settings = inputs(*paths,read(args.out/"plan.json")["observer"] if args.verify else None)
    if args.preflight:
        print(settings[0]["proof"]["versions"],len(pairs.SLOTS))
    elif args.verify:
        report(verify(args.out,settings[0],args.verify,settings[3]))
    else:
        acquire(paths,settings,args.out.resolve())
