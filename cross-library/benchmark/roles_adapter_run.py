"""Re-evaluate both validation adapters, preserving every original client setting."""
import argparse
from collections import Counter
from datetime import datetime,timezone
from pathlib import Path
from time import perf_counter_ns as clock

from fresh_sources import clean, digest, read, save
from replay import require
import roles_adapter_build as build
import roles_reset as resets
from roles_token_evidence import pairs, runtime

FIRST = "592187aa2c9b58eebb94d045558d7d8ab2bb2cb4"
FIRST_PIN = "0a61b2aeb4fe779b83429fea04428210895442c4fc0f2778ec29905485a75b9c"
FIRST_DRIVER = "7a709a53f4d95d579ac75d228d0068dc4a82e026af5ac6b19b2b7af1953e4744"
ARMS = build.ARMS
RESET = "empty-reset"
ORIGINALS = [(i,*slot[1:]) for i,slot in enumerate(pairs.SLOTS) if slot[0]=="coaptic"]
DIAGNOSTICS = [(i,RESET,"fixture",n) for i,(c,n) in enumerate(resets.SLOTS) if c=="coaptic"]
SCHEDULE = [(arm,*slot) for i,slot in enumerate(ORIGINALS+DIAGNOSTICS)
            for arm in (ARMS if i%2==0 else ARMS[::-1])]
POLICY = dict(id="adapter-1",arms=list(ARMS),schedule=[list(s) for s in SCHEDULE],
              protocol=pairs.POLICY,diagnostic=resets.POLICY,reference=runtime.FIRST_PIN,reset=resets.FIRST_PIN,
              expected="Identical response and completion requirements. A Reset is not successful GET service. "
              "The revised adapter should report ERROR Reset with exit 4 for a returned Reset error. "
              "The original panic remains an adapter failure. No successful result may precede its matching reply.",
              scope="Only the client error branch changes. No library change or ranking. Same original host "
              "server images. Per-setting AB/BA ordering. Single fresh process per attempt and private loopback.",
              max_ns=300*pairs.NS,max_bytes=4*1024**2)


def inputs(stage,roles,more,previous,receipt,revision=None):
    src = build.src
    out = more/"adapter-2"
    meta = build.inputs(stage,roles,read(out/"plan.json")["revised"])
    images = build.verify(out,meta,receipt)
    original,_,servers,prior = runtime.inputs(stage,roles,build.evidence.BUILD,more,build.evidence.CLIENT_BUILD,
                                              previous,runtime.FIRST)
    earlier = runtime.verify(more/"pairs-1",original,runtime.FIRST_PIN,prior)
    rev = revision or src.run(src.SUITE,"git","rev-parse","HEAD")
    require(all(image!=original["client"]["coaptic"] for image in images.values()),"earlier executable substituted")
    commands = {arm:[str(out/arm/"client.exe")] for arm in ARMS}
    plan = dict(policy=POLICY,observer=rev,images=images,build=receipt,inputs=meta,wide=original["wide"],
                common=original["common"],driver=FIRST_DRIVER if revision==FIRST else build.code_hash(Path(__file__)),
                readers={m.__name__:build.code_hash(Path(m.__file__)) for m in (pairs,resets,runtime,build)})
    reset_history = read(more/"reset-1/record.json")
    require(runtime.fingerprint(reset_history)==resets.FIRST_PIN,"wrong historical Reset record")
    return plan,commands,servers,dict(earlier,reset_history=reset_history)


def answer(row,streams=None):
    require(row["arm"] in ARMS,"unknown adapter")
    if row["server"]==RESET:
        d = resets.review(row,streams)
        expected = b"ERROR Reset\n"
        typed = streams==[expected,b""] and row["exit"]==4 and not row["killed"]
        if d["diagnostic"].startswith("GET result"):
            require(row["arm"]=="original","old error branch absent from revised client")
        if streams[0].strip()==expected.strip():
            require(typed and row["arm"]=="revised","incompatible typed error")
        if typed:
            require(d["resets"]==1 and len(row["events"])==1 and not d["trailing"],
                    "typed Reset result without isolated stimulus")
        return dict(diagnostic=d,service="NOT TESTED",adapter="reported Reset" if typed else
                    "panic" if d["diagnostic"].startswith("GET result") else "unresolved")
    result = pairs.verified(row)
    out = row["output"]
    reset = result["response"]=="reset"
    if out["stdout"].strip()=="ERROR Reset":
        require(row["arm"]=="revised" and out["stdout"]=="ERROR Reset\n" and reset and row["exit"]==4 and not row["killed"] and len(row["events"])==2
                and out["first"]>=row["events"][-1]["write"] and out["stderr"]==resets.sha256(b"").hexdigest()
                and not result["closing"],"unexpected Reset outcome")
        observation = "reported Reset"
    elif row["exit"]==101 and not row["killed"]:
        observation = "exit 101"
    elif result["receipt"]:
        observation = "GET receipt"
    else:
        observation = "unresolved"
    return dict(diagnostic=result,service=result["status"],adapter=observation)


def identity(plan,slot):
    arm,source,server,profile,n = slot
    return dict(arm=arm,source=source,client="coaptic",length=n,server=server,profile=profile,
                binary=plan["images"][arm],target=plan[profile][server] if profile!="fixture" else None)


def timing(row):
    return row["ns"],row["window"]["ns"],tuple(e["at"] for e in row["events"])


def remember_reset(events,seen):
    # A copied trace can retain every write time even if the process lifetime changes.
    trace = tuple((e["at"],e["end"],e["tx"],e["rx"]) for e in events)
    if trace:
        require(trace not in seen,"copied Reset events")
        seen.add(trace)


def check(data,earlier,out):
    plan = data["plan"]
    require(plan["policy"]==POLICY and len(data["rows"])==len(SCHEDULE)==80 and
            data["elapsed_ns"]<=POLICY["max_ns"],"adapter schedule or budget")
    historical = list(earlier["rows"])
    previous = 0
    names = {"plan.json","record.json"}
    nonces = set()
    history = earlier["reset_history"]
    require(runtime.fingerprint(history)==resets.FIRST_PIN,"missing original Reset trials")
    traces = set()
    for original in history["rows"]:
        remember_reset(original["events"],traces)
    durations = {timing(r) for r in history["rows"]}
    panics = {r["result"]["stderr"] for r in history["rows"] if r["result"]["diagnostic"].startswith("GET result")}
    for i,(r,slot) in enumerate(zip(data["rows"],SCHEDULE,strict=True)):
        ident = identity(plan,slot)
        require({k:r[k] for k in ident}==ident,"substituted endpoint or arm")
        a,b = r["span"]
        require(type(a) is type(b) is int and previous<=a<b<=data["elapsed_ns"] and
                b-a>=r["ns"]+r["window"]["ns"],"adapter timing")
        previous = b
        key = f"arm-{i:02}"
        streams = None
        if r["server"]==RESET:
            names.update([key+".out",key+".err"])
            remember_reset(r["events"],traces)
            streams = resets.files(out,key)
        else:
            require(r["nonce"] not in nonces,"reused nonce")
            nonces.add(r["nonce"])
            historical.append(r)
        span = timing(r)
        if r["result"]["adapter"]=="panic":
            diagnostic = r["result"]["diagnostic"]["stderr"]
            require(diagnostic not in panics,"reused adapter panic stream")
            panics.add(diagnostic)
        require(span not in durations,"copied timing")
        durations.add(span)
        require(r["result"]==answer(r,streams),"adapter result changed")
        names.add(key+".json")
        require(digest(out/(key+".json"))==runtime.fingerprint(r),"changed adapter trial")
    runtime.distinct(historical,[])
    runtime.base.check_time(dict(data,uploads=[dict(elapsed_ns=r["ns"]+r["window"]["ns"]) for r in data["rows"]],
                                 isolation={}))
    require({p.name for p in out.iterdir()}==names and sum(p.stat().st_size for p in out.iterdir())<=POLICY["max_bytes"],
            "adapter evidence census")


def verify(out,plan,pin,earlier):
    if plan["observer"]==FIRST:
        require(pin==FIRST_PIN,"changed matched evidence")
    require(digest(out/"record.json")==pin and read(out/"plan.json")==plan,"adapter receipt")
    data = read(out/"record.json")
    require(plan==data["plan"],"wrong adapter plan")
    check(data,earlier,out)
    for arm in ARMS:
        print(arm,dict(Counter((r["result"]["service"],r["result"]["adapter"]) for r in data["rows"] if r["arm"]==arm)))
    return data


def acquire(paths,out,parts):
    plan,commands,servers,earlier = parts
    clean(build.src.SUITE,plan["observer"])
    out.mkdir()
    save(out/"plan.json",plan)
    data = dict(plan=plan,rows=[],started=datetime.now(timezone.utc).isoformat())
    start = clock()
    interrupted = []
    for i,slot in enumerate(SCHEDULE):
        arm,source,server,profile,n = slot
        key = f"arm-{i:02}"
        row = identity(plan,slot)
        a = clock()-start
        try:
            if server==RESET:
                row.update(killed=False,events=[])
                resets.capture(out,key,commands[arm],row)
                row["result"] = answer(row,resets.files(out,key))
            else:
                pairs.trial(row,commands[arm],servers[profile].get(server))
                row["result"] = answer(row)
        except (OSError,ValueError,pairs.b.Blocked,pairs.subprocess.TimeoutExpired,pairs.wire.Mismatch) as error:
            interrupted.append(key)
            row["interruption"] = type(error).__name__
            print(key,type(error).__name__,str(error)[:100],flush=True)
        finally:
            row["span"] = [a,clock()-start]
            save(out/(key+".json"),row)
        data["rows"].append(row)
        require(clock()-start<=POLICY["max_ns"],"client recheck budget")
        if i%10==9:
            print(i+1,"rechecks retained",flush=True)
    data.update(elapsed_ns=clock()-start,finished=datetime.now(timezone.utc).isoformat())
    if interrupted:
        save(out/"interrupted.json",dict(data,interrupted=interrupted))
        raise ValueError("interrupted "+str(interrupted))
    save(out/"record.json",data)
    pin = digest(out/"record.json")
    print("Retain separately",pin,flush=True)
    require(inputs(*paths)[0]==plan,"inputs changed during recheck")
    clean(build.src.SUITE,plan["observer"])
    return verify(out,plan,pin,earlier)


if __name__=="__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for key in ("stage","roles","more","previous"):
        cli.add_argument(key,type=Path)
    cli.add_argument("receipt")
    cli.add_argument("out",type=Path)
    mode = cli.add_mutually_exclusive_group()
    mode.add_argument("--verify")
    mode.add_argument("--preflight",action="store_true")
    args = cli.parse_args()
    paths = (*[p.resolve() for p in (args.stage,args.roles,args.more,args.previous)],args.receipt)
    out = args.out.resolve()
    parts = inputs(*paths,read(out/"plan.json")["observer"] if args.verify else None)
    if args.verify:
        verify(out,parts[0],args.verify,parts[3])
    elif args.preflight:
        print(parts[0]["images"],len(SCHEDULE))
    else:
        acquire(paths,out,parts)
