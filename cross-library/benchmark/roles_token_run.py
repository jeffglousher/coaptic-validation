"""Stateful host token controls. Preserve the baseline, configuration and assigned roles."""
import argparse
from collections import Counter
from datetime import datetime,timezone
import os
from pathlib import Path
from time import perf_counter_ns as clock

import current_token_service as capacity
from fresh_sources import digest, read, save
import release_progress as archive
from replay import require
import roles_build as build
import roles_token_server as server
import roles_upload
from roles_upload import check_time
import token_clients as boundary

ACQUIRED="3962dc276eb94fc3a50001e2a491a1e791b482ea"
SEALED="b3e1368d12a7298f59aa2e95564ce284708bc4afd7ed8b66c7b59f2e140b49ad"
ACQUIRED_DRIVER="760f411765b91dda2d4962c1a00a71429b41784ad16ce3259e9f4a7564206124"
ACQUIRED_READER="23a9a38d1c8979f9ae7bcba2c9aff39258311a6d89c4431930f185abff000529"
IMAGES={"coaptic":"coaptic-extended","libcoap":"extended-libcoap","go-coap":"extended-client","coap-rs":"rs-extended"}
CLIENTS=[(k,n) for k,lengths in boundary.PLAN.items() for n in lengths]
CONTROL="c1ce591e53e21e2495dce055f6b049908540c97ac3616c0704f93f1987f83d15"
BASELINES=("wide-1","retained-gap-1","token-1")
POLICY=dict(id="lengths-1",service=server.POLICY,capacity=capacity.SPECS,clients=boundary.POLICY,
            schedule=[list(t) for t in CLIENTS],prior=CONTROL,drain_ns=10_000_000,
            archive={k:archive.PINS[k][0] for k in BASELINES},
            limits="7 server configurations with 12 requests each. 10 narrow-client boundary attempts. "
            "No retries of a slot. Preserve the original six-request outcomes separately. No combined grade. "
            "No discovery claim from configured client tests. Wide client roles and native pairs are separate.",
            max_ns=300*10**9,max_bytes=4*1024**2)
READERS=(roles_upload,archive,server,server.base,server.window,server.wire,server.window.b,boundary,capacity,build)


def inputs(stage,folder,receipt,revision=None):
    plan,images=build.verify(stage,folder,receipt)
    root,exe,env,proof=build.common.context(stage)
    require(proof==plan["inputs"]["proof"],"different common proof")
    for key in ("PYTHONPATH","PYTHONDONTWRITEBYTECODE","PYTHONNOUSERSITE","PYTHONUTF8"):
        os.environ[key]=env[key]
    script=root.parent/"peers/aiocoap_peer.py"
    require(digest(script)==plan["inputs"]["python"][script.name],"different Python script")
    base={k:[str(stage/"bin"/(name+".exe"))] for k,name in build.common.NAMES.items()}
    roles={k:[str(folder/"bin"/(name+".exe"))] for k,name in IMAGES.items()}
    base["aiocoap"]=roles["aiocoap"]=[str(exe),"-B",str(script)]
    hashes={k:images[name] for k,name in IMAGES.items()}
    hashes["aiocoap"]=proof["images"]["aiocoap"]
    require(len(set(hashes.values()))==5 and all(hashes[k]!=proof["images"][k] for k in IMAGES),
            "aliased role binaries")
    for k in server.WIDE:
        require(build.src.run(root,*roles[k],"version",env=env)==proof["versions"][k],"wide version")
    require(boundary.GO_DEP in read(folder/"go.json")["extended-client"]["modules"],
            "wrong go-coap module")
    for path in boundary.sources():
        require(build.pins.code_hash(stage/"suite"/path)==build.pins.code_hash(build.src.SUITE/path),
                "different boundary source "+path)
    observer=revision or build.src.run(build.src.SUITE,"git","rev-parse","HEAD")
    require(len(observer)==40 and set(observer)<=set("0123456789abcdef") and int(observer,16)>0,"bad revision")
    meta=dict(policy=POLICY,observer=observer,build=receipt,builder=plan["builder"],proof=proof,
              hashes=hashes,python=digest(script),driver=build.pins.code_hash(Path(__file__)),
              readers={m.__name__:build.pins.code_hash(Path(m.__file__)) for m in READERS})
    if revision==ACQUIRED:
        meta.update(driver=ACQUIRED_DRIVER)
        meta["readers"]["roles_token_server"]=ACQUIRED_READER
    return meta,base,roles


def original(key):
    return archive.pinned(key,(archive.ROOT/(key+".json")).read_bytes())


def baseline(path):
    require(digest(path)==CONTROL,"changed bounded trial")
    return read(path)["trials"]


def files(data):
    for i,row in enumerate(data["servers"]):
        yield f"server-{i:02}.json",row
    for i,row in enumerate(data["clients"]):
        yield f"client-{i:02}.json",row


def compare_times(data,prior):
    histories=[original("wide-1")["servers"],original("retained-gap-1")["tokens"],prior]
    seen=[tuple(e["ns"] for e in trial["events"]) for h in histories for trial in h.values() if "events" in trial]
    seen_windows=[]
    extensions=[]
    for row in data["servers"]:
        times=tuple(e["ns"] for e in row["events"][:6])
        require(len(times)==6 and all(sum(a==b for a,b in zip(times,other))<5 for other in seen),
                "copied server probe times")
        seen.append(times)
        suffix=tuple(e["ns"] for e in row["events"][6:])
        require(len(suffix)==6 and all(sum(a==b for a,b in zip(suffix,other))<5
                                      for other in extensions),"copied extended sweep")
        extensions.append(suffix)
        key=tuple(e["window"]["ns"] for e in row["events"])
        require(all(sum(a==b for a,b in zip(key,other))<9 for other in seen_windows),
                "copied terminal intervals")
        seen_windows.append(key)
    history=original("token-1")["rows"]
    nonces={row["nonce"] for row in history}
    ids={(row["port"],row["ns"]) for row in history}
    def span(row):
        return row["ns"],tuple((e["start"],e["end"]) for e in row["events"])
    clocks={span(r) for r in history}
    traces={times for _,times in clocks if times}
    for row in data["clients"]:
        require(row["nonce"] not in nonces and (row["port"],row["ns"]) not in ids,"copied boundary trial")
        signature=span(row)
        require(signature not in clocks and signature[1] not in traces,"copied boundary timing")
        clocks.add(signature)
        if signature[1]:
            traces.add(signature[1])
        nonces.add(row["nonce"])
        ids.add((row["port"],row["ns"]))


def service(row):
    result=server.review(row)
    if row["actor"]=="coaptic":
        # Retain the original capacity contract and its first-reply scope.
        # Its observations are nested in the present schedule, not new trials.
        prefix=[{k:e[k] for k in ("tx","rx","ns")} for e in row["events"][:6]]
        profile="wide" if row["profile"]=="wide" else "default"
        result["capacity"]=capacity.grade(profile,dict(events=prefix,result=result["initial"]))
    return result


def client_result(row):
    result=boundary.outcome(row)
    # The retained probe loops until one whole UDP wait after it saw
    # process exit. Do not credit a premature no-packet refusal.
    last=row["events"][-1]["end"] if row["events"] else 0
    require(row["killed"] or row["ns"]-last>=POLICY["drain_ns"],"short post-exit drain")
    return result


def check(data,prior):
    meta=data["plan"]
    require(meta["policy"]==POLICY and "interrupted" not in data,"different or interrupted plan")
    require([(r["actor"],r["profile"]) for r in data["servers"]]==server.SERVERS
            and [(r["client"],r["length"]) for r in data["clients"]]==CLIENTS,"wrong token schedule")
    for row in data["servers"]:
        actor,profile=row["actor"],row["profile"]
        images=meta["hashes"] if profile=="wide" else meta["proof"]["images"]
        require(row["binary"]==images[actor] and row["result"]==service(row),"changed server evidence")
    for row in data["clients"]:
        require(row["binary"]==meta["hashes"][row["client"]] and row["result"]==client_result(row),
                "changed client evidence")
    require(set(data["spans"])==dict(files(data)).keys(),"missing spans")
    end=0
    for name,row in files(data):
        a,b=data["spans"][name]
        require("interruption" not in row and type(a) is type(b) is int and type(row["ns"]) is int
                and end<=a<b<=data["elapsed_ns"] and b-a>=row["ns"]>0,"impossible trial clock")
        end=b
    require(data["elapsed_ns"]<=POLICY["max_ns"],"exceeded budget")
    check_time(dict(data,uploads=[dict(elapsed_ns=r["ns"]) for _,r in files(data)],isolation={}))
    compare_times(data,prior)


def verify(out,plan,receipt,prior):
    if plan["observer"]==ACQUIRED:
        require(receipt==SEALED,"changed frozen token receipt")
    require(digest(out/"record.json")==receipt and read(out/"plan.json")==plan,"changed plan or digest")
    data=read(out/"record.json")
    require(data["plan"]==plan,"wrong sources")
    check(data,prior)
    names=set()
    for name,row in files(data):
        require(read(out/name)==row and digest(out/name)==data["captures"][name],"changed slot "+name)
        names.add(name)
    require({p.name for p in out.iterdir()}==names|{"plan.json","record.json"}
            and set(data["captures"])==names and len(names)==17
            and sum(p.stat().st_size for p in out.iterdir())<=POLICY["max_bytes"],"incomplete census")
    return data


def report(data):
    for row in data["servers"]:
        print(row["actor"],row["profile"]," ".join(str(v["code"] or v["outcome"]) for v in row["result"]["results"]))
    print("client trials",dict(Counter(r["result"]["status"] for r in data["clients"])))


def acquire(paths,settings,out,prior):
    meta,base,roles=settings
    build.src.clean(build.src.SUITE,meta["observer"])
    out.mkdir()
    save(out/"plan.json",meta)
    data=dict(plan=meta,servers=[],clients=[],captures={},spans={},started=datetime.now(timezone.utc).isoformat())
    begin=clock()
    interrupted=[]

    def run(name,group,row,collect):
        a=clock()-begin
        try:
            collect(row)
        except (OSError,ValueError,server.window.b.Blocked,server.wire.Mismatch,boundary.subprocess.TimeoutExpired) as ex:
            row["interruption"]=type(ex).__name__
            interrupted.append(name)
        finally:
            data["spans"][name]=[a,clock()-begin]
            save(out/name,row)
        data[group].append(row)
        data["captures"][name]=digest(out/name)
        print(name,"OPEN" if name in interrupted else "captured",flush=True)
        require(clock()-begin<=POLICY["max_ns"],"campaign budget")

    def collect_server(row):
        server.trial(row,commands[row["actor"]])
        row["result"]=service(row)
    for i,(actor,profile) in enumerate(server.SERVERS):
        commands,images=(roles,meta["hashes"]) if profile=="wide" else (base,meta["proof"]["images"])
        row=dict(actor=actor,profile=profile,binary=images[actor])
        run(f"server-{i:02}.json","servers",row,collect_server)
    for i,(actor,n) in enumerate(CLIENTS):
        run(f"client-{i:02}.json","clients",dict(binary=meta["hashes"][actor]),
            lambda r:r.update(boundary.probe(roles[actor],actor,n)))
    data.update(elapsed_ns=clock()-begin,finished=datetime.now(timezone.utc).isoformat())
    if interrupted:
        save(out/"interrupted.json",dict(data,interrupted=interrupted))
        raise ValueError("open observations "+str(interrupted))
    save(out/"record.json",data)
    receipt=digest(out/"record.json")
    print("Retain separately",receipt,flush=True)
    require(inputs(*paths)[0]==meta,"changed images during run")
    build.src.clean(build.src.SUITE,meta["observer"])
    report(verify(out,meta,receipt,prior))


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("stage",type=Path)
    cli.add_argument("roles",type=Path)
    cli.add_argument("receipt")
    cli.add_argument("previous",type=Path)
    cli.add_argument("out",type=Path)
    mode=cli.add_mutually_exclusive_group()
    mode.add_argument("--preflight",action="store_true")
    mode.add_argument("--verify")
    opt=cli.parse_args()
    paths=opt.stage.resolve(),opt.roles.resolve(),opt.receipt
    prior=baseline(opt.previous)
    settings=inputs(*paths,read(opt.out/"plan.json")["observer"] if opt.verify else None)
    compare_times(dict(servers=[],clients=[]),prior)
    if opt.verify:
        report(verify(opt.out,settings[0],opt.verify,prior))
    elif opt.preflight:
        print(settings[0]["proof"]["versions"],len(server.SERVERS),len(CLIENTS))
    else:
        acquire(paths,settings,opt.out,prior)
