"""Bind clean Observe clients, frozen stimuli, raw actions and application receipts."""
import argparse
from datetime import datetime,timezone
from pathlib import Path
import re
import secrets
import subprocess
from time import perf_counter_ns as clock

import roles_observe_server as servers
import roles_watch_build as watcher
import roles_watch_io as io
import roles_watch_profile as profile
from roles_observe_server import build,BUILD,roles_upload,fingerprint
from fresh_sources import digest,read,save
from replay import require

WATCH = "db4574a6dcd48a27c2b2b51b05f024466f8bb0834574af71be7a76675ae1870d"
FIRST="9501c6a9009ef0db0857218ce7d00c14bf48e3e4"
FIRST_PIN="0a5b004c4fb0cc7ef12db33e3e99ef9db1a624a8cf38b115a469356fe0f29500"
FIRST_DRIVER="66cbd82615ef707955971f2b32797f8947639874afc0146330e5981e7605a7d0"
FIRST_READERS={"roles_watch_io":"a37a997eeb6a9f1ebb8f1a1babc8373e2dcf5ceb75bd8b88009d1cfd0b719b40",
               "roles_watch_profile":"254b0189d67c5a47f1fa2e742f6fc3f1e278e4eec681d4552343e25c1e0c5f4f"}
CLIENTS={"coaptic":"coaptic-watch","coap-rs":"rs-watch","go-coap":"observe-coap"}
READERS=(io,profile,watcher,servers,servers.o,servers.o.counter,servers.interop,
         servers.wire,servers.b,servers.window,build,roles_upload)


def inputs(stage,roles,folder,observer=None):
    base=folder/"watch-1"
    cplan=watcher.inputs(stage,roles,read(base/"plan.json")["observer"])
    c=watcher.verify(stage,base,cplan,WATCH)
    meta,server_cmd=servers.inputs(stage,roles)
    plan,images=build.verify(stage,roles,BUILD)
    commands={name:[str(roles/"bin"/(key+".exe"))] for name,key in CLIENTS.items()}
    hashes={name:images[key] for name,key in CLIENTS.items()}
    commands["libcoap"]=[str(base/"cbuild/Release"/watcher.PROGRAM)]
    hashes["libcoap"]=c["image"]
    commands["aiocoap"]=server_cmd["aiocoap"]
    hashes["aiocoap"]=meta["hashes"]["aiocoap"]
    for name in CLIENTS:
        require(build.src.run(build.src.SUITE,*commands[name],"version",timeout=10)==meta["proof"]["versions"][name],
                "wrong client version "+name)
    require(set(hashes)==set(servers.SLOTS) and len(set(hashes.values()))==5 and
            all(hashes[k]!=meta["hashes"][k] for k in servers.IMAGES),"substituted client")
    rev=observer or build.src.run(build.src.SUITE,"git","rev-parse","HEAD")
    require(re.fullmatch("[a-f0-9]{40}",rev) and int(rev,16)>0,"bad observer")
    config=dict(policy=profile.POLICY,observer=rev,driver=build.pins.code_hash(Path(__file__)),
                readers={m.__name__:build.pins.code_hash(Path(m.__file__)) for m in READERS},
                hashes=hashes,watch=WATCH,libcoap=cplan,role_build=BUILD,builder=plan["builder"],script=meta["script"],
                proof=meta["proof"],catalog=meta["catalog"])
    if observer==FIRST:
        config["driver"]=FIRST_DRIVER
        config["readers"].update(FIRST_READERS)
    return config,commands,server_cmd


def check(data,out,schedule,script):
    plan=data["plan"]
    policy=plan["policy"]
    require(len(data["rows"])==len(schedule) and data["elapsed_ns"]<=policy["max_ns"],"roster or budget")
    names={"plan.json","record.json"}
    seen=set()
    times=set()
    last=0
    for i,((client,mode),row) in enumerate(zip(schedule,data["rows"],strict=True)):
        name=f"client-{i:02}.json"
        names.add(name)
        require((row["client"],row["mode"])==(client,mode) and row["image"]==plan["hashes"][client]
                and row["nonce"] not in seen and re.fullmatch("[a-f0-9]{32}",row["nonce"]),"wrong identity")
        seen.add(row["nonce"])
        trace=tuple((e["at"],e["end"]) for e in row["events"])
        require(trace and trace not in times,"reused trace")
        times.add(trace)
        start,end=row["span"]
        require(type(start) is type(end) is int and last<=start<end<=data["elapsed_ns"] and
                end-start>=row["ns"]+row["window"]["ns"],"bad timing")
        last=end
        paired="servers" in plan
        require(row.get("target")==plan.get("servers",{}).get(mode),"substituted server")
        require(row["result"]==io.replay(row,script,paired) and digest(out/name)==fingerprint(row),
                "trial outcome or sidecar mismatch")
    roles_upload.check_time(dict(data,isolation={},uploads=[dict(elapsed_ns=r["span"][1]-r["span"][0])
                                                        for r in data["rows"]]))
    require({p.name for p in out.iterdir()}==names and sum(p.stat().st_size for p in out.iterdir())<=policy["max_bytes"],
            "file census or budget")


def verify(out,plan,pin,schedule=profile.SCHEDULE,script=profile.exercise):
    if plan["observer"]==FIRST:
        require(pin==FIRST_PIN,"incorrect initial client receipt")
    require(digest(out/"record.json")==pin and read(out/"plan.json")==plan,"different client receipt")
    data=read(out/"record.json")
    require(data["plan"]==plan,"wrong plan")
    check(data,out,schedule,script)
    return data


def acquire(paths,out,settings,prepare=inputs,schedule=profile.SCHEDULE,script=profile.exercise):
    plan,cmds,server_cmd=settings
    build.src.clean(build.src.SUITE,plan["observer"])
    out.mkdir()
    save(out/"plan.json",plan)
    data=dict(plan=plan,rows=[],started=datetime.now(timezone.utc).isoformat())
    begin=clock()
    for i,(client,mode) in enumerate(schedule):
        row=dict(client=client,mode=mode,image=plan["hashes"][client],nonce=secrets.token_hex(16),events=[])
        server=None
        if "servers" in plan:
            row["target"]=plan["servers"][mode]
            server=server_cmd[mode]
        a=clock()-begin
        try:
            io.capture(row,cmds[client],script,server)
            row["result"]=io.replay(row,script,server is not None)
        except (OSError,ValueError,servers.b.Blocked,servers.wire.Mismatch,AssertionError,subprocess.TimeoutExpired) as ex:
            row["error"]=dict(reason=str(ex)[:256],kind=type(ex).__name__)
        finally:
            row["span"]=[a,clock()-begin]
            save(out/f"client-{i:02}.json",row)
            data["rows"].append(row)
        print(client,mode,row.get("error") or row["result"],flush=True)
        require(clock()-begin<=plan["policy"]["max_ns"],"campaign guard")
    data.update(elapsed_ns=clock()-begin,finished=datetime.now(timezone.utc).isoformat())
    if any("error" in r for r in data["rows"]):
        save(out/"interrupted.json",data)
        raise ValueError("interrupted samples require review")
    save(out/"record.json",data)
    pin=digest(out/"record.json")
    print("Retain separately",pin,flush=True)
    require(prepare(*paths)[0]==plan,"changed campaign inputs")
    build.src.clean(build.src.SUITE,plan["observer"])
    return verify(out,plan,pin,schedule,script)


def main(prepare=inputs,schedule=profile.SCHEDULE,script=profile.exercise):
    cli=argparse.ArgumentParser(description=__doc__)
    for key in ("stage","roles","folder","out"):
        cli.add_argument(key,type=Path)
    group=cli.add_mutually_exclusive_group()
    group.add_argument("--verify")
    group.add_argument("--preflight",action="store_true")
    args=cli.parse_args()
    paths=(args.stage.resolve(),args.roles.resolve(),args.folder.resolve())
    out=args.out.resolve()
    inputs_=prepare(*paths,read(out/"plan.json")["observer"] if args.verify else None)
    if args.preflight:
        print(len(schedule),inputs_[0]["hashes"])
    elif args.verify:
        data=verify(out,inputs_[0],args.verify,schedule,script)
        print([(r["client"],r["mode"],r["result"]["status"]) for r in data["rows"]])
    else:
        acquire(paths,out,inputs_,prepare,schedule,script)


if __name__=="__main__":
    main()
