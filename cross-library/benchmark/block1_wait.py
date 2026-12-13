"""Compare socket readiness and fixed sleeping at identical two-upload capacity."""
import argparse
from datetime import datetime,timezone
import json
import os
from pathlib import Path

import block1_slots as slots
from block1_slots import b,build,clock,now,pair,require,retry,wire,x
from block1_wait_build import WAIT

BUILD="b8c5f58fa815a77563041df441a034c9549034d672c467b09260a7d511dab9f2"
ARMS=("coaptic","libcoap","go-coap","sleep","aiocoap","coap-rs","repeat","sleep-repeat")
MODES={"coaptic":"ready","repeat":"ready","sleep":"two","sleep-repeat":"two"}
POLICY=dict(pair.POLICY,id="WIN-BLOCK1-WAIT",max_bytes=5*1024**2,
            schedule=pair.POLICY["schedule"].replace("Six balanced rotations of five original upload servers and the identical Coaptic repeat.",
                "Eight balanced rotations. Four unchanged peers, readiness, fixed sleep and both identical repeats."),
            acceptance="Compare worst scheduled group (nearest rank p99 among ten) per two-slot window. "
            "Verify every effect and strict signal. No missed 125 ms deadlines. Require the same sign for "
            "all eight paired p99 differences and each magnitude strictly above the largest within-round "
            "difference between identical repeats in either mode. Include all observations. No CPU rank.",
            control="Same executable, two fixed incoming slots, one mode sleeps 1 ms per poll. "
            "The other waits for readability or next App deadline. Capture observed Coaptic worker arguments.")


def order():
    return [[r,ARMS[(r+i)%8]] for r in range(8) for i in (0,1,7,2,6,3,5,4)]


def inputs(stage):
    suite=b.git(b.SUITE,"rev-parse","HEAD")
    commands,doc=retry.pin(stage,suite,False)
    root=stage/"upload-wait-1"
    exe=root/(build.NAME+".exe")
    path=root/"build.json"
    require(b.digest(path)==BUILD,"changed readiness build")
    info=json.loads(path.read_bytes())
    require(info["control"]==slots.BUILD and info["source"]==x.c.observe.digest(build.SOURCE)
            and info["binary"]==b.digest(exe) and info["log"]==b.digest(root/"build.log")
            and info["udp_wait"]==x.c.observe.digest(WAIT) and
            info["sizes"]=={k:int(b.capture([exe,k,"size"])) for k in ("one","two","ready")} and
            info["core"]==b.git(b.SUITE.parent/"coaptic-benchmark-source","rev-parse","HEAD") and
            not b.git(b.SUITE.parent/"coaptic-benchmark-source","status","--porcelain"),"different setup")
    commands.update({arm:[exe,mode] for arm,mode in MODES.items()})
    active={**doc["inputs"],"server":{**doc["inputs"]["server"],"coaptic":info["binary"]},"core":info["core"]}
    sources={p.name:x.c.observe.digest(p) for p in map(Path,(__file__,slots.__file__,pair.__file__,
                                                             clock.__file__,retry.__file__))}
    return commands,dict(suite=suite,reference=doc,build=info,active=active,source=sources,policy=POLICY)


def candidate_inputs(stage):
    import block1_refusal as matched
    commands,doc=matched.inputs(stage,reuse=True)
    old=stage/"upload-wait-1/build.json"
    require(b.digest(old)==BUILD,"wrong wait control")
    ref=json.loads(old.read_bytes())
    info=doc["builds"]["new"]
    active=dict(matched.target(doc,"new-two")[1],core=info["core"])
    exe=commands["new-two"][0]
    require(ref["udp_wait"]==x.c.observe.digest(WAIT) and info["control"]==BUILD
            and ref["sizes"]==info["sizes"] and info["binary"]==active["server"]["coaptic"]
            and info["sizes"]["two"]==info["sizes"]["ready"],"different readiness path")
    commands.update({arm:[exe,mode] for arm,mode in MODES.items()})
    sources={p.name:x.c.observe.digest(p) for p in map(Path,(__file__,matched.__file__,slots.__file__,
                                                             pair.__file__,clock.__file__,retry.__file__))}
    return commands,dict(suite=doc["suite"],reference=doc["reference"],build=info,active=active,
                         source=sources,policy=POLICY)


def capture(stage,out,pilot,candidate=False):
    require(not out.exists() and not out.resolve().is_relative_to(b.SUITE.parent),"new private directory required")
    identify=candidate_inputs if candidate else inputs
    commands,meta=identify(stage)
    schedule=order()[:8] if pilot else order()
    out.mkdir()
    clock.save(out/"plan.json",dict(**meta,order=schedule,pilot=pilot,started=datetime.now(timezone.utc).isoformat()))
    cycles=clock.five.windows_cycle_reader()
    hashes=[]
    total=0
    for index,(turn,arm) in enumerate(schedule):
        row=dict(index=index,round=turn,actor=arm,events=[],start=now())
        def reader(pid):
            # Observe once on the actual server process before the idle interval.
            if arm in MODES and pid!=os.getpid() and "mode" not in row:
                args=clock.psutil.Process(pid).cmdline()
                require(args[1:]==[MODES[arm],"serve"],"wrong running mode")
                row.update(mode=args[1],observed_worker=pid)
            return cycles(pid)
        try:
            pair.measure(row,commands[arm],"coaptic" if arm in MODES else arm,meta["active"],reader)
            if arm in MODES:
                require(row.get("observed_worker")==row["binding"]["worker"],"different observed worker")
            row["complete"]=True
        except (ValueError,wire.Mismatch,OSError,b.Blocked,clock.psutil.Error) as exc:
            row.update(complete=False,error=type(exc).__name__+" "+str(exc)[:100])
        row["end"]=now()
        path=out/f"{index:02}.json"
        with path.open("x",encoding="utf8",newline="\n") as stream:
            json.dump(row,stream,sort_keys=True,allow_nan=False,separators=(",",":"))
            stream.write("\n")
        total+=path.stat().st_size
        hashes.append(b.digest(path))
        print(index,arm,len(row["events"]),row.get("error","complete"),flush=True)
        require(total<=POLICY["max_bytes"],"wire budget")
    x.equal(identify(stage)[1],meta,"environment changed")
    clock.save(out/"finish.json",dict(hashes=hashes,plan=b.digest(out/"plan.json"),
               finished=datetime.now(timezone.utc).isoformat()))
    print(b.digest(out/"finish.json"),total,flush=True)


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage",type=Path)
    parser.add_argument("out",type=Path)
    parser.add_argument("--pilot",action="store_true")
    parser.add_argument("--candidate",action="store_true")
    capture(**vars(parser.parse_args()))
