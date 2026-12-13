"""Keep both current Coaptic capacities in the paired Block1 comparison."""
import argparse
from datetime import datetime,timezone
import json
from pathlib import Path

import block1_paired as pair
import block1_slots_build as build
from block1_paired import b,clock,now,require,retry,wire,x

BUILD="4df43a664d14578945d44045e1fe04c7b2f09abbb03bcd59e2bfc0932230e3e6"
POLICY=dict(pair.POLICY,id="WIN-BLOCK1-SLOTS",
    treatment="Same code for one and two 4096-byte incoming body slots. Two-slot Coaptic and identical "
              "repeat in the six balanced arms. Add one single-slot observation before even rounds and "
              "after odd rounds (zero based). Keep 1 ms sleep after every poll in both versions. "
              "Final single uses the first sender. No inference about recovery of a refused sender. "
              "Record whole inline App bytes separately from process memory. No CPU ranking.")


def order():
    result=[]
    for turn in range(6):
        part=[p for p in clock.order() if p[0]==turn]
        part.insert(0 if turn%2==0 else len(part),[turn,"one"])
        result.extend(part)
    return result


def inputs(stage):
    suite=b.git(b.SUITE,"rev-parse","HEAD")
    commands,meta=retry.pin(stage,suite,False)
    root=stage/"upload-slots-1"
    exe=root/(build.NAME+".exe")
    receipt=root/"build.json"
    require(b.digest(receipt)==BUILD,"unknown build")
    info=json.loads(receipt.read_bytes())
    require(info["core"]==b.git(b.SUITE.parent/"coaptic-benchmark-source","rev-parse","HEAD") and
            not b.git(b.SUITE.parent/"coaptic-benchmark-source","status","--porcelain") and
            info["source"]==x.c.observe.digest(build.SOURCE) and b.digest(exe)==info["binary"] and
            info["log"]==b.digest(root/"build.log") and
            info["sizes"]=={mode:int(b.capture([exe,mode,"size"])) for mode in ("one","two")},
            "mismatched slot treatment")
    commands.update(coaptic=[exe,"two"],one=[exe,"one"])
    active={**meta["inputs"],"server":{**meta["inputs"]["server"],"coaptic":info["binary"]},"core":info["core"]}
    sources={p.name:x.c.observe.digest(p) for p in map(Path,(__file__,build.__file__,pair.__file__,
                                                             clock.__file__,retry.__file__))}
    return commands,dict(suite=suite,reference=meta,build=info,active=active,source=sources,policy=POLICY)


def capture(stage,out,pilot):
    require(not out.exists() and not out.resolve().is_relative_to(b.SUITE.parent),"new private folder required")
    commands,doc=inputs(stage)
    schedule=order()[:7] if pilot else order()
    out.mkdir()
    clock.save(out/"plan.json",dict(**doc,order=schedule,pilot=pilot,started=datetime.now(timezone.utc).isoformat()))
    reader=clock.five.windows_cycle_reader()
    hashes=[]
    total=0
    for index,(turn,arm) in enumerate(schedule):
        actor="coaptic" if arm in ("one","repeat") else arm
        row=dict(index=index,round=turn,actor=arm,events=[],start=now())
        try:
            pair.measure(row,commands["coaptic" if arm=="repeat" else arm],actor,doc["active"],reader)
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
    x.equal(inputs(stage)[1],doc,"environment changed")
    clock.save(out/"finish.json",dict(hashes=hashes,plan=b.digest(out/"plan.json"),
               finished=datetime.now(timezone.utc).isoformat()))
    print(b.digest(out/"finish.json"),total,flush=True)


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage",type=Path)
    parser.add_argument("out",type=Path)
    parser.add_argument("--pilot",action="store_true")
    capture(**vars(parser.parse_args()))
