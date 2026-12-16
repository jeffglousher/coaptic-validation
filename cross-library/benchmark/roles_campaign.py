"""Bounded terminal PUT checks and overlapping native client trials on clean adapters."""
import argparse
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import current_upload
from fresh_sources import digest, read, save
from replay import require
import roles_clients as clients
import roles_upload as uploads
from roles_upload import build, u
import roles_window as w
from roles_window import clock

POLICY = dict(id="terminal-1",upload=w.POLICY,clients=clients.POLICY,
              schedule=[list(t) for t in u.plan()], max_bytes=6*1024**2,max_ns=600*w.NS,
              baseline=current_upload.REVIEWED_RECEIPT,
              decision="Fresh, single attempts. Keep prior observations. Unclassified interruptions "
              "leave the slot open. Never reuse trials across stages. No endpoint qualification.")
ACQUIRED="a64a69f961c254dbbd846328ca10ab4f7f80622f"
SEALED="8ce251234f5717e8bad18421e6523d06234e4f7ba9f56a56a243dbdfeff1d169"
FROZEN_DRIVER="ceff1aab5a867e3a769438fdb4cd34616c02f58b4360baabdbf23c1ce9ce2ebc"
FROZEN_READERS={
    "roles_clients":"ee158eaf603c441da726691544c8f31ef3abed0b7a10d4bf099032ea6f209901",
    "roles_window":"6087cfa0f10e64314075cf97bbfef8f41a42074f35ee4baa1975edde99d324b0",
}
MODULES=(clients,clients.peers,clients.candidate,clients.peers.o,w,uploads)


def inputs(stage,folder,seal,observer=None):
    commands,base=uploads.inputs(stage,folder,seal,observer)
    images=read(folder/"build.json")["images"]
    tag={k:[str(folder/"bin"/(name+".exe"))] for k,name in clients.IMAGES.items()}
    hashes={k:images[name] for k,name in clients.IMAGES.items()}
    script=stage/"suite/cross-library/peers/tag_aiocoap.py"
    tag["aiocoap"]=[commands["aiocoap"][0],"-B",str(script)]
    hashes["aiocoap"]=base["hashes"]["aiocoap"]
    require(digest(script)==read(folder/"plan.json")["inputs"]["python"][script.name],"changed tag client")
    versions={k:build.src.run(stage,*cmd,"version",timeout=10) for k,cmd in tag.items()}
    require(versions==u.VERSIONS,"different overlap versions")
    readers={m.__name__:build.pins.code_hash(Path(m.__file__)) for m in MODULES}
    plan=dict(policy=POLICY,source=base,readers=readers,driver=build.pins.code_hash(Path(__file__)),
              tag_images=hashes,tag_script=digest(script),tag_versions=versions)
    if observer==ACQUIRED:
        plan.update(driver=FROZEN_DRIVER,readers={**readers,**FROZEN_READERS})
    return commands,tag,plan


def names(data):
    for i,row in enumerate(data["uploads"]):
        yield f"put-{i:02}.json",row
    for name in clients.TRIALS:
        yield name+".json",data["clients"][name]


def archived_clients():
    release=current_upload.release

    def get(name):
        return release.pinned(name,(release.ROOT/(name+".json")).read_bytes())

    return {**get("tag-pairs-1")["rows"],"coaptic":get("tagged-1")["row"]}


def independent_clients(rows):
    # A packet sequence may be deterministic. A copied clock sequence
    # cannot establish a new observation, even for the brief admission stop.
    seen=[]
    for row in (*archived_clients().values(),*rows.values()):
        trace=row["trace"]
        intervals=tuple(e["end"]-e["start"] for e in trace)
        ends=tuple(e["end"] for e in trace)
        require(len(trace)>=5,"short client trace")
        for prior in seen:
            for a,b in zip((intervals,ends),prior):
                if len(a)==len(b):
                    require(sum(x==y for x,y in zip(a,b))*4 < 3*len(a),"copied tag client timings")
        seen.append((intervals,ends))


def independent_uploads(earlier,prior,data):
    records=[current_upload.original(),earlier,prior]
    current_upload.independent_intervals(dict(
        uploads=[r for a in records for r in a["uploads"]]+data["uploads"],
        isolation={str(i)+k:v for i,a in enumerate(records) for k,v in a["isolation"].items()}))


def unique_windows(rows):
    seen=[]
    for r in rows:
        require("interruption" not in r,"interrupted slot cannot be graded")
        require(r["window"] not in seen,"copied closing window")
        seen.append(r["window"])


def check(data,prior,earlier):
    require("interrupted" not in data,"interrupted campaign")
    unique_windows(r for _,r in names(data))
    plan=data["plan"]
    require(plan["policy"]==POLICY and prior["plan"]["build"]==plan["source"]["build"]
            and prior["hashes"]==plan["source"]["hashes"],"mixed campaign")
    require([[r["client"],r["server"]] for r in data["uploads"]]==POLICY["schedule"]
            and set(data["clients"])==set(clients.TRIALS),"missing or reordered slots")
    independent_uploads(earlier,prior,data)
    clients.peers.independent(data["clients"])
    independent_clients(data["clients"])
    elapsed,previous=[],0
    for key,row in names(data):
        if key.startswith("put-"):
            verdict=w.review(row,plan["source"]["hashes"])
            active=row["elapsed_ns"]
        else:
            verdict=clients.validate(key[:-5],row,plan["tag_images"])
            active=row["trace"][-1]["end"]
        start,end=row["start_ns"],row["end_ns"]
        require(type(start) is type(end) is int and previous<=start<end<=data["elapsed_ns"]
                and active+row["window"]["ns"]<=end-start,"impossible trial time")
        require(row["verdict"]==verdict,"incorrect terminal verdict")
        elapsed.append(dict(elapsed_ns=end-start))
        previous=end
    uploads.check_time(dict(data,uploads=elapsed,isolation={}))


def verify(folder,plan,seal,prior,earlier):
    if plan["source"]["observer"]==ACQUIRED:
        require(seal==SEALED,"replaced terminal release")
    require(digest(folder/"record.json")==seal and read(folder/"plan.json")==plan,
            "different campaign or receipt")
    data=read(folder/"record.json")
    require(data["plan"]==plan,"different sources")
    expected={"record.json","plan.json"}
    for name,row in names(data):
        path=folder/name
        require(name not in expected and read(path)==row and digest(path)==data["captures"][name],
                "missing or changed capture")
        expected.add(name)
    require(len(expected)==38 and set(data["captures"])==expected-{"record.json","plan.json"}
            and expected=={p.name for p in folder.iterdir()}
            and sum(p.stat().st_size for p in folder.iterdir())<=POLICY["max_bytes"],"wrong capture census")
    check(data,prior,earlier)
    return data


def counts(data):
    print("Uploads",dict(Counter(r["verdict"]["status"] for r in data["uploads"])))
    print("Clients",{k:r["verdict"]["status"] for k,r in data["clients"].items()})
    print("Trailing packets",sum(len(row["window"]["extra"]) for _,row in names(data)))


def acquire(paths,params,folder,prior,earlier):
    commands,tag,plan=params
    observer=plan["source"]["observer"]
    build.src.clean(build.src.SUITE,observer)
    folder.mkdir()
    save(folder/"plan.json",plan)
    data=dict(plan=plan,uploads=[],clients={},captures={},started=datetime.now(timezone.utc).isoformat())
    start=clock()

    interrupted=[]

    def attempt(name,row,fn,*args):
        row["start_ns"]=clock()-start
        try:
            fn(*args)
        except (ValueError, OSError, clients.queue.Empty, clients.subprocess.TimeoutExpired,
                w.wire.Mismatch, w.b.Blocked) as exc:
            row["interruption"]=type(exc).__name__
            interrupted.append(name)
        finally:
            row["end_ns"]=clock()-start
            save(folder/name,row)
        data["captures"][name]=digest(folder/name)
        print(name,"OPEN" if "interruption" in row else row["verdict"]["status"],flush=True)
        require(clock()-start<=POLICY["max_ns"],"campaign budget")

    for i,(a,b) in enumerate(POLICY["schedule"]):
        row=dict(client=a,server=b)
        attempt(f"put-{i:02}.json",row,w.upload,row,commands,plan["source"]["hashes"])
        data["uploads"].append(row)
    for name in clients.TRIALS:
        row={}
        attempt(name+".json",row,clients.capture,name,row,tag,plan["tag_images"])
        data["clients"][name]=row
    data.update(elapsed_ns=clock()-start,finished=datetime.now(timezone.utc).isoformat())
    if interrupted:
        save(folder/"interrupted.json",dict(interrupted=interrupted,**data))
        raise ValueError("unclassified slots remain open: "+str(interrupted))
    save(folder/"record.json",data)
    seal=digest(folder/"record.json")
    print("Retain separately",seal,flush=True)
    require(inputs(*paths)[2]==plan,"inputs changed during acquisition")
    build.src.clean(build.src.SUITE,observer)
    counts(verify(folder,plan,seal,prior,earlier))


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("stage",type=Path)
    cli.add_argument("roles",type=Path)
    cli.add_argument("build")
    cli.add_argument("out",type=Path)
    cli.add_argument("--previous",type=Path,required=True,help="Separately sealed atomic-2 directory")
    mode=cli.add_mutually_exclusive_group()
    mode.add_argument("--verify")
    mode.add_argument("--preflight",action="store_true")
    args=cli.parse_args()
    paths=(args.stage.resolve(),args.roles.resolve(),args.build)
    observer=read(args.out/"plan.json")["source"]["observer"] if args.verify else None
    params=inputs(*paths,observer)
    base=dict(params[2]["source"],observer=uploads.ACQUIRED)
    prior=uploads.verify(paths[1]/"upload-1",base,uploads.ORIGINAL)
    path=args.previous/"record.json"
    require(digest(path)==POLICY["baseline"],"wrong previous upload baseline")
    earlier=read(path)
    current_upload.verify_wire(earlier)
    independent_uploads(earlier,prior,{"uploads":[]})
    if args.verify:
        counts(verify(args.out,params[2],args.verify,prior,earlier))
    elif args.preflight:
        print(params[2]["tag_versions"],len(POLICY["schedule"]),len(clients.TRIALS))
    else:
        acquire(paths,params,args.out,prior,earlier)
