"""Matched Block1 and Request-Tag replay from the clean host image set."""
import argparse
from collections import Counter
from datetime import datetime,timezone
import re
import os
from pathlib import Path
from time import monotonic_ns

import current_upload
import release_inventory
import replay
import roles_build as build
from fresh_sources import digest, read, save
from replay import require
import upload_campaign as existing
from upload_campaign import u

ORIGINAL = "a8fbff762a6196190149a0f85db687975ac78f1bae5202016e8e6794ad80d68a"
ACQUIRED = "d2ab6fb271bb3040c0f7a4d8a100c19a69607558"
ACQUISITION_DRIVER = "bfe3e4ce6f85201c9417bc254c075ad9655fbd96989633fc95431afbf979fd36"
ACQUISITION_RECEIPTS = "49002398410e54b8f7af1717a1ffc522163b93100307b0554ee2d76ab898ff1b"
READERS = (current_upload.release, release_inventory, replay, build)
MODES = ("rotating","stable")
FILES = {"coaptic":"coaptic-upload", "coap-rs":"rs-upload","go-coap":"upload-coap","libcoap":"upload-libcoap"}
POLICY = dict(id="clean-block1-1", upload=u.POLICY, isolation=existing.TAG,
              pairs=[list(t) for t in u.plan()], tags=[[s,m] for s in u.STACKS for m in MODES],
              obligation="One attempt per slot on the exact release adapters. Do not repeat losses or transfer a grade.",
              isolation_limit="Server-side mismatch and resumption only. Tag failure and atomicity are distinct.",
              prior="Compare like slots with the earlier atomic control. Count recovered cases only after full wire review.",
              limits="IPv4 loopback. Application and stock stack. No peer performance or independent backend credit.",
              max_bytes=4*1024*1024, max_ns=600*10**9)


def inputs(stage,folder,seal,observer=None):
    plan, images = build.verify(stage,folder,seal)
    root, exe, env, proof = build.common.context(stage)
    require(proof==plan["inputs"]["proof"],"different common source")
    for key in ("PYTHONPATH","PYTHONDONTWRITEBYTECODE","PYTHONNOUSERSITE","PYTHONUTF8"):
        os.environ[key]=env[key]
    script = root.parent/"peers/upload_aiocoap.py"
    cmds={actor:[str(folder/"bin"/(name+".exe"))] for actor,name in FILES.items()}
    cmds["aiocoap"]=[str(exe),"-B",str(script)]
    hashes={actor:images[name] for actor,name in FILES.items()}
    hashes["aiocoap"]=digest(exe)
    require(hashes["aiocoap"]==proof["images"]["aiocoap"]
            and digest(script)==plan["inputs"]["python"]["upload_aiocoap.py"],"mixed aiocoap identity")
    versions={actor:build.src.run(root,*cmd,"version",env=env,timeout=10) for actor,cmd in cmds.items()}
    require(versions==u.VERSIONS,"changed role versions")
    files=existing.sources()
    for name,pin in files.items():
        source=stage/"suite"/name
        require(source.is_file() and build.pins.code_hash(source)==pin,"different fixture source "+name)
    observer = observer or build.src.run(build.src.SUITE,"git","rev-parse","HEAD")
    require(re.fullmatch(r"[a-f0-9]{40}",observer) and observer!="0"*40,"invalid driver revision")
    meta=dict(policy=POLICY,build=seal,observer=observer,
              driver=build.pins.code_hash(Path(__file__)), receipts=build.pins.code_hash(Path(current_upload.__file__)),
              readers={m.__name__:build.pins.code_hash(Path(m.__file__)) for m in READERS},
              builder=plan["builder"],suite=proof["suite"],core=proof["core"],hashes=hashes,versions=versions,
              source_files=files,package=proof["package"],python_script=digest(script))
    return cmds,meta


def files_for(record):
    for i,row in enumerate(record["uploads"]):
        yield f"upload-{i:02}.json",row
    for actor,mode in POLICY["tags"]:
        yield f"{actor}-{mode}.json",record["isolation"][actor][mode]


def check_time(data):
    # All exchanges are serial. Block timings are nested inside the upload
    # duration. Only the independent tag events are additive.
    elapsed = data["elapsed_ns"]
    wall = [datetime.fromisoformat(data[key]) for key in ("started","finished")]
    require(all(t.tzinfo == timezone.utc for t in wall), "UTC acquisition timestamps required")
    span = wall[1]-wall[0]
    wall_ns = ((span.days*86400+span.seconds)*1_000_000+span.microseconds)*1000
    intervals = [r["elapsed_ns"] for r in data["uploads"]]
    intervals.extend(e["ns"] for variants in data["isolation"].values()
                     for t in variants.values() for e in t["events"])
    require(intervals and all(type(n) is int and n>0 for n in intervals)
            and type(elapsed) is int and sum(intervals) <= elapsed <= POLICY["max_ns"],
            "impossible serial duration")
    # UTC brackets the monotonic interval. Allow one Windows clock tick
    # of quantization but reject zero spans or wall-clock discontinuities.
    require(wall_ns>0 and abs(wall_ns-elapsed) <= 15_625_000,"inconsistent session clocks")


def verify(folder,meta,seal):
    if meta.get("observer")==ACQUIRED:
        require(seal==ORIGINAL,"unrecognized receipt for frozen observer")
        meta=dict(meta,driver=ACQUISITION_DRIVER,receipts=ACQUISITION_RECEIPTS)
        meta.pop("readers")  # First acquisition predates the additional reader manifest.
    require(digest(folder/"record.json")==seal and read(folder/"plan.json")==meta,"different receipt or campaign")
    data=read(folder/"record.json")
    require(data["plan"]==meta and all(data[k]==meta[k] for k in
            ("suite","core","hashes","versions","source_files")),"mixed role sources")
    check_time(data)
    names={"record.json","plan.json"}
    for name,row in files_for(data):
        path=folder/name
        require(name not in names and read(path)==row and digest(path)==data["captures"][name],
                "missing or substituted capture")
        names.add(name)
    require(len(names)==42 and set(data["captures"])==names-{"record.json","plan.json"}
            and names=={p.name for p in folder.iterdir()}
            and sum(p.stat().st_size for p in folder.iterdir())<=POLICY["max_bytes"],"wrong input census")
    # The original two independent readers check raw datagrams and elapsed
    # intervals. A diagnostic never stands in for an observed effect.
    current_upload.verify_wire(data)
    return data


def census(record):
    rows=record["uploads"]
    statuses=lambda seq: dict(Counter(row["result"]["status"] for row in seq))
    return dict(uploads=statuses(rows),pairs=statuses(r for r in rows if u.ORIGIN not in (r["client"],r["server"])),
                tags=statuses(trial for cases in record["isolation"].values() for trial in cases.values()))


def collect(stage,folder,seal,out,preflight):
    cmds,meta=inputs(stage,folder,seal)
    build.src.clean(build.src.SUITE,meta["observer"])
    require(not out.exists(),"use an empty acquisition path")
    if preflight:
        print(meta["versions"],len(POLICY["pairs"]),len(POLICY["tags"]))
        return
    out.mkdir()
    save(out/"plan.json",meta)
    data=dict(plan=meta,policy=u.POLICY,tags=existing.TAG,uploads=[],isolation={},captures={},
              started=datetime.now(timezone.utc).isoformat(),
              **{k:meta[k] for k in ("suite","core","hashes","versions","source_files")})
    start=monotonic_ns()

    def persist(name,row):
        save(out/name,row)
        data["captures"][name]=digest(out/name)
        print(name,row["result"]["status"],flush=True)
        require(monotonic_ns()-start <= POLICY["max_ns"],"session guard")
    for i,(a,b) in enumerate(POLICY["pairs"]):
        row=u.live(a,b,cmds)
        row["binaries"]=existing.pair_hashes(row,meta["hashes"])
        data["uploads"].append(row)
        persist(f"upload-{i:02}.json",row)
    for actor,mode in POLICY["tags"]:
        trial=existing.tag_live(cmds[actor],mode=="stable")
        trial["binary"]=meta["hashes"][actor]
        data["isolation"].setdefault(actor,{})[mode]=trial
        persist(f"{actor}-{mode}.json",trial)
    data.update(elapsed_ns=monotonic_ns()-start,finished=datetime.now(timezone.utc).isoformat())
    save(out/"record.json",data)
    pin=digest(out/"record.json")
    print("Retain separately",pin,flush=True)
    require(inputs(stage,folder,seal)[1]==meta,"changed build during acquisition")
    build.src.clean(build.src.SUITE,meta["observer"])
    print(census(verify(out,meta,pin)))


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("stage",type=Path)
    cli.add_argument("folder",type=Path)
    cli.add_argument("build")
    cli.add_argument("out",type=Path)
    mode=cli.add_mutually_exclusive_group()
    mode.add_argument("--verify")
    mode.add_argument("--preflight",action="store_true")
    args=cli.parse_args()
    paths=(args.stage.resolve(),args.folder.resolve(),args.build)
    if args.verify:
        observer=read(args.out/"plan.json")["observer"]
        print(census(verify(args.out,inputs(*paths,observer=observer)[1],args.verify)))
    else:
        collect(*paths,args.out,args.preflight)
