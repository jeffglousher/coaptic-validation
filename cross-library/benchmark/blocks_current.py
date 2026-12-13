"""Current candidate and plgd comparison. Preserve the original driver and scheduling policy."""
import argparse
from datetime import datetime,timezone
from hashlib import sha256
import gzip
import json
from pathlib import Path
import platform
import sys

import blocks_build as build
import check_long_blocks as check
import long_blocks as run
from long_blocks import b,require
import plgd_loss as go

RUST="fc781eeab0782366f06ca87fbb79040a3e996eee91e3353117924c65b832927a"
BUILD="e23d22f667f89dcfe34b0ca16f1b92bb8136b2fef50a3c5c646917a4a2fd5917"
POLICY=dict(run.POLICY,id="WIN-BLOCK2-12S-CURRENT",
    changes="Coaptic dc685f9 (6b539f1 changes PLAN.md only) and the plgd 3.9.2 server. "
            "Same five roles, original C, coap-rs and Python programs. No pooling or attribution across campaigns.",
    controls="Retain original timing and tick guards. Require all six scheduled windows per compared arm "
             "and identical Coaptic repeat, and signed cycle agreement for a diagnostic CPU direction. "
             "Report every direction as unresolved if schedule, provenance, completion or controls fail.",
    storage="One attempt per window. Compressed wire limit 2 MiB per window, 48 MiB total campaign. "
            "Retain any failure and verified prefix. Eight preflight groups per arm have no timing credit.")


def expected(base):
    data=run.evidence(base)
    data["hashes"].update(coaptic=RUST,repeat=RUST)
    data["hashes"][go.KEY]=go.EXE
    data["versions"][go.KEY]=go.VERSION
    data.update(core=build.CORE,checkout=build.CHECKOUT,builds=["build.json","../go-loss-392.json",
                "../../results.json#/five_server/inputs","../../results.json#/candidate_common/implementations"])
    return data


def sources():
    return {**run.sources(),**{Path(m.__file__).name:run.observe_peer.digest(Path(m.__file__))
            for m in (build,go,check)},Path(__file__).name:run.observe_peer.digest(Path(__file__))}


def identity(commands,base,build_path):
    spec=expected(base)
    require(b.digest(build_path)==BUILD and b.digest(build_path.parent/"build.log")==
            json.loads(build_path.read_bytes())["log"],"changed build receipt")
    require({k:b.digest(Path(cmd[0])) for k,cmd in commands.items()}==spec["hashes"],"image change")
    require(run.observe_peer.digest(go.ADAPTER)==go.SOURCE and
            b.capture([*commands[go.KEY],"version"])==go.VERSION,"Go adapter or package changed")
    peer=json.loads(b.capture([commands["aiocoap"][0],"-I","-B","-c",run.PROBE]))
    require(peer==["0.4.16",run.observe_peer.PACKAGE_SHA256,sys.version]
            and b.digest(commands["aiocoap"][-1])==
            base["candidate_common"]["implementations"]["aiocoap"]["bundled_adapter_source_sha256"]
            and b.capture(commands["aiocoap"]+["version"])=="0.4.16","Python peer mismatch")
    meta=run.observe_peer.identity()
    require(sys.platform=="win32" and meta["suite"] and not meta["dirty"],"clean Windows source required")
    return dict(**spec,suite=meta["suite"],sources=sources(),driver=meta["executable_sha256"],
                python=sys.version,psutil=run.psutil.__version__,os=platform.platform(),cpu=platform.processor(),
                cpus=run.psutil.cpu_count(),package=peer[1],worker=b.digest(Path(sys._base_executable)))


def capture(stage,native,folder,pilot):
    base=run.load_archive()
    current=stage/"blocks-dc685f9-1"
    binary=current/"coaptic-udp.exe"
    commands={"coaptic":[binary],"repeat":[binary],"libcoap":[native/"common-libcoap.exe"],
              "go-coap":[stage/"plgd-392/common-coap.exe"],"coap-rs":[stage/"five-release/fixed-rs.exe"],
              "aiocoap":[Path(sys._base_executable),"-I","-B",b.PEERS/"aiocoap_peer.py"]}
    receipt=current/"build.json"
    inputs=identity(commands,base,receipt)
    count=8 if pilot else run.N
    schedule=run.order()[:6] if pilot else run.order()
    folder.mkdir()
    with (folder/"build.json").open("xb") as f:
        f.write(receipt.read_bytes())
    run.save(folder/"plan.json",dict(policy=POLICY,plan=schedule,count=count,diagnostic=pilot,
             inputs=inputs,started=datetime.now(timezone.utc).isoformat()))
    reader=run.five.windows_cycle_reader()
    hashes=[]
    used=set()
    total=0
    for i,(turn,actor) in enumerate(schedule):
        row=dict(index=i,actor=actor,round=turn,binary=inputs["hashes"][actor],complete=False)
        trace=bytearray()
        try:
            run.measure(commands[actor],reader,row,trace,count)
            for port in row["ports"]:
                pair=(row["server_port"],port)
                require(pair not in used,"reused association")
                used.add(pair)
            row["complete"]=True
        except (ValueError,run.wire.Mismatch,OSError,b.Blocked,run.psutil.Error) as exc:
            row["error"]=type(exc).__name__+" "+str(exc)[:120]
        data=gzip.compress(trace,compresslevel=3,mtime=0)
        total+=len(data)
        require(len(data)<=2*1024**2 and total<=47*1024**2,"wire budget")
        (folder/f"{i:02}.bin.gz").write_bytes(data)
        row["wire"]=sha256(data).hexdigest()
        path=folder/f"{i:02}.json"
        run.save(path,row)
        hashes.append(b.digest(path))
        print(i,actor,row.get("error","complete"),len(data),flush=True)
        if pilot:
            require(row["complete"] and check.grade(row,bytes(trace),inputs["cpus"],count)["verified"]==16,
                    "preflight failed")
    require(identity(commands,base,receipt)==inputs,"acquisition drift")
    run.save(folder/"finish.json",dict(digests=hashes,plan=b.digest(folder/"plan.json"),
             finished=datetime.now(timezone.utc).isoformat()))
    print("Finished",b.digest(folder/"finish.json"),total,flush=True)


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    for key in ("stage","native","folder"):
        parser.add_argument(key,type=Path)
    parser.add_argument("--pilot",action="store_true")
    capture(**vars(parser.parse_args()))
