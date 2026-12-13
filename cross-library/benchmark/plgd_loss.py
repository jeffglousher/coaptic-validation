"""Re-run the five original second-request drops with only the Go client rebuilt."""
from datetime import datetime,timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys

import go_block_loss as loss
from go_block_loss import b, o, require
import plgd_native as go

KEY="go-coap"
VERSION="3.9.2"
ROOT=Path(__file__).parent/"evidence/windows-20261211/extended"
EXE="628d52a300ec3aa36d5b5e547979bafe3f99d8074707e8b532780d80ccfe2b92"
SOURCE="c5e4fcf8a5c96ea8d15cb59d24f3e04502cc833a7de3765f50152c9cbaea0d9d"
ADAPTER=b.SUITE.parent/"tools/benchmark/peers/go/cmd/common-coap/main.go"
BUILD={k:go.POLICY[k] for k in ("version","commit","module","sum","go","flags","env")}
POLICY=dict(loss.POLICY,client="plgd-"+VERSION,
            procedure=loss.POLICY["procedure"].replace("Use original five binaries.",
                "Retain all four origin binaries. Rebuild only the Go client at 3.9.2."),
            limits="One native invocation per server. "+loss.POLICY["limits"].split(". ",1)[1])


def environment(base):
    doc=loss.expected(base)
    doc["versions"][KEY]=VERSION
    doc["binaries"][KEY]=EXE
    require(o.digest(ADAPTER)==SOURCE,"changed common Go adapter")
    return dict(**{**doc,"policy":POLICY},build=BUILD,source=SOURCE,collector=o.digest(Path(__file__)))


def verify(doc,base,suite):
    for k,v in environment(base).items():
        require(go.encoded(doc[k])==go.encoded(v),"unexpected loss profile "+k)
    require(doc["suite"]==suite and list(doc["rows"])==list(loss.ORIGINS),"wrong source or roster")
    prior=0
    marks=set()
    for name,row in doc["rows"].items():
        require(row["origin"]==name and row["server_sha256"]==doc["binaries"].get(name)
                and set(row)=={"trace","start","origin","server_sha256","ports","stop","exit","verdict"}
                and type(row["start"]) is type(row["stop"]) is int and prior<row["start"]<row["stop"]
                and row["stop"]-row["start"]>=row["trace"][-1]["end"],"changed origin or timeline")
        prior=row["stop"]
        key=row["trace"][0]["value"]
        require(key not in marks,"reused first request")
        marks.add(key)
        require(go.encoded(loss.replay(name,row))==go.encoded(row["verdict"]),"changed loss outcome")
    a,z=(datetime.fromisoformat(doc[k]) for k in ("started","finished"))
    require(a.tzinfo==z.tzinfo==timezone.utc and (z-a).total_seconds()*1e9+1_000_000>=
            prior-doc["rows"]["reference"]["start"],"short campaign")


def inputs(stage,current,base):
    commands={k:[stage/(v+".exe")] for k,v in loss.PROGRAMS.items()}
    commands[KEY]=[current/"common-coap.exe"]
    python=Path(sys._base_executable)
    commands["aiocoap"]=[python,"-I","-B",b.PEERS/"aiocoap_peer.py"]
    require(not b.git(b.SUITE,"status","--porcelain"),"uncommitted suite")
    suite=b.git(b.SUITE,"rev-parse","HEAD")
    profile=environment(base)
    for key,cmd in commands.items():
        require(b.digest(cmd[0])==profile["binaries"][key],"wrong peer "+key)
    require(b.capture(commands[KEY]+["version"])==VERSION and
            b.capture(commands["aiocoap"]+["version"])==profile["versions"]["aiocoap"]
            and b.digest(commands["aiocoap"][-1])==profile["adapter"],"adapter or version mismatch")
    root=Path(b.capture([python,"-I","-B","-c","import aiocoap;print(aiocoap.__file__)"])).parent
    files={p.relative_to(root).as_posix():o.digest(p) for p in sorted(root.rglob("*.py"))}
    require(sha256(json.dumps(files,sort_keys=True).encode()).hexdigest()==profile["package_sha256"],
            "changed Python origin")
    for f in ("go.mod","go.sum"):
        require(o.digest(go.MODULE/f)==o.digest(current/f),"unexpected dependency lock")
    output=subprocess.check_output([os.environ["GO_TOOL"],"version","-m",commands[KEY][0]],text=True)
    lines=output.splitlines()
    require(lines[0].endswith(": go1.26.9") and
            "\tdep\t"+BUILD["module"]+"\tv"+VERSION+"\t"+BUILD["sum"] in lines,"wrong Go build")
    return commands,dict(**profile,suite=suite,compiler=["common-coap.exe: go1.26.9",*lines[1:]],
                         python=sys.version,driver_sha256=b.digest(Path(sys.executable)))


def collect(stage,current,path):
    base=loss.load_archive()
    commands,meta=inputs(stage,current,base)
    doc=dict(**meta,rows={},started=datetime.now(timezone.utc).isoformat())
    incomplete=path.with_suffix(".partial.json")
    require(not path.exists() and not incomplete.exists(),"new output required")
    try:
        for name in loss.ORIGINS:
            row=doc["rows"][name]=dict(trace=[],start=loss.clock(),origin=name,
                                       server_sha256=doc["binaries"].get(name))
            loss.capture(name,commands,row)
            row["stop"]=loss.clock()
            print(name,row["verdict"],flush=True)
        doc["finished"]=datetime.now(timezone.utc).isoformat()
        require(inputs(stage,current,base)==(commands,meta),"changed inputs")
        verify(doc,base,meta["suite"])
    except Exception as exc:
        for row in doc["rows"].values():
            row.pop("server_stderr",None)
        with incomplete.open("x",encoding="utf8") as out:
            json.dump(dict(**doc,issue=type(exc).__name__),out)
        raise
    with path.open("x",encoding="utf8",newline="\n") as out:
        json.dump(doc,out,indent=2)
        out.write("\n")


if __name__=="__main__":
    collect(*map(Path,sys.argv[1:]))
