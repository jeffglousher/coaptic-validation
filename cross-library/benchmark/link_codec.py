"""Independent replay verifier for isolated CoRE Link Format decoder runs."""
import argparse
from collections import Counter
from datetime import datetime
from hashlib import sha256
import json
from pathlib import Path
import re

import fresh_sources as src
import link_probe as probe
import link_vectors as spec
from replay import require
from scope_gate import seal


LABEL="Link codec"
ROOT="#/link_codec/jobs/"
SUITE="ef1dae1623e48a597cc5a22ec38df98ed83c29be"
CORE=src.CANDIDATE
END="61a20d6f6d34c2bbe57d80fd5c9c55d05225724b654a3a48cb78a4aa81115a4f"
SCHEDULE="36d61f62cea4265d4a02dd4e9a6d8183cb1d4fa28280c503e75ea13baba43db8"
FROZEN="3214f3a3440e981048c68aa1f82be8d76bce1a9dec6a4d0a0323dd5eb17ee153"
EVENTS="7eb0f47a3d81221ec1b04051b9164ea343e29535b2600a93866917ca23cf4782"
IMAGES={
    "coaptic":"b79f739f867c92ab3f88fa733d4e48f4f99a9acbf996ab76f7bd1f7c340fa881",
    "coap-lite":"86b946fdbafbfb08ef6488bd2c46c1ccd8e1cc72165b510817880d4381c3b879",
    "aiocoap":"de823d8e96ff4fa98a98859dac9c5654e6fd79cc152ae811a0411317f5bf81be",
}
LINKS={
    LABEL:END,
    LABEL+" schedule":SCHEDULE,
    LABEL+" frozen":FROZEN,
    LABEL+" events":EVENTS,
}
HEX64=re.compile(r"^[0-9a-f]{64}$")
HEX32=re.compile(r"^[0-9a-f]{32}$")


def is_hex(value,pattern):
    return type(value) is str and bool(pattern.fullmatch(value))


def timestamp(value):
    require(type(value) is str and value.endswith("+00:00"),"non-UTC timestamp")
    return datetime.fromisoformat(value)


def check_inputs(inputs):
    require(type(inputs) is dict,"bad inputs metadata")
    require(inputs.get("coaptic")==src.CANDIDATE and inputs.get("aiocoap")==src.AIOCOAP
            and inputs.get("package")==src.AIOSHA and inputs.get("crate")==probe.CRATE
            and inputs.get("crate_sha256")==probe.LOCK and inputs.get("modules")==probe.RUST
            and inputs.get("editions")==probe.EDITIONS,"mismatched pinned codec sources")
    require(is_hex(inputs.get("wheel"),HEX64) and is_hex(inputs.get("python_sha256"),HEX64)
            and type(inputs.get("suite")) is str and len(inputs["suite"])==40
            and type(inputs.get("python")) is str and inputs["python"],"missing toolchain identity")
    compiler=inputs.get("compiler","")
    require(type(compiler) is str and probe.COMPILER in compiler and src.TARGET in compiler,
            "different Rust compiler")
    py_mods=inputs.get("python_modules")
    require(type(py_mods) is dict and set(py_mods)==set(probe.PY)
            and all(is_hex(v,HEX64) for v in py_mods.values()),"unverified Python module digests")
    drivers=inputs.get("drivers")
    require(type(drivers) is dict and set(drivers)==set(probe.FILES)
            and all(is_hex(v,HEX64) for v in drivers.values()),"missing driver digests")


def check_rust(rust):
    require(type(rust) is dict and set(rust)==set(probe.RUST),"missing Rust codec builds")
    for name,build in rust.items():
        require(type(build) is dict and build.get("exit")==0 and build.get("module")==probe.RUST[name]
                and type(build.get("command")) is list and build["command"][:1]==["rustc"]
                and all(is_hex(build.get(k),HEX64) for k in ("adapter","module","image","log")),
                "invalid Rust build receipt "+name)


def summarize(jobs,cases):
    by_peer=Counter()
    cells={}
    for row in jobs:
        key=(row["peer"],row["case"])
        by_peer[row["peer"],row["status"]]+=1
        cells.setdefault(key,[]).append(row)
    matrix=[]
    for case in cases:
        cid=case["case"]
        entry={}
        for peer in spec.PEERS:
            pair=cells.get((peer,cid),[])
            require(len(pair)==2 and {r["repeat"] for r in pair}=={0,1},"incomplete repeat pair")
            statuses=[r["status"] for r in sorted(pair,key=lambda x:x["repeat"])]
            exits=[r["exit"] for r in sorted(pair,key=lambda x:x["repeat"])]
            actuals=[r["actual"] for r in sorted(pair,key=lambda x:x["repeat"])]
            consistent=statuses[0]==statuses[1] and exits[0]==exits[1] and actuals[0]==actuals[1]
            verdict=statuses[0] if consistent else "PARTIAL"
            entry[peer]=dict(verdict=verdict,consistent=consistent,statuses=statuses,
                             exits=exits,actual=actuals[0],positions=[r["index"] for r in pair])
        for peer in spec.UNTESTED:
            entry[peer]=dict(verdict="NOT TESTED",consistent=True,statuses=[],exits=[],actual=[],positions=[])
        matrix.append(dict(case=cid,sha256=case["sha256"],purpose=case["purpose"],peers=entry))
    tallies={peer:{k:by_peer[peer,k] for k in ("PASS","FAIL","BLOCKED") if by_peer[peer,k]} for peer in spec.PEERS}
    return dict(peers=tallies,matrix=matrix)


def receipts(directory):
    return {
        LABEL:directory/"end.json",
        LABEL+" schedule":directory/"schedule.json",
        LABEL+" frozen":directory/"frozen.json",
        LABEL+" events":directory/"events.jsonl",
    }


def verify(directory,*,reviewed=True):
    directory=Path(directory)
    paths=receipts(directory)
    digests={k:src.digest(p) for k,p in paths.items()}
    if reviewed:
        require(digests==LINKS,"unexpected link codec receipt digest")
    end=src.read(paths[LABEL])
    schedule=src.read(paths[LABEL+" schedule"])
    frozen=src.read(paths[LABEL+" frozen"])
    require(end.get("schedule_sha256")==digests[LABEL+" schedule"]
            and end.get("frozen_sha256")==digests[LABEL+" frozen"]
            and end.get("events_sha256")==digests[LABEL+" events"],"end receipt mismatch")
    plan=spec.plan()
    require(schedule.get("plan")==plan and frozen.get("plan")==plan,"schedule plan drift")
    inputs=end.get("inputs")
    require(schedule.get("inputs")==inputs and frozen.get("inputs")==inputs,"input metadata drift")
    check_inputs(inputs)
    rust=frozen.get("rust")
    check_rust(rust)
    tickets=schedule.get("tickets")
    require(tickets==frozen.get("tickets") and type(tickets) is list
            and len(tickets)==len(plan["jobs"])==len(set(tickets))==66
            and all(is_hex(t,HEX32) for t in tickets),"invalid launch tickets")
    lines=paths[LABEL+" events"].read_text(encoding="utf8").splitlines()
    require(len(lines)==len(plan["jobs"])==66,"incomplete events log")
    cases=plan["cases"]
    jobs=[]
    for i,(line,expected,ticket) in enumerate(zip(lines,plan["jobs"],tickets,strict=True)):
        row=json.loads(line)
        require(row.get("index")==expected["index"]==i
                and row.get("repeat")==expected["repeat"]
                and row.get("peer")==expected["peer"]
                and row.get("vector")==expected["vector"]
                and row.get("sha256")==expected["sha256"]
                and row.get("ticket")==ticket,"event schedule mismatch")
        peer=row["peer"]
        want_image=inputs["wheel"] if peer=="aiocoap" else rust[peer]["image"]
        require(row.get("image")==want_image,"unexpected decoder image")
        start,finish=timestamp(row.get("started")),timestamp(row.get("ended"))
        require(start<=finish,"inverted timestamps")
        require(is_hex(row.get("stdout_sha256"),HEX64) and is_hex(row.get("stderr_sha256"),HEX64),
                "invalid stream digest")
        if not row.get("truncated"):
            require(sha256(bytes.fromhex(row["stdout"])).hexdigest()==row["stdout_sha256"],
                    "stdout digest mismatch")
        case=cases[row["vector"]]
        status,actual=probe.interpret(row,case,inputs)
        require((status,actual)==(row.get("status"),row.get("actual")),"verdict replay mismatch")
        jobs.append(dict(index=i,repeat=row["repeat"],peer=peer,vector=row["vector"],case=case["case"],
                         sha256=row["sha256"],ticket=ticket,exit=row["exit"],status=status,
                         truncated=bool(row["truncated"]),stdout_sha256=row["stdout_sha256"],
                         stderr_sha256=row["stderr_sha256"],image=want_image,
                         started=row["started"],ended=row["ended"],actual=actual))
    if reviewed:
        require(inputs["suite"]==SUITE and inputs["coaptic"]==CORE,"different reviewed revision")
        require({k:rust[k]["image"] for k in probe.RUST}|{"aiocoap":inputs["wheel"]}==IMAGES,
                "different reviewed decoder images")
    summary=summarize(jobs,cases)
    return dict(policy=plan["policy"],inputs=inputs,rust=rust,receipts=digests,
                open_parsers=list(spec.UNTESTED),cases=cases,jobs=jobs,summary=summary)


def check(data):
    plan=spec.plan()
    require(type(data) is dict and data.get("policy")==plan["policy"]
            and data.get("cases")==plan["cases"]
            and data.get("open_parsers")==list(spec.UNTESTED),"changed link codec definition")
    inputs=data.get("inputs")
    rust=data.get("rust")
    check_inputs(inputs)
    check_rust(rust)
    rec=data.get("receipts")
    require(type(rec) is dict and set(rec)==set(LINKS)
            and all(is_hex(v,HEX64) for v in rec.values()),"invalid codec receipts")
    jobs=data.get("jobs")
    require(type(jobs) is list and len(jobs)==66,"wrong codec job count")
    seen=set()
    cases=plan["cases"]
    for i,(row,expected) in enumerate(zip(jobs,plan["jobs"],strict=True)):
        require(row.get("index")==expected["index"]==i
                and row.get("repeat")==expected["repeat"]
                and row.get("peer")==expected["peer"]
                and row.get("vector")==expected["vector"]
                and row.get("sha256")==expected["sha256"],"changed codec job schedule")
        peer=row["peer"]
        case=cases[row["vector"]]
        require(row.get("case")==case["case"],"wrong case label")
        ticket=row.get("ticket")
        require(is_hex(ticket,HEX32) and ticket not in seen,"duplicate or malformed ticket")
        seen.add(ticket)
        want_image=inputs["wheel"] if peer=="aiocoap" else rust[peer]["image"]
        require(row.get("image")==want_image,"changed decoder image")
        require(timestamp(row.get("started"))<=timestamp(row.get("ended")),"bad timestamps")
        require(is_hex(row.get("stdout_sha256"),HEX64) and is_hex(row.get("stderr_sha256"),HEX64),
                "bad stream hashes")
        code=row.get("exit")
        status=row.get("status")
        if code==0 and not row.get("truncated"):
            require(status==spec.grade(row["actual"],0,case["links"]),"altered pass/fail verdict")
        elif code==2 and not row.get("truncated"):
            require(status=="FAIL","parser refusal must fail")
        else:
            require(status=="BLOCKED","abnormal exit must remain blocked")
    require(data.get("summary")==summarize(jobs,cases),"stale codec summary")
    return seal(data)


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory",type=Path)
    parser.add_argument("--unpinned",action="store_true",help="verify structure without reviewed digest pins")
    args=parser.parse_args()
    data=verify(args.directory.resolve(strict=True),reviewed=not args.unpinned)
    print("Verified",len(data["jobs"]),"link codec jobs",check(data),data["summary"]["peers"])
