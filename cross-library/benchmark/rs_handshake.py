"""Revision-bound optional coap-rs EDHOC over UDP with a libedhoc peer."""
import argparse
import asyncio
from copy import deepcopy
import json
from pathlib import Path
import platform
import re
import sys

import benchmark as b
import cgo_handshake as h
import provider_handshake as p
import rs_build
import rs_compile
import rs_live as live
from replay import require

R, C = live.RUST, live.C
ORDER = [[name, fault] for fault in ("clean","wrong-identity","unknown-kid") for name in (R,C)]
REASONS = {"wrong-identity":"authentication","unknown-kid":"credential"}
IMAGES = {R:"6777b58055b0c9e6e18458316277a3cba7decaf4fc88a8f32a3460ad7435a8cf",
          C:"961baa229acd2e9cbef2b836d93d0323310a60fb68e276b5897c5a666c47a039"}
RECEIPTS = {R:"82214cbd9a86732aaab1698fd8b3d769707e983b17cf38a5d2d8543d947641c3",
            C:"2c60658d681467c04f307977945a036b98fed4b52fa4dea216ad39613af98288"}
HOST = dict(windows=26300, machine="AMD64", python="3.14.4", psutil="7.2.2", cryptography="49.0.0")
POLICY = dict(case="S-EDHOC-RS-C", method=3, suite=2, message4=True,
              profile="coap 0.29.0 with edhoc,router and Lakers 0.8.0. libedhoc 0363bd3 with a "
                      "Python CoAP envelope. IPv4 loopback, synthetic P-256 CCS by KID. No EAD.",
              obligation="Conditional sequential mapping with explicit Content-Format and message 4. "
                         "Require both clean exchanges before crediting the refusals.",
              rfc=["7252#section-5.3.2","9528#section-3.3.3","9528#section-5.2.3","9528#section-5.3.3",
                   "9528#section-5.4.3","9528#section-5.5.3","9528#section-6","9528#section-9.7",
                   "9528#section-10.9","9528#appendix-A.1","9668#section-2"],
              budget_ns=8_000_000_000, quiet_ns=100_000_000, schedule=ORDER,
              randomness="Fresh initial MID, then +1 modulo 65536. Random ephemeral key and eight-byte C token. "
                         "Rust sends an empty token. C initiator ID 00. C responder ID 01 unless occupied.",
              oracle="Observe both directions on one loopback socket. Verify message pairing, format, "
                     "CID binding and both exports in memory. Allow 20 ms clock skew for process births. Check pinned child identity, explicit refusal, "
                     "shutdown sequence, quiet interval and native responder counts.",
              limits="C wrapper uses a pinned internal CID accessor after M2. No native libcoap or stock "
                     "coap-rs build credit. Redacted replay cannot recover C_I from M1 or repeat live cryptography. No application "
                     "traffic, C error consumption, performance, combined exchange or persistence claim.")
SOURCES = ("rs_live.py","rs_compile.py","rs_build.py","rs_handshake.py",
           "benchmark.py","cgo_handshake.py","provider_handshake.py","replay.py")


def header(suite, diagnostic):
    require(type(diagnostic) is bool and re.fullmatch("[0-9a-f]{40}",suite), "revision")
    return dict(schema="rs-edhoc/1", suite=suite, diagnostic=diagnostic, host=deepcopy(HOST),
                policy=deepcopy(POLICY), driver={k:p.source_hash(b.HERE/k) for k in SOURCES},
                images=IMAGES.copy(), receipts=RECEIPTS.copy())


def encode(data, *, pretty=False):
    return (json.dumps(data,sort_keys=True,allow_nan=False,indent=2 if pretty else None,
                       separators=None if pretty else (",",":"))+"\n").encode("ascii")


def builds(data):
    require(set(data)=={R,C}, "build roles")
    for name, info in data.items():
        require(p.digest(encode(info,pretty=name==C))==RECEIPTS[name] and
                info["image"]==IMAGES[name],"wrong build receipt")
    h.same(data[R]["sources"], rs_compile.inputs(), "Rust source")
    h.same(data[C]["driver"], p.digest(rs_build.fixture()), "C source")


def pin(stage,suite,diagnostic):
    import psutil
    import cryptography
    h.same(dict(windows=sys.getwindowsversion().build, machine=platform.machine(),
                python=platform.python_version(), psutil=psutil.__version__,
                cryptography=cryptography.__version__), HOST, "host")
    require(b.git(h.ROOT,"rev-parse","HEAD")==suite,"companion revision")
    if not diagnostic:
        require(not b.git(h.ROOT,"status","--porcelain","--untracked-files=all"),"dirty tree")
        require(Path(__file__).resolve().parent==b.HERE and Path(live.__file__).resolve()==b.HERE/"rs_live.py",
                "uninstalled collector")
        for rel in (*SOURCES,*("../peers/rs-edhoc/"+n for n in rs_compile.SOURCES)):
            path=(b.HERE/rel).resolve().relative_to(h.ROOT).as_posix()
            require(b.git(h.ROOT,"ls-files","--error-unmatch",path)==path,"untracked source")
    result=header(suite,diagnostic)
    result["build"]={}
    for name,image,receipt in ((R,"rs-edhoc-locked.exe","rs-build.json"),(C,"libedhoc-cid.exe","cid-build.json")):
        raw=(stage/receipt).read_bytes()
        require(b.digest(stage/image)==IMAGES[name] and p.digest(raw)==RECEIPTS[name],"changed executable")
        result["build"][name]=p.decode(raw)
    builds(result["build"])
    return result


def order(*items):
    require(all(type(v) is int and v>0 for v in items) and
            all(a<b for a,b in zip(items,items[1:])), "out-of-order events")


def unique(seen, value):
    require(h.nonempty_digest(value) and value not in seen,"empty or repeated transcript")
    seen.add(value)


def validate_events(row,seen):
    first=row["initiator"]
    second=C if first==R else R
    events=row["events"]
    tkl=0 if first==R else 8
    require(type(events) is list and len(events)<=4,"message count")
    for i,event in enumerate(events):
        post=i%2==0
        sender=first if post else second
        error=event["error"]
        length=p.LENGTHS[i]
        require(type(event["mid"]) is int and 0<=event["mid"]<=65535,"MID")
        if error is not None:
            require(i==3 and sender==R and error in REASONS.values(),"unexpected error")
            body,=(raw for raw,reason in live.ERRORS.items() if reason==error)
            length=len(body)
            require(event["body_sha256"]==p.digest(body),"EDHOC error bytes")
        else:
            unique(seen,event["body_sha256"])
        unique(seen,event["wire_sha256"])
        token=event["token_sha256"]
        if not tkl:
            require(token==p.digest(b""),"nonempty native token")
        elif post:
            unique(seen,token)
        if not post:
            require((event["mid"],token)==(events[i-1]["mid"],events[i-1]["token_sha256"]),"wrong ACK")
        elif i:
            require(event["mid"]==(events[0]["mid"]+1)%65536,"unexpected request MID")
        prefix=("f5" if i==0 else row["cr"]) if post else ""
        require(prefix is not None,"missing C_R")
        expected=dict(number=i+1,at=event["at"],sender=sender,recipient=second if post else first,
                      mid=event["mid"],tkl=tkl,token_sha256=token,code=2 if post else (128 if error else 68),
                      mtype=0 if post else 2,cf=65 if post else 64,
                      path="/.well-known/edhoc" if post else "",prefix=prefix,
                      size=4+tkl+(22 if post else 3)+length,body_size=length,
                      body_sha256=event["body_sha256"],wire_sha256=event["wire_sha256"],error=error)
        h.same(event,expected,"wire envelope")


def lifecycle(row, ci, cr, owners):
    first=row["initiator"]
    times=[row["start"]]
    procs=row["owners"]
    require(type(procs) is dict and set(procs) in (set(),{R},{R,C}), "owners")
    require((R in procs)==(row["ready"] is not None),"Rust readiness")
    for name,item in procs.items():
        pid,birth=item["pid"],item["birth_us"]
        require(type(pid) is int and 0<pid<2**32 and type(birth) is int and
                10**15<birth<10**16 and (pid,birth) not in owners,"reused process")
        owners.add((pid,birth))
        expected=dict(role=p.ROLES[int(first!=name)],pid=pid,birth_us=birth,
                      image=IMAGES[name],ready=item["ready"])
        if name==R:
            expected.update(udp_owner=True,ready=row["ready"])
        h.same(item,expected,"owner")
    if R in procs:
        times.append(row["ready"])
    if C in procs:
        require(procs[C]["pid"]!=procs[R]["pid"], "PID collision")
    if first==C and C in procs:
        times.append(procs[C]["ready"])
    for event in row["events"]:
        require(event["sender"] in procs,"missing owner")
        times.append(event["at"])
        if first==R and event["number"]==1 and C in procs:
            times.append(procs[C]["ready"])
    order(*times,row["end"])
    if ci is not None:
        live.compact(ci)
        if first==C:
            require(ci=="00","C initiator ID")
    if cr is not None:
        live.compact(cr)
        require(ci is not None and ci!=cr,"CID collision")
        if first==R:
            require(cr==("00" if ci=="01" else "01"),"C responder ID")


def grade(row,case,seen,owners,controls):
    require(set(row)==set("initiator fault start ready end owners events ci cr work issue status".split()),
            "trial fields")
    h.same([row["initiator"],row["fault"]],case,"changed role or fault")
    first,fault=case
    ci,cr=row["ci"],row["cr"]
    validate_events(row,seen)
    lifecycle(row,ci,cr,owners)
    w,events=row["work"],row["events"]
    if row["issue"] is not None:
        require(w is None and row["issue"] in ("startup","relay","receipt","shutdown","deadline"),
                "unknown incomplete outcome")
        return "BLOCKED" if not events else "PARTIAL"
    require(row["end"]-row["start"]<=POLICY["budget_ns"] and ci and cr and
            set(row["owners"])=={C,R} and len(events) in (2,4),"missing handshake")
    require(set(w)==set("rust c secret_equal salt_equal stopped exits quiet drained close_c".split()),
            "work fields")
    end=events[-1]["at"]
    complete=len(events)==4 and events[-1]["error"] is None
    require(complete or (first==R and len(events)==2) or
            (first==C and len(events)==4 and events[-1]["error"] is not None),"truncated result")
    quiet,drained=w["quiet"],w["drained"]
    order(end,quiet,drained,row["end"])
    require(drained-quiet>=POLICY["quiet_ns"],"short observation")
    exits=w["exits"]
    a,z=exits[R]["at"],exits[C]["at"]
    reason=exits[R]["error"] if first==R else events[-1]["error"]
    if complete:
        require(reason is None and w["close_c"] is None,"invalid completion")
        order(end,z,quiet)
        if first==R:
            order(z,a,quiet)
        h.same(w["rust"],live.peer_ids(row,R),"Rust export IDs")
        h.same(w["c"],dict(live.peer_ids(row,C),local_pin_match=fault=="clean",peer_pin_match=True,
                           ead_received=[0]*4,ead_after_success=0),"C pins and export IDs")
        require(type(w["secret_equal"]) is bool and type(w["salt_equal"]) is bool,"export checks")
        good=fault=="clean" and w["secret_equal"] and w["salt_equal"]
    else:
        require(reason in REASONS.values() and all(w[k] is None for k in
                ("rust","c","secret_equal","salt_equal")),"unproven refusal")
        order(max(a,drained),w["close_c"],z,row["end"])
        if first==R:
            order(end,a,quiet)
        good=reason==REASONS.get(fault)
    rust_error=reason if first==R else None
    h.same(exits,{R:dict(at=a,code=int(bool(rust_error)),error=rust_error),
                  C:dict(at=z,code=int(not complete),error=None if complete else "input-eof")},"process exits")
    if first==C:
        order(drained,a,row["end"])
        stop=w["stopped"]
        require(all(type(stop[n]) is int and stop[n] in (0,1) for n in ("sessions","pending")),
                "invalid session counts")
        h.same(stop,dict(stopped=True,sessions=stop["sessions"],pending=stop["pending"]),"stop fields")
        good=good and stop["sessions"]==int(complete) and stop["pending"]==0
    else:
        require(w["stopped"] is None,"unexpected server")
    if not good:
        return "FAIL"
    return "PASS" if fault=="clean" or controls else "PARTIAL"


def birth_window(bounds,row):
    # Windows process birth uses wall time. The observer uses a monotonic
    # clock. All owners must admit a common offset, allowing for clock ticks.
    lo,hi=bounds
    slack=20_000_000
    for name,owner in row["owners"].items():
        first=row["start"]
        if name==C:
            first=row["ready"] if row["initiator"]==C else row["events"][0]["at"]
        birth=owner["birth_us"]*1000
        lo=max(lo,birth-owner["ready"]-slack)
        hi=min(hi,birth-first+slack)
        require(lo<=hi,"impossible launch chronology")
    return lo,hi


def evaluate(rows,*,fill=False):
    require(type(rows) is list and len(rows)==len(ORDER),"trial set")
    seen,owners,verdicts={p.digest(body) for body in live.ERRORS},set(),[]
    bounds=(-10**20,10**20)
    for row,case in zip(rows,ORDER,strict=True):
        if fill:
            row["status"]=None
        if verdicts:
            order(rows[len(verdicts)-1]["end"],row["start"])
        result=grade(row,case,seen,owners,verdicts[:2]==["PASS","PASS"])
        bounds=birth_window(bounds,row)
        if fill:
            row["status"]=result
        require(row["status"]==result,"wrong outcome")
        verdicts.append(result)
    return verdicts


def verify(doc,suite,*,diagnostic=False):
    h.same({k:v for k,v in doc.items() if k not in ("rows","build")},
           header(suite,diagnostic),"changed comparison policy or source")
    builds(doc["build"])
    return evaluate(doc["rows"])


def replay(raw,suite,sha256,*,diagnostic=False):
    require(type(raw) is bytes and 0<len(raw)<128*1024,"record size")
    data=raw.replace(b"\r\n",b"\n")
    require(p.digest(data)==sha256,"external record pin")
    return verify(p.decode(data),suite,diagnostic=diagnostic)


async def collect(stage,rows):
    for case in ORDER:
        rows.append(await live.trial(stage/"rs-edhoc-locked.exe",stage/"libedhoc-cid.exe",*case))


def acquire(stage,suite,output,*,diagnostic=False):
    stage=stage.resolve(strict=True)
    partial=output.with_suffix(".incomplete.json")
    require(not output.exists() and not partial.exists(),"existing result")
    base=pin(stage,suite,diagnostic)
    rows=[]
    try:
        asyncio.run(collect(stage,rows))
        h.same(pin(stage,suite,diagnostic),base,"changed inputs")
        evaluate(rows,fill=True)
        raw=encode(dict(base,rows=rows))
        sha=p.digest(raw)
        results=replay(raw,suite,sha,diagnostic=diagnostic)
    except Exception:
        # Export only the public, schema-checked rows preceding the error.
        checked=[]
        for row,case in zip(rows,ORDER):
            try:
                candidate=dict(row,status=None)
                grade(candidate,case,set(),set(),False)
                checked.append(candidate)
            except Exception:
                break
        with partial.open("xb") as f:
            f.write(encode(dict(incomplete=True,suite=suite,rows=checked)))
        raise
    with output.open("xb") as f:
        f.write(raw)
    return sha,results


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage",type=Path)
    parser.add_argument("output",type=Path)
    parser.add_argument("--diagnostic",action="store_true")
    args=parser.parse_args()
    sha,grades=acquire(args.stage,b.git(h.ROOT,"rev-parse","HEAD"),args.output,diagnostic=args.diagnostic)
    print(sha,grades)
    sys.exit(0 if grades==["PASS"]*len(ORDER) else 3)
