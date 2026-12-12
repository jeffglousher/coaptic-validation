"""Drive two simultaneous tagged operations on one native App and UDP socket."""
from argparse import ArgumentParser
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import platform
import queue
import re
import select
import subprocess
import sys
import threading
import time

import benchmark as b
from replay import require
import upload_matrix as u
import wire
import watch_client

EXE = "4983eb2cddee5ef46affb714bd421dedcf7e66899a82b4d8d44d31183030ab8d"
LOG = "bafa037920bf01a57083b237ee143ab01f499f844de843e7b32be32e862f758f"
ARTIFACTS = dict(coaptic=watch_client.ARTIFACTS["coaptic"], client=dict(
    package="0.1.0", fresh=False, features=[], profile=watch_client.PROFILE, sha256=EXE))
QUIET = 120_000_000
POLICY = dict(cases=["P-REQUEST-TAG","R-CAPACITY"], actor="coaptic", role="client",
              rfc=["9175#section-3.4","9175#section-3.5.2","7959#section-2.5","7252#section-4.7"],
              obligation="Concurrent tagged requests and a configured limit of two Calls and two TX bodies.",
              profile="Unprotected IPv4 UDP loopback, one client, same origin, NSTART 1. No routes or deferred. "
                      "RX 3x1152, TX 3x128, body RX 1x1024 and TX 2x1024. Dedup 4, Observe 2.",
              procedure="A0 then duplicate A refusal. Empty ACK. B0 then C refusal. Complete B. Separate "
                        "2.31 for A0. Finish A. Repeat with the same tags on the same App and changed bodies. "
                        "PUT /sink, 16 blocks of 64 each. 120 ms silence after each refusal. "
                        "2 seconds per receipt and 10 seconds per round.",
              seed="wire.LARGE_BODY XOR 00,55,aa,ff in A0,B0,A1,B1 operation order. Separate MIDs 7a00,7a01.",
              expected="64 unique MIDs, distinct live tokens, stable per-operation tags, caller receipts "
                       "containing last-request digest. No extra traffic. No residual occupancy after either round.",
              limits="Reference origin, two cycles. No independent origin effects or security or timing grade. "
                     "Both resource limits reached together. Occupancy and errors are client-reported.",
              compiler=watch_client.POLICY["compiler"], flags="--offline --locked --release -p coaptic-udp "
                       "--example tagged-upload --config profile.release.package.coaptic.codegen-units=13",
              oracle="tagged_client.replay")


def lifecycle(step):
    mids = set()
    for r in range(2):
        tokens = {}
        def check(raw, tag, index):
            mid, token, tags, _, num, more, exp, part = u.request(raw)
            require(mid not in mids and token and tags == [tag.encode("ascii")], "repeated MID or wrong tag")
            mids.add(mid)
            require(num == index and more == (index<15) and exp==2, "wrong block")
            mask = (0xaa if r else 0) ^ (0x55 if tag=="B" else 0)
            expected = bytes(x ^ mask for x in wire.LARGE_BODY[64*num:64*(num+1)])
            require(expected == part, "body identity")
            require(tokens.setdefault(tag,token) == token and len(set(tokens.values())) == len(tokens),
                    "unexpected operation token")
            return raw

        def acknowledge(raw, tag, index):
            step("tx",u.reference_ack(raw))
            if index==15:
                step("app",f"RESULT {r} {tag} 68 {tokens[tag].hex()} {sha256(raw).hexdigest()[:16]}")

        first = check(step("rx"), "A", 0)
        step("app",f"REFUSED {r} A RequestTagInUse 0 1 1")
        step("quiet")
        step("tx",wire.header(wire.ACK,0,first[2:4]))
        for i in range(16):
            raw = check(step("rx"), "B", i)
            if not i:
                step("app",f"REFUSED {r} C Saturated 0 2 2")
                step("quiet")
            acknowledge(raw, "B", i)
        mid = (0x7a00+r).to_bytes(2,"big")
        step("tx",wire.response(wire.CON,95,mid,tokens["A"],options=b"\xd1\x0e\x0a"))
        pair = [step("rx"),step("rx")]
        ack = wire.header(wire.ACK,0,mid)
        require(pair.count(ack)==1,"missing separate ACK")
        pair.remove(ack)
        acknowledge(check(pair[0],"A",1),"A",1)
        for i in range(2,16):
            acknowledge(check(step("rx"),"A",i),"A",i)
        step("app",f"RELEASE {r} 0 0 0 0")
    step("exit","0")
    step("quiet")
    return dict(status="PASS", puts=len(mids), completions=4, useful_bytes=4096,
                duplicate_refusals=2, capacity_refusals=2, empty_rounds=2)


def replay(row):
    require(type(row["port"]) is type(row["peer"]) is int and 0<row["port"]<65536
            and 0<row["peer"]<65536 and row["port"]!=row["peer"],"ports")
    events = iter(row["trace"])
    prior = start = 0
    def step(action, expected=None):
        nonlocal prior, start
        event = next(events,None)
        require(event and event["action"]==action and type(event["start"]) is type(event["end"]) is int
                and prior <= event["start"] < event["end"] <= prior+2_000_000_000,"event order or deadline")
        prior=event["end"]
        value=event["value"]
        if action=="rx":
            data=bytes.fromhex(value)
            require(0<len(data)<=128 and data.hex()==value,"bad request capture")
            return data
        if action=="quiet":
            require(value is None and prior-event["start"] >= QUIET, "premature silence")
        elif action=="tx":
            require(value==expected.hex(), "wrong reference response")
        else:
            require(value==expected,"wrong application receipt")
            if value.startswith("RELEASE"):
                require(prior-start <= 10_000_000_000,"round overrun")
                start=prior
    result=lifecycle(step)
    require(next(events,None) is None, "extra event")
    return result


def capture(exe):
    row=dict(trace=[])
    with b.datagram_socket() as sock:
        row["port"]=sock.getsockname()[1]
        proc=subprocess.Popen([exe,"put",f"127.0.0.1:{row['port']}"],stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL,text=True,encoding="ascii")
        lines=queue.Queue()
        def reader():
            for line in proc.stdout:
                lines.put(line.rstrip("\r\n"))
            lines.put(None)
        thread=threading.Thread(target=reader,daemon=True)
        thread.start()
        clock=time.perf_counter_ns
        base=clock()
        def step(action, expected=None):
            start=clock()
            if action=="rx":
                sock.settimeout(2)
                data,addr=sock.recvfrom(2048)
                require(addr==(b.LOOPBACK,row.setdefault("peer",addr[1])), "different client")
                value=data.hex()
            elif action=="tx":
                require(sock.sendto(expected,(b.LOOPBACK,row["peer"]))==len(expected),"short transmission")
                value=expected.hex()
            elif action=="quiet":
                while (left:=start+QUIET-clock())>0:
                    require(not select.select([sock],[],[],left/1e9)[0],"unexpected datagram")
                value=None
            elif action=="app":
                value=lines.get(timeout=2)
                require(value==expected,"unexpected application result")
            else:
                value=str(proc.wait(timeout=2))
                thread.join(timeout=1)
                require(value==expected and not thread.is_alive() and lines.get(timeout=1) is None,
                        "unexpected process exit")
            row["trace"].append(dict(action=action,value=value,start=start-base,end=clock()-base))
            if action=="rx":
                return data
        try:
            row["result"]=lifecycle(step)
        finally:
            b.stop(proc)
            thread.join(timeout=1)
            proc.stdout.close()
    require(replay(row)==row["result"],"replay disagreement")
    return row


def sources():
    files=["cross-library/benchmark/"+s+".py" for s in
           ("watch_client","tagged_client","wire","benchmark","upload_matrix","replay")]
    files+=["cross-library/peers/coaptic-udp/examples/tagged-upload.rs",
            "cross-library/peers/coaptic-udp/Cargo.toml","cross-library/Cargo.lock"]
    return {k:sha256((watch_client.ROOT/k).read_bytes().replace(b"\r\n",b"\n")).hexdigest() for k in files}


def receipt(directory):
    root=watch_client.ROOT
    core=root/"coaptic-benchmark-source"
    log=directory/"build.log"
    exe=directory/"tagged-upload.exe"
    require(b.digest(log)==LOG and b.digest(exe)==EXE and b.capture([exe,"version"])=="0.0.10","inputs")
    settings=sources()
    require(b.git(root,"status","--porcelain","--",*settings)=="" and
            b.git(core,"rev-parse","HEAD")==watch_client.CORE and b.git(core,"status","--porcelain")=="",
            "uncommitted inputs")
    entries=[json.loads(line) for line in log.read_text(encoding="utf-8-sig").splitlines() if line.startswith("{")]
    require(entries[-1]==dict(reason="build-finished",success=True),"failed compilation")
    artifacts={}
    for e in entries:
        if e["reason"]=="compiler-artifact" and e["target"]["name"] in ("coaptic","tagged-upload"):
            name="client" if e["target"]["name"]=="tagged-upload" else "coaptic"
            require(name not in artifacts,"duplicate target")
            artifacts[name]=dict(package=e["package_id"].rsplit("#",1)[-1],
                                 **{k:e[k] for k in ("fresh","profile","features")})
            if e["executable"]:
                require(Path(e["executable"]).name==exe.name,"wrong executable")
                artifacts[name]["sha256"]=b.digest(exe)
    require(artifacts==ARTIFACTS,"unexpected compilation")
    return dict(log=LOG,core=watch_client.CORE,artifacts=artifacts,suite=b.git(root,"rev-parse","HEAD"),
                sources=settings,policy=POLICY)


def verify(data, suite):
    expected=sources()
    if suite=="1e83f48afcceffccc0feec3b8b2a3e7e9f230899":
        expected["cross-library/benchmark/tagged_client.py"]=(
            "5b1da2c448410e811845ce81ab3f15a9455ee31df394787c35b955b0ba492ea1")
    require(re.fullmatch("[0-9a-f]{40}",suite) and
            all(isinstance(data.get(k),str) and data[k].strip() for k in ("python","system","finished"))
            and datetime.fromisoformat(data["finished"]).utcoffset()==timezone.utc.utcoffset(None),
            "missing runtime or suite")
    require(data["log"]==LOG and data["sources"]==expected and data["artifacts"]==ARTIFACTS
            and data["core"]==watch_client.CORE and data["suite"]==suite and data["policy"]==POLICY,
            "wrong acquisition")
    result=replay(data["row"])
    require(result==data["row"]["result"],"changed outcome")
    return result


if __name__=="__main__":
    parser=ArgumentParser(description=__doc__)
    parser.add_argument("path",type=Path)
    parser.add_argument("--capture",type=Path)
    parser.add_argument("--suite",help="expected acquisition commit when replaying a standalone record")
    args=parser.parse_args()
    if args.capture:
        require(not args.path.exists(),"new capture only")
        info=receipt(args.capture)
        row=capture(args.capture/"tagged-upload.exe")
        require(receipt(args.capture)==info,"changed inputs")
        doc=dict(**info,row=row,python=sys.version,system=platform.platform(),
                 finished=datetime.now(timezone.utc).isoformat())
        with args.path.open("x",encoding="utf8",newline="\n") as out:
            json.dump(doc,out,indent=2)
            out.write("\n")
    data=json.loads(args.path.read_bytes())
    print(verify(data,args.suite or b.git(watch_client.ROOT,"rev-parse","HEAD") if args.capture else
                 args.suite or "1e83f48afcceffccc0feec3b8b2a3e7e9f230899"))
