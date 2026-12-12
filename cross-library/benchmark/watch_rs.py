"""Observe the stock coap-rs callback with and without insertion of an older update."""
from argparse import ArgumentParser
from datetime import datetime, timezone
import json
from pathlib import Path
import platform
import queue
import re
import subprocess
import sys
import threading
import time

import benchmark as b
import observe_native as native
import observe_peer as o
from replay import require
import watch_client

ROOT = native.ROOT
EXE = "160ec6c95829490c417f6f6640374216363f991d2cce9f3e921872f0e64323ba"
LOG = "4f21271f002aae490c436fd0624866d6d5f724c8e5606cbbd90e552b3614787e"
POLICY = dict(case="P-OBSERVE", role="client", actor="coap-rs", version="0.29.0",
              obligation="Conditional", rfc=o.POLICY["client"]["rfc"],
              profile="Unprotected UDP IPv4 loopback, one relation, fresh process for each arm.",
              procedure="Deliver 0,1 then optionally an older 9 before wrap to 2. Request termination "
                        "after two update callbacks. Stop the sequence at wire deregistration. "
                        "After a 250 ms guard send two fresh CONs. Wait five seconds and read 4.",
              expected="0,1,2 only. Confirm exact same-token cancellation, quiet and successful readback.",
              reset="Separate strict control. Require both post-cancel CONs to elicit RST.",
              seed="Fixture tokens 3191 and 3192. Native MIDs. Fixed bodies and reference serials.",
              limits="The native task discards the cancellation response. The reference observes "
                     "deregistration and replies. No assertion of receipt by the application.",
              oracle="watch_rs.exercise. Check exact wire, callback metadata, counts and process exit.",
              compiler=watch_client.POLICY["compiler"],
              flags="--locked --offline --release -p coap-rs-peer --example rs-watch "
                    "--config profile.release.package.coap.codegen-units=14 "
                    "--config profile.release.package.coap-lite.codegen-units=14")
UNITS = {
    "coap": dict(package="coap@0.29.0", features=[]),
    "coap_lite": dict(package="coap-lite@0.13.3", features=["default","lru_time_cache","std"]),
    "rs-watch": dict(package="0.1.0", features=[]),
}


def exercise(step, stale):
    first = step("rx")
    token = o.read_get(first, True)
    require(token.hex() == "3191", "wrong registration token")
    initial = int.from_bytes(first[2:4], "big")
    step("tx", o.response(initial, token, b"0", 0xfffffe, ack=True))
    step("app", "INITIAL 69 3191 16777214 30")
    delivered, cancel = ["0"], None
    for mid, serial, body in ((0x2e01,0xffffff,b"1"), (0x2e02,0xfffffd,b"9"), (0x2e03,0,b"2")):
        if body == b"9" and not stale:
            continue
        step("tx", o.response(mid, token, body, serial))
        require(step("rx") == b"\x60\x00" + mid.to_bytes(2,"big"), "missing CON acknowledgment")
        if body == b"9":
            cancel = step("probe", o.GUARD)
            if not cancel:
                continue
        step("app", f"UPDATE 69 3191 {serial} {body.hex()}")
        delivered.append(body.decode())
        if cancel:
            break
    if not cancel:
        cancel = step("rx")
    mid = int.from_bytes(cancel[2:4],"big")
    require(mid != initial and cancel == o.counter.coap_message(1,mid,token,[(6,b"\x01"),*o.counter.PATH]),
            "wrong deregistration")
    step("tx", o.response(mid,token,b"2",ack=True))
    step("app","CANCEL 2")
    step("quiet",o.GUARD)
    replies = []
    for m, seq, value in ((0x2e04,1,b"3"), (0x2e05,2,b"4")):
        step("tx",o.response(m,token,value,seq))
        reply = step("rx")
        require(len(reply)==4 and reply[:2] in (b"\x60\x00",b"\x70\x00") and
                reply[2:]==m.to_bytes(2,"big"), "wrong cancellation receipt")
        replies.append("ACK" if reply[0]==0x60 else "RST")
    step("quiet",o.QUIET)
    step("command","READ")
    final = step("rx")
    read_mid = int.from_bytes(final[2:4],"big")
    last = o.read_get(final,False)
    require(last.hex()=="3192" and read_mid not in (mid,initial),"bad readback identity")
    step("tx",o.response(read_mid,last,b"4",ack=True))
    step("app","FINAL 69 3192 None 34")
    step("app","COUNT 2")
    step("exit","0")
    return dict(status="PASS" if delivered==["0","1","2"] else "FAIL", delivered=delivered,
                post_cancel=replies, reset="PASS" if replies==["RST","RST"] else "FAIL",
                deregistration_mid=mid, final="4")


def replay(row, stale):
    events = iter(row["trace"])
    peer, port = row["peer"], row["port"]
    require(type(peer) is type(port) is int and 0 < peer <= 65535 and 0 < port <= 65535
            and peer != port, "aliased endpoints")
    end = guard = 0

    def step(action, arg=None):
        nonlocal end, guard
        event = next(events,None)
        require(event and set(event)=={"action","peer","value","start","elapsed"}
                and event["action"]==action and type(event["peer"]) is int and event["peer"]==peer and
                type(event["start"]) is int and event["start"] >= end and
                type(event["elapsed"]) is int and 0 < event["elapsed"] <= 6*o.NS, "event bounds")
        prior, end = end, event["start"]+event["elapsed"]
        if prior and action in ("app","rx","exit"):
            require(end-prior <= 3*o.NS, "receipt deadline")
        if action=="app" and arg=="CANCEL 2":
            guard=end
        if guard and action=="tx":
            require(o.GUARD <= event["start"]-guard <= 2*o.GUARD, "wrong guard")
            guard=0
        if action in ("probe","rx","tx"):
            require(isinstance(event["value"],str) and
                    bytes.fromhex(event["value"]).hex()==event["value"], "noncanonical wire")
        if action=="probe":
            data=bytes.fromhex(event["value"])
            require((4<=len(data)<=1472 and end-prior<=arg) if data else event["elapsed"]>=arg,
                    "invalid probe")
            return data
        return o.event_value(event,action,arg)

    result = exercise(step,stale)
    require(not list(events) and end-row["trace"][0]["start"] < 25*o.NS,"trailing event or deadline")
    return result


def capture(exe, stale, row):
    with b.datagram_socket() as sock:
        row["port"] = sock.getsockname()[1]
        proc = subprocess.Popen([exe,"watch",str(row["port"])],stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,encoding="ascii")
        lines=queue.Queue()

        def collect():
            for line in proc.stdout:
                lines.put(line.rstrip("\r\n"))
            lines.put(None)
        reader=threading.Thread(target=collect,daemon=True)
        reader.start()

        def step(action,arg=None):
            start=time.perf_counter_ns()
            if action in ("rx","probe","quiet"):
                packet,sender=o.receive_for(sock,3*o.NS if action=="rx" else arg)
                if sender is not None:
                    require(sender[0]==b.LOOPBACK and sender[1]==row.setdefault("peer",sender[1])
                            and packet, "unexpected origin")
                value=packet.hex()
            elif action=="tx":
                require(sock.sendto(arg,(b.LOOPBACK,row["peer"]))==len(arg),"short write")
                value=arg.hex()
            elif action=="command":
                proc.stdin.write(arg+"\n")
                proc.stdin.flush()
                value=arg
            elif action=="app":
                value=lines.get(timeout=3)
            else:
                value=str(proc.wait(timeout=3))
                reader.join(timeout=1)
                require(not reader.is_alive() and lines.get(timeout=1) is None,"unexpected output")
            event=dict(action=action,peer=row.get("peer"),value=value,start=start,
                       elapsed=time.perf_counter_ns()-start)
            row["trace"].append(event)
            if action=="probe":
                return packet
            return o.event_value(event,action,arg)

        try:
            row["verdict"]=exercise(step,stale)
        finally:
            b.stop(proc)
            reader.join(timeout=1)
            proc.stdin.close()
            proc.stdout.close()
    require(replay(row,stale)==row["verdict"],"capture disagrees with replay")
    return row


def inputs():
    paths = ("cross-library/benchmark/watch_rs.py","cross-library/benchmark/watch_client.py",
             "cross-library/peers/coap-rs-peer/examples/rs-watch.rs")
    return {**native.sources(), **{p:o.digest(ROOT/p) for p in paths}}


def identity(stage):
    files=inputs()
    require(b.git(ROOT,"status","--porcelain","--",*files)=="","uncommitted capture inputs")
    exe=stage/"rs-watch.exe"
    log=stage/"build.log"
    require(b.digest(exe)==EXE and b.digest(log)==LOG and b.capture([exe,"version"])=="0.29.0",
            "unknown binary or build log")
    units={}
    records=[json.loads(line) for line in log.read_text(encoding="utf-8-sig").splitlines()
             if line.startswith("{")]
    require(records[-1]==dict(reason="build-finished",success=True),"failed build")
    for record in records:
        if record["reason"]!="compiler-artifact":
            continue
        name=record["target"]["name"]
        if name in UNITS:
            require(record["fresh"] is False and record["profile"]==watch_client.PROFILE and
                    name not in units, "stale build")
            units[name]=dict(package=record["package_id"].rsplit("#",1)[-1],features=record["features"])
    require(units==UNITS, "changed configuration")
    return dict(suite=b.git(ROOT,"rev-parse","HEAD"), policy=POLICY, units=units, log=LOG, exe=EXE,
                sources=files, python=sys.version, system=platform.platform())


def verify(doc, suite):
    files=inputs()
    if suite=="a257c0cc900f8b9776e0a3cc4363ccba28089fa4":
        files["cross-library/benchmark/watch_rs.py"]="2e3c662f8a3e330857ad3c2e5b868fbecfdec200d4527b3eb94c29aa9268bf32"
    require(set(doc)=={"suite","policy","units","log","exe","sources","python","system","finished","rows"}
            and doc["suite"]==suite and re.fullmatch("[0-9a-f]{40}",suite)
            and doc["sources"]==files and doc["policy"]==POLICY and doc["log"]==LOG
            and doc["exe"]==EXE and doc["units"]==UNITS and all(type(doc[k]) is str and doc[k].strip() for k in ("python","system"))
            and datetime.fromisoformat(doc["finished"]).utcoffset() is not None,
            "changed coap-rs Observe profile")
    require(set(doc["rows"])=={"clean","stale"}, "wrong control set")
    results={}
    last=0
    for mode in ("clean","stale"):
        row=doc["rows"][mode]
        results[mode]=replay(row, mode=="stale")
        require(results[mode]==row["verdict"] and row["trace"][0]["start"]>last,
                "changed verdict or overlapping traces")
        last=sum(row["trace"][-1][k] for k in ("start","elapsed"))
    return results


if __name__=="__main__":
    parser=ArgumentParser(description=__doc__)
    parser.add_argument("record",type=Path)
    parser.add_argument("--capture",type=Path)
    args=parser.parse_args()
    if args.capture:
        failed=args.record.with_suffix(".incomplete.json")
        require(not args.record.exists() and not failed.exists(),"choose a fresh file")
        info=identity(args.capture)
        rows={}
        try:
            for mode in ("clean","stale"):
                rows[mode] = dict(trace=[])
                capture(args.capture/"rs-watch.exe",mode=="stale",rows[mode])
        except Exception as exc:
            with failed.open("x",encoding="utf8") as sink:
                json.dump(dict(**info,rows=rows,incomplete=type(exc).__name__),sink,indent=2)
            raise
        require(identity(args.capture)==info,"changed capture inputs")
        doc=dict(**info,rows=rows,finished=datetime.now(timezone.utc).isoformat())
        verify(doc,info["suite"])
        with args.record.open("x",encoding="utf8",newline="\n") as out:
            json.dump(doc,out,indent=2,allow_nan=False)
            out.write("\n")
    raw=args.record.read_bytes().replace(b"\r\n",b"\n")
    data=json.loads(raw)
    if not args.capture:
        from hashlib import sha256
        require(sha256(raw).hexdigest()=="c1a172db1497302ddc3045924e3a3bcdfed321c3b0eaf7b587c2f429d34bea94",
                "unreviewed archive")
    print(verify(data,data["suite"]))
    print(b.digest(args.record))
