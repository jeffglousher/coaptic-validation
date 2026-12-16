"""Compare Go's default and unfragmented writers with the same two-slot Observe app."""
from argparse import ArgumentParser
from contextlib import ExitStack
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import platform
import re
import sys
import time

import benchmark as b
import observe_capacity as capacity
import observe_native as native
import observe_peer as o
from replay import require
import wire

MAIN = "tools/benchmark/peers/go/cmd/observe-server/main.go"
BINARY = {
    "default": "553d8a2907dc169e2a7f5c4a88e6158ff9cd575abafe43c9949ab461fb441b30",
    "single": "dd2ecbd0295a484e0603c7a1e47bb0e09da095af7db80513a0bf3862738473fb",
}
LOG = {
    "default": "b4197c734db297acbd605a31464d1a3eebb83986ccdc6c065e2c71e9c5d61737",
    "single": "d4d438db191a88e4e67639a47c6c6b9562ac9ff025c24774393f25b8c4c8af55",
}
SOURCE = {
    "default": "78219d6ef95e8e0bbacf65f74bf19085a914de1fe7c70ff58110ee98ed284603",
    "single": "a5b34eaaeb3c8e989524a120c0201681b52fa9174acc8aaa5c29677880c130f4",
}
POLICY = dict(actor="go-coap", version="3.6.0", topology=native.POLICY["topology"],
              server=native.POLICY["server"], seed=native.POLICY["seed"],
              compiler=native.POLICY["toolchains"]["go"], package="./cmd/observe-server",
              profiles={"default":"Go default writer", "single":"WithBlockwise(false)"},
              capacity={k:capacity.POLICY[k] for k in ("case","obligation","rfc","procedure","expected")},
              application="Two application-owned slots, single notification worker, native UDP and CONs.",
              oracle="observe_go.lifecycle replays observe_native.server_lifecycle. Wait 250 ms after "
                     "Reset before changing state on the other socket. An additional notification ends "
                     "the quiet test in failure. observe_capacity.grade checks reuse in a new process.",
              limits="Counter fits one datagram. Only the listener application exposes this limit. "
                     "No intrinsic library ceiling, end-to-end performance or transfer grade.")


def default_source():
    """Reconstruct the first fixture for a source overlay without changing a checkout."""
    src = (native.ROOT/MAIN).read_text(encoding="utf8")
    src = src.replace('\t"github.com/plgd-dev/go-coap/v3/net/blockwise"\n', '')
    start = src.index("\t// This counter fits")
    stop = src.index("\tdone :=",start)
    return (src[:start] + "\tserver := udp.NewServer(options.WithHandlerFunc(c.handle), "
            "options.WithRequestMonitor(c.monitor), options.WithOnNewConn(c.opened))\n" + src[stop:]).encode()


def sources():
    files = {**native.sources(), MAIN:o.digest(native.ROOT/MAIN)}
    for name in ("observe_capacity.py","observe_go.py"):
        files["cross-library/benchmark/"+name] = o.digest(b.HERE/name)
    require(files[MAIN]==SOURCE["single"] and sha256(default_source()).hexdigest()==SOURCE["default"],
            "wrong Go sources")
    return files


def lifecycle(row):
    trace = iter(row["trace"])
    ports, quiet, leaked, ids = {}, [], [], set()
    end = reset = sent = 0

    def step(who, action, arg):
        nonlocal end, reset, sent
        e = next(trace,None)
        require(e and e["who"]==who and e["action"]==action and
                capacity.check_port(e["port"])==ports.setdefault(who,e["port"]), "wrong socket or action")
        start, elapsed = e["start"], e["elapsed"]
        require(type(start) is type(elapsed) is int and start >= end and 0 < elapsed <= 6*o.NS,
                "bad server clock")
        if reset:
            require(o.GUARD <= start-reset <= 2*o.GUARD, "Reset guard")
            reset=0
        end=start+elapsed
        raw=bytes.fromhex(e["wire"])
        require(raw.hex()==e["wire"], "invalid wire")
        if action=="send":
            require(raw==arg, "changed request or ACK")
            if raw[0] >> 4 & 3 == wire.CON:
                sent = start
            if raw.startswith(b"\x70\x00"):
                reset=end
        elif action=="quiet":
            if raw:
                msg=wire.decode(raw)
                token, body = (b"\xb1",b"3") if not quiet else (b"\xb2",b"5")
                require(msg.code==69 and msg.type==wire.CON and msg.token==token and msg.mid not in ids
                        and msg.options==[(6,bytes([int(body)]))] and msg.body==body
                        and elapsed <= arg*o.NS,"unexplained late datagram")
                ids.add(msg.mid)
                leaked.append(body.decode())
            else:
                require(elapsed >= arg*o.NS, "short quiet observation")
            quiet.append(elapsed)
        else:
            require(action=="receive" and 4<=len(raw)<=1472 and 0 < end-sent <= arg*o.NS,
                    "receipt deadline from request dispatch")
            if who=="watch" and raw[0]>>4 & 3 == wire.CON:
                ids.add(raw[2:4])
        return raw

    outcome=native.server_lifecycle(step)
    require(next(trace,None) is None and len({*ports.values(), capacity.check_port(row["port"])})==3
            and end-row["trace"][0]["start"]<128*o.NS and outcome["notifications"]==["CON"]*3
            and outcome["registrations"]==["ACK"]*2 and outcome["serials"]==[[0,1,2],[3,4]],
            "changed server schedule")
    outcome.update(quiet_ns=quiet, late=leaked, explicit="3" not in leaked, reset="5" not in leaked)
    if leaked:
        outcome.update(status="FAIL", reason="Notification after cancellation, body "+", ".join(leaked))
    return outcome


def capture(command, row):
    with ExitStack() as stack:
        port=row["port"]=stack.enter_context(b.server(command,{},mode="serve"))
        address=(b.LOOPBACK,port)
        sockets={k:stack.enter_context(b.datagram_socket()) for k in ("watch","write")}

        def step(who,action,arg):
            sock=sockets[who]
            start=time.perf_counter_ns()
            if action=="send":
                packet=arg
                require(sock.sendto(packet,address)==len(packet),"short send")
            else:
                packet,sender=o.receive_for(sock,arg*o.NS)
                require(sender is None or (sender==address and packet),"wrong server")
            row["trace"].append(dict(who=who,action=action,wire=packet.hex(),port=sock.getsockname()[1],
                                     start=start,elapsed=time.perf_counter_ns()-start))
            if action=="send" and arg.startswith(b"\x70\x00"):
                time.sleep(o.GUARD/o.NS)
            return packet

        native.server_lifecycle(step)
    row["verdict"]=lifecycle(row)


def identity(stage):
    files=sources()
    require(b.git(native.ROOT,"status","--porcelain","--",*files)=="","dirty capture inputs")
    executables={"default":stage/"observe-server-default.exe", "single":stage/"observe-server.exe"}
    deps={}
    for mode, exe in executables.items():
        log=stage/("build-1-overlay.log" if mode=="default" else "build-2.log")
        require(b.digest(log)==LOG[mode] and b.digest(exe)==BINARY[mode]
                and b.capture([exe,"version"])==POLICY["version"], "unknown executable")
        lines=log.read_text(encoding="utf-8-sig").splitlines()
        require(SOURCE[mode].upper() in lines[3] and BINARY[mode].upper() in "\n".join(lines[-2:]),
                "unknown source or program")
        deps[mode]=[line.strip() for line in lines if line.startswith("\tdep\t")]
    require(deps["single"]==deps["default"] and len(deps["default"])==11,"dependencies differ")
    return executables, dict(policy=POLICY, log=LOG, binaries=BINARY, dependencies=deps["default"],
                             suite=b.git(native.ROOT,"rev-parse","HEAD"), fixtures=SOURCE,
                             sources=files, python=sys.version, system=platform.platform())


def capacity_result(row):
    result = capacity.grade("go-coap",row)
    for step in row["steps"]:
        for e in step["events"]:
            msg = wire.decode(bytes.fromhex(e["wire"]))
            if e["who"] != step["who"]:
                require(msg.type == wire.CON and "ack" in e, "unconfirmed Go notification")
            if any(k==6 for k,_ in msg.options):
                require(msg.body in (b"0",b"1",b"2",b"3",b"4")
                        and o.counter.sequence(bytes.fromhex(e["wire"])) == int(msg.body),
                        "counter serial mismatch")
    return result


def verify(doc,suite):
    files=sources()
    archived = suite=="e3372b4c7237d185bb53fbd8aef7f36dc5fdb380"
    if archived:
        files["cross-library/benchmark/observe_capacity.py"]=(
            "eba909750c090f7120a04235c14603ded26a1316e34a575bb0f4b2c8c630d9dd")
        files["cross-library/benchmark/observe_go.py"]=(
            "9c4cce1a53a1ea67f879305c3f9ad49a39a394f7e3dc9be2fdf15eeceb76eaed")
    require(doc["suite"]==suite and re.fullmatch("[0-9a-f]{40}",suite)
            and doc["policy"]==POLICY and doc["log"]==LOG and doc["binaries"]==BINARY
            and doc["fixtures"]==SOURCE and doc["sources"]==files and set(doc["rows"])==set(BINARY)
            and all(type(doc[k]) is str and doc[k].strip() for k in ("system","python"))
            and datetime.fromisoformat(doc["finished"]).utcoffset() is not None, "wrong Go inputs")
    deps=doc["dependencies"]
    require(sha256(json.dumps(deps,sort_keys=True).encode()).hexdigest()==
            "4221e9db5b769edcfe05f41e84e1081a721d7844f415a33ad7cb321a94e0047a"
            and len(deps)==len(set(deps))==11 and
            "dep\tgithub.com/plgd-dev/go-coap/v3\tv3.6.0\th1:GczDqDxS2ZKBfaXD4LkCOuJ8WH+1HLJd3igqgtPNeQI=" in deps,
            "wrong go-coap dependency")
    previous=0
    results={}
    for mode,digest in BINARY.items():
        row=doc["rows"][mode]
        server=row["server"]
        cap=row["capacity"]
        events=server["trace"]
        require(row["binary"]==digest and previous < events[0]["start"]
                and events[-1]["start"]+events[-1]["elapsed"] < cap["steps"][0]["start"],
                "overlapping or misattributed runs")
        previous=cap["steps"][-1]["end"]
        outcomes=dict(server=lifecycle(server),capacity=capacity_result(cap))
        for k,observed in outcomes.items():
            require(json.dumps(observed,sort_keys=True)==json.dumps(row[k]["verdict"],sort_keys=True),
                    "changed Go outcome")
        results[mode]=outcomes
    if archived:
        # A syntactically valid transcript alone cannot identify its binary.
        raw=json.dumps(doc,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
        require(sha256(raw).hexdigest()=="335947549075a91c1299a55c079a758d4c87f3ab7c97632e7e88c463b274b734",
                "substituted Go acquisition")
    return results


def collect(stage, path):
    failed=path.with_suffix(".incomplete.json")
    require(not path.exists() and not failed.exists(),"choose a fresh path")
    commands,info=identity(stage)
    rows={}
    try:
        for mode,exe in commands.items():
            row=rows[mode]=dict(binary=BINARY[mode],server=dict(trace=[]))
            capture([exe],row["server"])
            row["capacity"]=capacity.capture([exe])
            row["capacity"]["verdict"]=capacity_result(row["capacity"])
            print(mode, row["server"]["verdict"]["status"],row["capacity"]["verdict"]["status"],flush=True)
        require(identity(stage)==(commands,info),"changed inputs")
        doc=dict(**info,rows=rows,finished=datetime.now(timezone.utc).isoformat())
        verify(doc,info["suite"])
    except Exception as exc:
        with failed.open("x",encoding="utf8") as stream:
            json.dump(dict(**info,incomplete=type(exc).__name__,rows=rows),stream,indent=2)
        raise
    with path.open("x",encoding="utf8",newline="\n") as stream:
        json.dump(doc,stream,indent=2,allow_nan=False)
        stream.write("\n")


if __name__=="__main__":
    parser=ArgumentParser(description=__doc__)
    parser.add_argument("record",type=Path)
    parser.add_argument("--capture",type=Path)
    parser.add_argument("--suite")
    args=parser.parse_args()
    if args.capture:
        collect(args.capture,args.record)
    data=json.loads(args.record.read_bytes())
    runs=verify(data,args.suite or b.git(native.ROOT,"rev-parse","HEAD"))
    for mode, report in runs.items():
        print(mode, report["server"]["reason"], report["capacity"]["status"])
    print(o.digest(args.record))
