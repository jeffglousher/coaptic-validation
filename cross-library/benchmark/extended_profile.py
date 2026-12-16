"""Extended-token roles and directions with two explicitly configured native UDP peers."""
import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import platform
import subprocess
import sys
import time

import benchmark as b
import retained_cases as compact
from replay import require
import wire

WIDE = ("coaptic", "libcoap")
CONTROL = "reference"
LENGTHS = (8, 9, 12, 13, 32)
POLICY = dict(cases=["P-EXT-TOKEN", "I-EXT-TOKEN"], rfc=["8974#section-2.1",
              "8974#section-2.2.2", "7252#section-5.3.1"],
              obligation="Conditional. Stateful, unprotected IPv4 UDP GET. Known 32-byte-capable peers.",
              configuration="Wide token storage 32 bytes. Coaptic Constrained dimensions, Blockwise off. "
                            "libcoap unprotected with context maximum 32. Distinct from the base builds.",
              procedure="Fresh client for each length. Relay unmodified datagrams in each direction. "
                        "For reference only, send a wrong final token byte with a different body first. "
                        "Include the libcoap capability probe. Keep the independent server checks separate.",
              expected="Echo entire token in 2.05 ACK, exact 13-byte body, exact client result. "
                       "Discovery response must echo its token and indicate support.",
              lengths=list(LENGTHS), deadline_ms=3000, oracle="extended_profile.verify",
              limits="One trial per length. No stateless operation, protected profile or timing comparison.")
FILES = ["cross-library/benchmark/"+p for p in ("extended_profile.py","retained_cases.py","benchmark.py","wire.py")]
FILES += ["cross-library/peers/"+p for p in ("extended-libcoap.c","extended-c/CMakeLists.txt",
          "coaptic-udp/examples/coaptic-extended.rs","coaptic-udp/Cargo.toml")]
FILES += ["cross-library/Cargo.lock", "tools/benchmark/peers/libcoap/CMakeLists.txt"]


CLIENT_SOURCE = "cross-library/peers/coaptic-udp/examples/coaptic-extended.rs"
# The first two private controls used the panic-on-error client. Do
# not retrospectively assign the revised error handling to those runs.
ORIGINAL_CLIENT = "5b48b146a80c89445fbd71ac4d47555fd8c25f0b55ff09277c3f88a19fde0572"


def sources():
    return {p: sha256((b.SUITE.parent/p).read_bytes().replace(b"\r\n",b"\n")).hexdigest() for p in FILES}


def plan():
    for key in WIDE:
        for other in (CONTROL, WIDE[1-WIDE.index(key)]):
            for n in LENGTHS:
                yield key, other, n


def prefix(raw, n):
    expected = min(13,n)
    require(len(raw) >= 4+n+(n>=13) and raw[:2] == bytes([0x40+expected,1]) and
            (n < 13 or raw[4] == n-13), "GET prefix")
    return raw[:4+n+(n>=13)]


def reference(header, discovery=False, wrong=False):
    head = bytes([header[0]+32,132 if discovery else 69])+header[2:]
    if wrong:
        return head[:-1]+bytes([head[-1]^1])+b"\xffwrong"
    return head+b"\xff"+(b"Not Found" if discovery else b"qualification")


def result(row):
    events = row["events"]
    discover = row["client"] == "libcoap"
    ref = row["server"] == CONTROL
    require(type(row["ns"]) is int and row["ns"] > 0 and type(row["exit"]) is int, "missing client timing")
    require(len(events) <= 1+discover, "extra exchange")
    if row["stop"] != "complete":
        return "PARTIAL", row["stop"]
    require(len(events) == 1+discover, "missing exchange")
    mids = set()
    for i, event in enumerate(events):
        probe = discover and i == 0
        n = 32 if probe else row["length"]
        tx = bytes.fromhex(event["tx"])
        header = prefix(tx,n)
        require(header[2:4] not in mids, "MID reuse")
        mids.add(header[2:4])
        require(tx[len(header):] == (b"\x50" if probe else b"\xb4test"), "wrong resource")
        require(type(event["ns"]) is int and 0 < event["ns"] <= row["ns"], "invalid exchange time")
        rx = bytes.fromhex(event["rx"])
        if ref:
            require(rx == reference(header, probe), "altered stimulus")
            if not probe:
                require(event["wrong"] == reference(header, wrong=True).hex() and
                        25_000_000 <= event["guard_ns"] <= event["ns"], "missing suffix control")
        else:
            require("wrong" not in event and event["forwarded"] == event["tx"] and event["returned"] == event["rx"],
                    "changed relay datagram")
        if len(rx) < len(header) or rx[0] != header[0]+32 or rx[2:len(header)] != header[2:]:
            return "FAIL", "ACK does not echo the exact MID and extended token"
        msg = wire.decode(b"\x60" + rx[1:4] + rx[len(header):])
        # RFC 8974 Section 2.2.2. A valid response echoing this probe's
        # token shows recognition even when the server returns an error.
        if probe:
            require(msg.code >> 5 in (2, 4, 5), "not a discovery response")
        elif msg.code != 69 or msg.body != b"qualification" or msg.options not in ([], [(12,b"*")], [(12,b"")]):
            return "FAIL", "wrong GET response"
    require(sum(e["ns"] for e in events) <= row["ns"], "overlapping events")
    if row["ns"] > POLICY["deadline_ms"]*1000000 or row["exit"] or row["stdout"] != "RESULT 69 7175616c696669636174696f6e":
        return "FAIL", "receipt or deadline"
    return "PASS", "Exact extended token and verified client completion"


def transaction(key, other, n, commands):
    row = dict(client=key, server=other, length=n, events=[], stop="complete")
    with ExitStack() as stack:
        relay = stack.enter_context(b.datagram_socket())
        relay.settimeout(2)
        if other != CONTROL:
            origin = stack.enter_context(b.datagram_socket())
            origin.connect((b.LOOPBACK, stack.enter_context(b.server(commands[other], {}))))
            origin.settimeout(2)
        start = time.perf_counter_ns()
        cmd = commands[key]+["benchmark-get", f"{b.LOOPBACK}:{relay.getsockname()[1]}", "test", str(n)]
        proc = stack.enter_context(subprocess.Popen(cmd, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE))
        stack.callback(b.stop, proc)
        client = None
        try:
            for probe in ([True,False] if key == "libcoap" else [False]):
                tx, addr = relay.recvfrom(2048)
                tick = time.perf_counter_ns()
                client = client or addr
                require(addr == client and addr[0] == b.LOOPBACK, "unexpected client")
                event = dict(tx=tx.hex())
                row["events"].append(event)
                if other == CONTROL:
                    header = prefix(tx,32 if probe else n)
                    if not probe:
                        wrong = reference(header,wrong=True)
                        relay.sendto(wrong,client)
                        event["wrong"] = wrong.hex()
                        guard = time.perf_counter_ns()
                        time.sleep(0.025)
                        event["guard_ns"] = time.perf_counter_ns()-guard
                    rx = reference(header,probe)
                else:
                    origin.send(tx)
                    rx = origin.recv(2048)
                    event.update(forwarded=tx.hex(), returned=rx.hex())
                relay.sendto(rx,client)
                event.update(rx=rx.hex(), ns=time.perf_counter_ns()-tick)
            output,_ = proc.communicate(timeout=2)
        except (TimeoutError,subprocess.TimeoutExpired):
            row["stop"] = "incomplete exchange"
            b.stop(proc)
            output,_ = proc.communicate()
        row.update(exit=proc.returncode, stdout=output.strip()[:256], ns=time.perf_counter_ns()-start)
    row["status"],row["reason"] = result(row)
    return row


def verify(data):
    expected = sources()
    if data["suite"] == "2481db450d65932d72e2b5e6338a5312cb4acac9":
        expected[CLIENT_SOURCE] = ORIGINAL_CLIENT
        # Re-evaluate that specific collector with the corrected discovery oracle.
        expected[FILES[0]] = "4db56a2fd8ed79975aa428bde579a119b532779016f81ef1ef3c63e7c8e11944"
    require(data["policy"] == POLICY and data["sources"] == expected, "profile inputs")
    require(data["versions"] == {"libcoap":"libcoap 4.3.5","coaptic":"0.0.10"}
            and len(set(data["hashes"].values())) == 2, "peers")
    require([(r["client"],r["server"],r["length"]) for r in data["rows"]] == list(plan()), "trial coverage")
    require(set(data["servers"]) == set(WIDE), "server roles")
    for key, server in data["servers"].items():
        require(server["result"] == compact.token_result(server) and server["binary"] == data["hashes"][key],
                "wrong server outcome")
    for row in data["rows"]:
        require((row["status"],row["reason"]) == result(row), "wrong transfer outcome")


def capture(rust, native):
    commands = dict(coaptic=[rust/"coaptic-extended.exe"], libcoap=[native/"Release/extended-libcoap.exe"])
    core = b.SUITE.parent/"coaptic-benchmark-source"
    def identity():
        require(b.git(core,"status","--porcelain") == "" and b.git(b.SUITE.parent,"status","--porcelain","--",*FILES) == "",
                "modified source")
        return dict(suite=b.git(b.SUITE,"rev-parse","HEAD"),core=b.git(core,"rev-parse","HEAD"),sources=sources(),
                    hashes={k:b.digest(v[0]) for k,v in commands.items()},
                    versions={k:b.capture([*v,"version"]) for k,v in commands.items()})
    fixed = identity()
    rows = []
    servers = {}
    for key in WIDE:
        servers[key] = dict(compact.token_trial(commands[key]),binary=fixed["hashes"][key])
    for key,other,n in plan():
        row = transaction(key,other,n,commands)
        print(key,other,n,row["status"],row["reason"],flush=True)
        rows.append(row)
    require(fixed == identity(), "source changed during capture")
    return dict(**fixed, policy=POLICY, rows=rows, servers=servers, os=platform.platform(), python=sys.version,
                finished=datetime.now(timezone.utc).isoformat())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path)
    parser.add_argument("--capture", type=Path, nargs=2)
    args = parser.parse_args()
    if args.capture:
        require(not args.path.exists(),"use a new record")
        data = capture(*args.capture)
        verify(data)
        with args.path.open("x",encoding="utf8",newline="\n") as out:
            json.dump(data,out,indent=2)
            out.write("\n")
    else:
        verify(json.loads(args.path.read_bytes()))
        print("Replayed wide client, server and both independent directions.")
