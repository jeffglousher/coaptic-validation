"""Recheck interruption and probe token support on the same five retained builds."""
from argparse import ArgumentParser
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import platform
import subprocess
import sys
import time

from audit_release import load_archive
import benchmark as b
from block2_receiver import inputs
import interruption
from replay import require
import wire

TOKEN = dict(case="P-EXT-TOKEN", role="server",
             rfc=["8974#section-2.1", "8974#section-2.2.2", "7252#section-4.2"],
             obligation="Conditional extension. Observe the configured server's support with stateful CON.",
             procedure="One socket per server. GET /test with 8,9,12,13,32,8 token bytes on fresh MIDs.",
             expected="Piggybacked 2.05 with exact token and body. Record RST or error separately. "
                      "Confirm ordinary GET before and after.",
             limits="Single stateful trial per length on unprotected UDP. Timeout cannot establish "
                    "lack of implementation. No stateless-client or all-token-length claim.",
             lengths=[8, 9, 12, 13, 32, 8], deadline_ms=2000)
SOURCES = ("interruption.py", "retained_cases.py", "block2_receiver.py", "wire.py",
           "benchmark.py", "replay.py", "../peers/aiocoap_peer.py")


def source_files():
    return {name: sha256((b.HERE/name).read_bytes().replace(b"\r\n", b"\n")).hexdigest()
            for name in SOURCES}


def identity(base):
    receipt = inputs(base)
    hashes = receipt["hashes"]
    hashes["coaptic"] = hashes.pop("candidate")
    return dict(core=receipt["candidate"], hashes=hashes, versions=receipt["versions"],
                python_adapter=receipt["adapter"], sources=source_files(),
                builds=["/five_server/inputs", "/udp_features"])


def packet(i):
    length = TOKEN["lengths"][i]
    token = bytes(1 + i + k for k in range(length))
    prefix = bytes([length-13]) if length >= 13 else b""
    return (bytes([0x40 + min(length, 13), 1, 0x13, i]) + prefix + token + b"\xb4test")


def token_result(row):
    events = row["events"]
    require(len(events) == len(TOKEN["lengths"]), "missing probe")
    results = []
    for i, event in enumerate(events):
        tx = packet(i)
        require(event["tx"] == tx.hex() and type(event["ns"]) is int and event["ns"] > 0,
                "wrong test input or interval")
        rx = event["rx"]
        if rx is None:
            require(event["ns"] >= TOKEN["deadline_ms"]*1_000_000, "short deadline")
            results.append("timeout")
            continue
        data = bytes.fromhex(rx)
        if event["ns"] > TOKEN["deadline_ms"]*1_000_000:
            results.append("late")
        elif data == b"\x70\x00" + tx[2:4]:
            results.append("reset")
        elif len(data) < 4 or data[0] != tx[0]+32 or data[2:4] != tx[2:4] or data[4:len(tx)-5] != tx[4:-5]:
            results.append("unmatched")
        else:
            # Strip the fully verified token and its length extension for the base option parser.
            try:
                msg = wire.decode(b"\x60" + data[1:4] + data[len(tx)-5:])
                if msg.code in (128, 163):
                    results.append("refused")
                elif (msg.code == 69 and msg.body == b"qualification"
                      and (not msg.options or msg.options in ([(12, b"")], [(12, b"*")]))):
                    results.append("echo")
                else:
                    results.append("wrong reply")
            except wire.Mismatch:
                results.append("malformed")
    if results[0] != "echo":
        status = "BLOCKED"
    elif results[-1] != "echo" or any(x in ("wrong reply", "unmatched", "malformed") for x in results):
        status = "FAIL"
    elif all(x == "echo" for x in results):
        status = "PASS"
    else:
        status = "PARTIAL"
    return dict(status=status, observations=results,
                echoed=[n for n, r in zip(TOKEN["lengths"], results, strict=True) if n > 8 and r == "echo"])


def token_trial(command):
    events = []
    diagnostics = {}
    with b.server(command, diagnostics) as port, b.datagram_socket() as sock:
        sock.connect((b.LOOPBACK, port))
        for i in range(len(TOKEN["lengths"])):
            tx = packet(i)
            start = time.perf_counter_ns()
            sock.send(tx)
            rx = None
            while (remaining := TOKEN["deadline_ms"]*1_000_000 - (time.perf_counter_ns()-start)) > 0:
                sock.settimeout(remaining/1e9)
                try:
                    rx = sock.recv(65535).hex()
                    break
                except TimeoutError:
                    continue
            events.append(dict(tx=tx.hex(), rx=rx, ns=time.perf_counter_ns()-start))
    record = dict(events=events)
    record["result"] = token_result(record)
    return record


def verify(record, base):
    expected = identity(base)
    require(record["identity"] == expected and record["token_policy"] == TOKEN, "changed inputs")
    require(set(record["tokens"]) == set(interruption.PEERS), "changed token peers")
    for row in record["tokens"].values():
        require(row["result"] == token_result(row), "changed token grade")
    interruption.verify(record["interruption"],
                        dict(implementations={k: dict(executable_sha256=h) for k,h in expected["hashes"].items()}))


def collect(rust, native, candidate, python, base):
    suite = b.git(b.SUITE, "rev-parse", "HEAD")
    spec = identity(base)
    commands = {"coaptic": [candidate/"coaptic-udp.exe"], "libcoap": [native/"common-libcoap.exe"],
                "go-coap": [native/"common-coap.exe"], "coap-rs": [rust/"fixed-rs.exe"],
                "aiocoap": [python, b.PEERS/"aiocoap_peer.py"]}

    def check():
        require(suite and b.git(b.SUITE, "rev-parse", "HEAD") == suite and
                all(sha256(subprocess.check_output(["git", "show", f"{suite}:cross-library/{(b.HERE/k).resolve().relative_to(b.SUITE).as_posix()}"],
                                                   cwd=b.SUITE).replace(b"\r\n", b"\n")).hexdigest() == digest
                    for k, digest in spec["sources"].items()) and spec == identity(base),
                "runner files changed")
        require({k: b.digest(v[0]) for k,v in commands.items()} == spec["hashes"]
                and b.digest(commands["aiocoap"][1]) == spec["python_adapter"], "changed binary")
        for k, cmd in commands.items():
            require(b.capture([*cmd, "version"]) == spec["versions"][k], "peer version")
    check()
    gap = dict(rows={}, policy=interruption.POLICY)
    result = dict(identity=spec, suite=suite, python=sys.version, os=platform.platform(),
                  token_policy=TOKEN, tokens={}, interruption=gap)
    for key, cmd in commands.items():
        tokens = token_trial(cmd)
        result["tokens"][key] = tokens
        print(key, tokens["result"], flush=True)
        row = interruption.run(cmd)
        row.update(sha256=spec["hashes"][key])
        row["grades"] = {role: interruption.grade(row, role) for role in ("client", "server")}
        gap["rows"][key] = row
        print(key, row["grades"], flush=True)
    check()
    interruption.seal(gap)
    result["finished"] = datetime.now(timezone.utc).isoformat()
    return result


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("record", type=Path)
    parser.add_argument("--capture", type=Path, nargs=4, metavar=("RUST", "NATIVE", "CANDIDATE", "PYTHON"))
    args = parser.parse_args()
    base = load_archive()
    if args.capture:
        require(not args.record.exists(), "select new output")
        record = collect(*args.capture, base)
        verify(record, base)
        with args.record.open("x", encoding="utf8", newline="\n") as output:
            json.dump(record, output, indent=2)
            output.write("\n")
    else:
        verify(json.loads(args.record.read_bytes()), base)
        print("Replayed token discovery and both interruption roles across five stacks.")
