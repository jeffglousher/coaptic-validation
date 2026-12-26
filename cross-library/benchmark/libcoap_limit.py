"""Observe two native libcoap admissions against a single NSTART transmission slot.

See ../peers/limit-c/README.md for the exact build, scope and replay procedure.
"""
import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import platform
import re
import secrets
import select
import sys

import client_soak as control
from client_soak import b, clock, observe, wire
from replay import require

ROOT = b.SUITE.parent
SOURCE = "cross-library/peers/limit-c/"
REVISION = "851533c3cf63d16984d370ce39d586ecb3694971"
ARCHIVE = "24a5a1e4a8bb7a3c5d4e1605d16316606868a03edbb93abcb8dce525ab40b5e8"
HOLD = 400_000_000
QUIET = 120_000_000
EVENT = 2_000_000_000
TOTAL = 7_000_000_000
POLICY = dict(
    case="R-CAPACITY", actor="libcoap", role="client", version="libcoap 4.3.5",
    revision=REVISION, archive=ARCHIVE,
    rfc=["7252#section-4.2", "7252#section-4.7", "7252#section-4.8",
         "7252#section-5.2.1", "7252#section-5.3.2"],
    obligation="Default NSTART 1. Two unprotected CON GET /test requests per cycle on one "
               "stock UDP session on Windows IPv4 loopback. No explicit blockwise or security mode.",
    procedure="Observe A on wire. Submit B without answering A. After native acceptance with a "
              "distinct MID and token, hold for 400 ms with socket processing active. Inspect "
              "poll count before sending 2.05 ACK for A. Observe B, check A receipt, reply to B "
              "and verify its receipt. Repeat on this session. Check 120 ms quiet after each "
              "cycle and exit. At most two seconds per step, seven seconds from READY to quiet.",
    expected="Four native send admissions and four exact challenge receipts. No B datagram before "
             "the first ACK of its cycle. One observed source port matching all native admissions.",
    oracle="libcoap_limit.replay. Verify returned MIDs, tokens, NSTART, native ticks, host monotonic "
           "timestamps, exact GET/ACK bytes, socket ownership, receipts and clean exit.",
    timing="Require 5 to 65535 completed polls with 10 ms timeout. Larger reports exceed this diagnostic counter budget. At least 375 ms "
           "on native ticks by CHECK, allowing 25 ms tick quantization relative to the host clock.",
    seed="Private random 16-byte seed. ACK body = SHA256(seed || uint8(index) || exact request)[:16].",
    limits="The ACK can release B before the A application callback. Delay is observed on the wire, "
           "not a refusal. No maximum queue, memory, Coaptic Call capacity, fairness or speed claim.",
    toolchain="CMake 4.4.3, VS 17 2022 x64 Release MSVC 19.44.35228.0 /O2 /Ob2 /MD /DNDEBUG",
    hold_ns=HOLD, quiet_ns=QUIET, event_ns=EVENT, total_ns=TOTAL,
)


def sources():
    paths = [SOURCE + p for p in ("CMakeLists.txt", "limit-libcoap.c")]
    paths += ["cross-library/benchmark/" + p + ".py" for p in
              ("libcoap_limit", "benchmark", "wire", "replay", "observe_peer", "client_soak", "stability")]
    return {p: observe.digest(ROOT / p) for p in paths}


def exercise(step, row):
    seed = bytes.fromhex(row["seed"])
    mids, tokens = set(), set()
    holds, polls, delays = [], [], []

    def submit(n):
        cmd = step("cmd", f"GET {n}")
        line = step("app")
        match = re.fullmatch(rf"SUBMIT {n} 1 ([1-9][0-9]{{0,4}}) ([0-9a-f]{{4}}) ((?:[0-9a-f]{{2}}){{1,8}})",
                             line["value"])
        require(match and 0 < line["received"] - cmd["start"] <= EVENT, "wrong native submission")
        port, mid, token = int(match[1]), bytes.fromhex(match[2]), bytes.fromhex(match[3])
        require(port == row.setdefault("peer", port) and 0 < port <= 65535 and port != row["port"],
                "wrong session port")
        require(mid not in mids and token not in tokens, "repeated MID or token")
        mids.add(mid)
        tokens.add(token)
        raw = wire.request("test", mid=mid, token=token)
        body = sha256(seed + bytes([n]) + raw).digest()[:16]
        ack = wire.response(wire.ACK, 69, mid, token, body)
        return raw.hex(), ack.hex(), f"RESULT {n} 69 {mid.hex()} {token.hex()} {body.hex()}", cmd, line

    for a in (1, 3):
        first, ack_a, receipt_a, first_command, _ = submit(a)
        require(step("rx", first)["end"]-first_command["start"] <= EVENT, "late A")
        second, ack_b, receipt_b, submit_b, accepted = submit(a + 1)
        step("owner", row["peer"])
        step("hold")
        check = step("cmd", "CHECK")
        live = step("app")
        report = re.fullmatch(rf"POLL {a+1} ([1-9][0-9]{{0,6}}) ([1-9][0-9]{{0,3}})", live["value"])
        require(report and live["received"] >= check["start"] and 5 <= int(report[1]) <= 65535 and
                check["start"]-accepted["received"]-25_000_000 <= int(report[2])*1_000_000
                <= live["received"]-submit_b["start"]+25_000_000,
                "no evidence of active native polling")
        polls.append(int(report[1]))
        sent = step("tx", ack_a)
        holds.append(sent["start"] - accepted["received"])
        require(HOLD <= holds[-1] <= EVENT, "ACK outside hold budget")
        # libcoap flushes its delay queue when an ACK arrives. The UDP observation
        # and stdout pump may deliver B and the A callback in either host order.
        observed = step("rx", second)
        delays.append(observed["end"] - sent["start"])
        require(0 < delays[-1] <= EVENT, "late B")
        require(0 < step("app", receipt_a)["received"]-sent["start"] <= EVENT, "A receipt timing")
        sent = step("tx", ack_b)
        require(0 < step("app", receipt_b)["received"]-sent["start"] <= EVENT, "B receipt timing")
        step("quiet")
    step("cmd", "STOP")
    step("exit", "0")
    step("quiet")
    return dict(status="PASS", completions=4, queued=2, immediate_refusals=0, reused=2,
                hold_ns=holds, polls=polls, release_to_wire_ns=delays)


def replay(row):
    require(set(row) == {"port", "peer", "seed", "trace"} and
            all(type(p) is int and 0 < p <= 65535 for p in (row["port"], row["peer"])) and
            re.fullmatch("[0-9a-f]{32}", row["seed"]) and type(row["trace"]) is list,
            "invalid ports, seed or trace")
    events = iter(row["trace"])
    previous = 0

    def step(action, expected=None):
        nonlocal previous
        event = next(events, None)
        keys = {"action", "value", "start", "end"}
        if action in ("rx", "tx"):
            keys.add("peer")
        if action == "app":
            keys.add("received")
        require(type(event) is dict and set(event) == keys and event["action"] == action,
                "unexpected trace event")
        start, end = event["start"], event["end"]
        require(type(start) is type(end) is int and previous <= start < end <= TOTAL
                and end-previous <= EVENT, "event outside budget")
        previous = end
        if action in ("tx", "rx"):
            require(type(event["peer"]) is int and event["peer"] == row["peer"], "different UDP socket")
        if action == "owner":
            require(type(event["value"]) is int, "missing socket ownership check")
        if action == "app":
            require(type(event["received"]) is int and 0 <= event["received"] <= end
                    and type(event["value"]) is str, "invalid native receipt")
        if action in ("quiet", "hold"):
            require(event["value"] is None and end-start >= (QUIET if action == "quiet" else HOLD),
                    "missing quiet interval")
        require(expected is None or event["value"] == expected, "wire or application mismatch")
        return event

    result = exercise(step, row)
    exhausted = object()
    require(next(events, exhausted) is exhausted, "trailing event")
    return result


def capture(exe, row):
    row.update(seed=secrets.token_hex(16), trace=[])
    with ExitStack() as stack:
        sock, proc, lines, process, pump = control.start(stack, [str(exe)])
        origin = clock()
        row["port"] = sock.getsockname()[1]

        def step(action, expected=None):
            start = clock()-origin
            event = dict(action=action, start=start, value=expected)
            if action in ("cmd", "tx"):
                require(not select.select([sock], [], [], 0)[0] and lines.empty(), "early packet or result")
            if action == "cmd":
                data = (expected + "\n").encode("ascii")
                require(proc.stdin.write(data) == len(data), "short command")
            elif action == "owner":
                ports = [c.laddr.port for c in process.net_connections(kind="udp4")]
                require(ports == [expected], "client does not own exactly this UDP socket")
            elif action == "rx":
                raw, addr = observe.receive_for(sock, EVENT)
                require(addr == (b.LOOPBACK, row["peer"]), "wrong endpoint or missing native GET")
                event.update(peer=addr[1], value=raw.hex())
            elif action == "tx":
                raw = bytes.fromhex(expected)
                event["peer"] = row["peer"]
                require(sock.sendto(raw, (b.LOOPBACK, row["peer"])) == len(raw), "short write")
            elif action == "app":
                at, value = lines.get(timeout=2)
                if not re.fullmatch(r"(SUBMIT|POLL|RESULT) [a-f0-9 ]{1,96}", value):
                    row["diagnostic_sha256"] = sha256(value.encode()).hexdigest()
                    raise ValueError("unexpected client diagnostic")
                event.update(received=at-origin, value=value)
            elif action in ("hold", "quiet"):
                end = origin + start + (HOLD if action == "hold" else QUIET)
                while (left := end-clock()) > 0:
                    if select.select([sock], [], [], left/1e9)[0]:
                        raw, addr = sock.recvfrom(2048)
                        require(addr == (b.LOOPBACK, row["peer"]), "unrelated UDP traffic")
                        row["trace"].append(dict(action="early", peer=addr[1], value=raw.hex(),
                                                 start=start, end=clock()-origin))
                        raise ValueError("unexpected transmission")
                require(lines.empty(), "unexpected application output")
            elif action == "exit":
                event["value"] = str(proc.wait(timeout=2))
                pump.join(1)
                require(not pump.is_alive() and lines.qsize() == 1 and lines.get()[1] == "", "trailing output")
            else:
                raise ValueError("unknown event")
            event["end"] = clock()-origin
            row["trace"].append(event)
            require(expected is None or event["value"] == expected, "unexpected wire or result")
            require(event["end"] <= TOTAL and event["end"]-start <= EVENT, "time budget exceeded")
            return event

        result = exercise(step, row)
    require(result == replay(row), "replay differs")
    return result


def identity(stage, diagnostic):
    exe, log = stage/"Release/limit-libcoap.exe", stage/"build.log"
    suite = b.git(ROOT, "rev-parse", "HEAD")
    require(suite and (diagnostic or b.git(ROOT, "status", "--porcelain") == ""), "clean source required")
    inputs = sources()
    binary = b.digest(exe)
    lines = log.read_text(encoding="utf-8-sig").splitlines()
    for line in ("cmake version 4.4.3", "-- The C compiler identification is MSVC 19.44.35228.0",
                 f"-- Reusing stock libcoap {REVISION}, archive SHA256 {ARCHIVE}",
                 "Source SHA256 " + inputs[SOURCE + "limit-libcoap.c"],
                 "CMake SHA256 " + inputs[SOURCE + "CMakeLists.txt"], "Executable SHA256 " + binary):
        require(lines.count(line) == 1, "missing build receipt or changed inputs")
    require(any("CL.exe /c" in line and "limit-libcoap.c" in line and
                all(opt in line for opt in ("/O2 ", "/Ob2 ", "/MD ", "/D NDEBUG ")) for line in lines)
            and any("link.exe " in line and "limit-libcoap.exe" in line and
                    "Release\\coap-3.lib" in line and "/MACHINE:X64" in line for line in lines),
            "wrong compile or link")
    require(b.capture([str(exe), "version"]) == POLICY["version"], "native library version")
    return dict(suite=suite, policy=POLICY, diagnostic=diagnostic, sources=inputs, binary=binary,
                build=b.digest(log), python=sys.version, python_sha256=b.digest(Path(sys.executable)),
                psutil=control.psutil.__version__, os=platform.platform())


def verify(doc, suite, *, diagnostic=False):
    require(set(doc) == {"suite", "policy", "diagnostic", "sources", "binary", "build", "python",
                         "python_sha256", "psutil", "os", "row", "result", "finished"} and
            doc["diagnostic"] is diagnostic and re.fullmatch("[0-9a-f]{40}", suite) and
            doc["os"].startswith("Windows-") and doc["suite"] == suite and doc["policy"] == POLICY and doc["sources"] == sources(),
            "changed profile or source")
    require(all(re.fullmatch("[a-f0-9]{64}", doc[k]) for k in ("binary", "build", "python_sha256")) and
            datetime.fromisoformat(doc["finished"]).tzinfo == timezone.utc and
            all(type(doc[k]) is str and doc[k].strip() and doc[k].isprintable() and len(doc[k]) < 256
                for k in ("python", "os", "psutil")), "invalid runtime or receipts")
    result = replay(doc["row"])
    require(json.dumps(result,sort_keys=True) == json.dumps(doc["result"],sort_keys=True), "changed verdict")
    return result


def collect(stage, path, diagnostic):
    failed = path.with_suffix(".incomplete.json")
    require(not path.exists() and not failed.exists(), "choose a fresh output")
    doc = identity(stage, diagnostic)
    try:
        doc["row"] = {}
        doc["result"] = capture(stage/"Release/limit-libcoap.exe", doc["row"])
        require(identity(stage, diagnostic) == {k: v for k, v in doc.items() if k not in ("row", "result")},
                "inputs changed during test")
        doc["finished"] = datetime.now(timezone.utc).isoformat()
        verify(doc, doc["suite"], diagnostic=diagnostic)
    except Exception as exc:
        control.save(failed, dict(**doc, interruption=type(exc).__name__))
        raise
    control.save(path, doc)
    print(observe.digest(path), doc["result"])


def pinned(path, suite, digest):
    raw = path.read_bytes().replace(b"\r\n", b"\n")
    require(sha256(raw).hexdigest() == digest, "substituted acquisition")
    return verify(json.loads(raw), suite)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("record", type=Path)
    parser.add_argument("--capture", type=Path)
    parser.add_argument("--diagnostic", action="store_true")
    parser.add_argument("--suite")
    parser.add_argument("--sha256")
    args = parser.parse_args()
    if args.capture and not (args.suite or args.sha256):
        collect(args.capture, args.record, args.diagnostic)
    elif args.suite and args.sha256 and not (args.capture or args.diagnostic):
        print(pinned(args.record, args.suite, args.sha256))
    else:
        parser.error("use --capture STAGE [--diagnostic] or replay with --suite and --sha256")
