"""Check P-OBSERVE in both roles against independent loopback wire fixtures.

From cross-library/benchmark use python -B observe_peer.py NEW_FILE --capture
in a clean checkout. The diagnostic flag permits dirty test runs and marks them
ineligible. Omit --capture to replay a report with the same source files.
"""
import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
from hashlib import sha256
from importlib import metadata
import json
from pathlib import Path
import platform
import queue
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time

import benchmark as b
from replay import require

INTEROP = b.SUITE.parent / "tools/interop"
sys.path.insert(0, str(INTEROP))
import observe_counter as counter

ADAPTER = b.PEERS / "observe_aiocoap.py"
PEER = "aiocoap"
VERSION = "0.4.16"
PACKAGE_SHA256 = "bf920ac18e26fc0a4353feb695839db0fea2574f6434fc497916668fccc205bc"
NS = 1_000_000_000
GUARD = 250_000_000
QUIET = 5 * NS

POLICY = {
    "case": "P-OBSERVE", "obligation": "Conditional",
    "applicability": "Observable /counter over unprotected UDP IPv4 loopback.",
    "fixture": "One relationship at a time. The reference ignores the first cancellation reply and sends a second fresh CON, modeling a missed RST.",
    "seed": "Fixed counter schedule and reference MIDs. Client token and MID chosen by the tested library.",
    "server": {
        "rfc": ["7641#section-4.1", "7641#section-4.2", "7641#section-4.4", "7641#section-4.5"],
        "procedure": "Register, change twice, explicit cancellation, change, quiet, register again, change, RST, change, quiet, read back.",
        "expected": "Ordered values 0 to 2, 3 to 4, two silent five-second intervals, final GET body 5.",
        "oracle": "tools/interop/observe_counter.py lifecycle and wire replay on two sockets.",
        "transport": "simplesocketserver",
    },
    "client": {
        "rfc": ["7641#section-3.1", "7641#section-3.4", "7641#section-3.5", "7641#section-3.6"],
        "procedure": "Register, send CON updates around wrap with a stale insertion, confirm local cancellation, wait 250–500 ms, send two new CON updates, wait five seconds, GET.",
        "expected": "Report 0, 1, 2 with no stale delivery. Reset each post-cancel CON, deliver no more updates and read 4 under a new token.",
        "oracle": "Exact datagrams, same socket, native application receipts, monotonic guard and quiet times, clean client exit.",
        "transport": "simple6",
        "limits": "The first RST deadline is a fixture objective. RFC 7641 section 3.5 depends on internal token recognition. No explicit client deregistration claim.",
    },
    "limits": "One lifecycle per role. No independent endpoint pair, CPU ranking, physical or persistence conclusion.",
}


def digest(path):
    return sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def sources():
    files = [Path(__file__), ADAPTER, b.HERE / "benchmark.py", b.HERE / "wire.py",
             b.HERE / "replay.py", b.HERE / "cases.json",
             *(INTEROP / f for f in ("observe_counter.py", "observe_controls.py", "run.py"))]
    return {p.resolve().relative_to(b.SUITE.parent).as_posix(): digest(p) for p in files}


def identity():
    package = metadata.distribution(PEER)
    require(package.version == VERSION, "unexpected aiocoap version")
    root = Path(package.locate_file(PEER))
    hashes = {p.relative_to(root).as_posix(): digest(p) for p in sorted(root.rglob("*.py"))}
    require(sha256(json.dumps(hashes, sort_keys=True).encode()).hexdigest() == PACKAGE_SHA256,
            "different aiocoap source distribution")
    return dict(suite=b.git(b.SUITE, "rev-parse", "HEAD"),
                dirty=b.git(b.SUITE, "status", "--porcelain") != "", sources=sources(),
                implementation=PEER, version=package.version,
                package_sha256=PACKAGE_SHA256,
                python=sys.version, executable_sha256=b.digest(Path(sys.executable)),
                os=platform.platform(), target=platform.machine())


def receive_for(sock, budget_ns):
    # Windows can end one socket wait early. Keep listening through the
    # declared monotonic interval, including the final fractional tick.
    deadline = time.perf_counter_ns() + budget_ns
    while (left := deadline - time.perf_counter_ns()) > 0:
        sock.settimeout(left / NS)
        try:
            return sock.recvfrom(1473)
        except socket.timeout:
            continue
    return b"", None


def capture_server(command, row):
    with ExitStack() as stack:
        port = stack.enter_context(b.server(command, {}, mode="serve"))
        row["port"] = port
        address = (b.LOOPBACK, port)
        sockets = {name: stack.enter_context(b.datagram_socket()) for name in ("watch", "write")}

        def exchange(who, action, arg):
            sock = sockets[who]
            start = time.perf_counter_ns()
            if action == "send":
                packet = arg
                require(sock.sendto(packet, address) == len(packet), "short send")
            else:
                packet, sender = receive_for(sock, arg * NS)
                require(sender is None or (sender == address and packet), "wrong peer or empty datagram")
            event = dict(who=who, action=action, wire=packet.hex(), port=sock.getsockname()[1],
                         start=start, elapsed=time.perf_counter_ns() - start)
            row["trace"].append(event)
            return counter.validate(event, who, action, arg)

        counter.lifecycle(exchange)


def server_result(row):
    port = row["port"]
    trace = row["trace"]
    require(type(port) is int and 0 < port <= 65535 and 1 <= len(trace) <= 40, "server trace")
    require(all(e["port"] != port and e["elapsed"] <= 6 * NS for e in trace), "server endpoint or clock")
    result = counter.replay(trace)
    return dict(status="PASS", result=result, quiet_ns=[e["elapsed"] for e in trace if e["action"] == "quiet"])


def read_get(packet, observe):
    require(len(packet) >= 6 and 0x41 <= packet[0] <= 0x48 and packet[1] == 1, "expected CON GET")
    token = counter.packet_token(packet)
    options = [(6, b"")] if observe else []
    expected = counter.coap_message(1, int.from_bytes(packet[2:4], "big"), token, options + counter.PATH)
    require(packet == expected, "wrong Observe value, options or resource")
    return token


def response(mid, token, value, serial=None, ack=False):
    options = []
    if serial is not None:
        options.append((6, serial.to_bytes((serial.bit_length() + 7)//8, "big")))
    packet = counter.coap_message(69, mid, token, options, value)
    return bytes([0x60 | len(token)]) + packet[1:] if ack else packet


def lifecycle(step):
    """The wire fixture never obtains expected application values from the adapter."""
    first = step("rx")
    token = read_get(first, True)
    first_mid = int.from_bytes(first[2:4], "big")
    step("tx", response(first_mid, token, b"0", 0xfffffe, ack=True))
    step("app", f"INITIAL 69 {token.hex()} 16777214 30")
    for mid, serial, value in ((0x2e01, 0xffffff, b"1"), (0x2e02, 0xfffffd, b"9"), (0x2e03, 0, b"2")):
        step("tx", response(mid, token, value, serial))
        require(step("rx") == b"\x60\x00" + mid.to_bytes(2, "big"), "notification ACK")
        if serial != 0xfffffd:
            step("app", f"UPDATE 69 {token.hex()} {serial} {value.hex()}")
        else:
            step("quiet", GUARD)
    step("app", "CANCEL 2")
    step("quiet", GUARD)
    replies = []
    for mid, serial, value in ((0x2e04, 1, b"3"), (0x2e05, 2, b"4")):
        step("tx", response(mid, token, value, serial))
        reply = step("rx")
        require(len(reply) == 4 and reply[:2] in (b"\x60\x00", b"\x70\x00")
                and reply[2:] == mid.to_bytes(2, "big"), "invalid cancellation reply")
        replies.append("ACK" if reply[0] == 0x60 else "RST")
    step("quiet", QUIET)
    step("command", "READ")
    last = step("rx")
    final_token = read_get(last, False)
    require(final_token != token and last[2:4] != first[2:4], "readback reused token or MID")
    step("tx", response(int.from_bytes(last[2:4], "big"), final_token, b"4", ack=True))
    step("app", f"FINAL 69 {final_token.hex()} None 34")
    step("app", "COUNT 2")
    step("exit", "0")
    passed = replies == ["RST", "RST"]
    return dict(status="PASS" if passed else "FAIL", post_cancel=replies,
                received=["0", "1", "2"], final="4",
                reason="Both fresh CON updates reset" if passed else
                "Immediate passive cancellation objective missed. Received " + ", ".join(replies))


def event_value(event, action, expected):
    require(event["action"] == action, "unexpected action")
    elapsed = event["elapsed"]
    require(type(elapsed) is int and 0 < elapsed <= 6 * NS, "invalid event time")
    value = event["value"]
    if action == "quiet":
        require(value == "" and elapsed >= expected, "short or interrupted quiet window")
    elif action == "rx":
        require(elapsed <= 3 * NS and 8 <= len(value) <= 2944, "receive deadline or length")
        packet = bytes.fromhex(value)
        require(packet.hex() == value, "unexpected client wire encoding")
        return packet
    else:
        require(value == (expected.hex() if action == "tx" else expected), "wrong wire or application receipt")


def client_result(row):
    port, peer = row["port"], row["peer"]
    require(type(port) is int and type(peer) is int and 0 < port <= 65535 and
            0 < peer <= 65535 and port != peer, "invalid socket identity")
    trace = row["trace"]
    it = iter(trace)
    end = 0
    cancellation = None

    def step(action, arg=None):
        nonlocal end, cancellation
        event = next(it, None)
        require(event and type(event["start"]) is int and event["start"] >= end, "missing or overlapping event")
        require(set(event) == {"action", "peer", "value", "start", "elapsed"}, "client event fields")
        require(type(event["peer"]) is int and event["peer"] == peer, "peer changed")
        value = event_value(event, action, arg)
        prior = end
        end = event["start"] + event["elapsed"]
        if prior and action in ("rx", "app"):
            require(end - prior <= 3 * NS, "delayed client or application response")
        if action == "app" and arg == "CANCEL 2":
            cancellation = end
        if action == "tx" and cancellation is not None:
            require(GUARD <= event["start"] - cancellation <= 2 * GUARD, "cancellation guard")
            cancellation = None
        return value

    result = lifecycle(step)
    require(not list(it) and end - trace[0]["start"] < 30 * NS, "trailing events or late completion")
    return result


def capture_client(command, row):
    with b.datagram_socket() as sock, tempfile.TemporaryFile() as errors:
        row["port"] = sock.getsockname()[1]
        proc = subprocess.Popen([*command, "watch", str(row["port"])], stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=errors, text=True, encoding="ascii")
        lines = queue.Queue()

        def collect():
            for line in proc.stdout:
                lines.put(line.rstrip("\r\n"))
            lines.put(None)

        reader = threading.Thread(target=collect, daemon=True)
        reader.start()

        def step(action, arg=None):
            start = time.perf_counter_ns()
            if action == "tx":
                require(sock.sendto(arg, (b.LOOPBACK, row["peer"])) == len(arg), "short send")
                value = arg.hex()
            elif action in ("rx", "quiet"):
                packet, sender = receive_for(sock, 3 * NS if action == "rx" else arg)
                if sender is not None:
                    require(sender[0] == b.LOOPBACK and sender[1] == row.setdefault("peer", sender[1])
                            and packet, "foreign or empty datagram")
                value = packet.hex()
            elif action == "command":
                proc.stdin.write(arg + "\n")
                proc.stdin.flush()
                value = arg
            elif action == "app":
                value = lines.get(timeout=3)
            else:
                value = str(proc.wait(timeout=3))
                reader.join(timeout=1)
                require(not reader.is_alive() and lines.get(timeout=1) is None, "unconsumed client output")
            event = dict(action=action, peer=row.get("peer"), value=value, start=start,
                         elapsed=time.perf_counter_ns() - start)
            row["trace"].append(event)
            return event_value(event, action, arg)

        try:
            lifecycle(step)
        finally:
            b.stop(proc)
            reader.join(timeout=1)
            proc.stdin.close()
            proc.stdout.close()


def verify(report, diagnostic=False, suite=None):
    require(report["schema"] == "observe-peer/1" and report["policy"] == POLICY, "wrong contract")
    info = report["identity"]
    require(info["implementation"] == PEER and info["version"] == VERSION and info["sources"] == sources()
            and all(re.fullmatch("[0-9a-f]{64}", info[k]) for k in ("package_sha256", "executable_sha256"))
            and re.fullmatch("[0-9a-f]{40}", info["suite"])
            and all(type(info[k]) is str and info[k] for k in ("os", "python", "target")), "identity")
    require(info["package_sha256"] == PACKAGE_SHA256 and (suite is None or info["suite"] == suite),
            "unexpected suite revision or Python library")
    require(datetime.fromisoformat(report["finished"]).utcoffset() == timezone.utc.utcoffset(None),
            "invalid completion timestamp")
    require(diagnostic or (report["diagnostic"] is False and info["dirty"] is False), "diagnostic capture")
    rows = report["rows"]
    require(set(rows) == {"client", "server"}, "missing role")
    for role, grade in (("client", client_result), ("server", server_result)):
        row = rows[role]
        require(json.dumps(row["verdict"], sort_keys=True) == json.dumps(grade(row), sort_keys=True),
                "changed " + role + " result")
    # Both collectors use this process's monotonic clock, in capture order.
    last = rows["server"]["trace"][-1]
    require(last["start"] + last["elapsed"] <= rows["client"]["trace"][0]["start"],
            "server must finish before client capture")


def capture(diagnostic):
    init = identity()
    require(diagnostic or not init["dirty"], "use a clean checkout")
    report = dict(schema="observe-peer/1", identity=init, policy=POLICY, diagnostic=diagnostic, rows={})
    command = [sys.executable, "-B", str(ADAPTER)]
    for role, collect, grade in (("server", capture_server, server_result), ("client", capture_client, client_result)):
        row = report["rows"][role] = dict(trace=[])
        try:
            collect(command, row)
            row["verdict"] = grade(row)
        except (AssertionError, ValueError, OSError, queue.Empty, subprocess.TimeoutExpired, b.Blocked) as error:
            # Incomplete traces are available to diagnose privately. Never count
            # an interrupted acquisition as a measured protocol failure.
            row["verdict"] = dict(status="PARTIAL", error=type(error).__name__)
    require(identity() == init, "source or dependency changed")
    report["finished"] = datetime.now(timezone.utc).isoformat()
    return report


def load_pinned(path, checksum, suite):
    """Resolve archived evidence only when both file digest and collector revision match."""
    raw = Path(path).read_bytes().replace(b"\r\n", b"\n")
    require(sha256(raw).hexdigest() == checksum, "unexpected Observe record")
    report = counter.load_record(raw)
    verify(report, suite=suite)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path)
    parser.add_argument("--capture", action="store_true")
    parser.add_argument("--diagnostic", action="store_true", help="allow and label uncommitted source")
    args = parser.parse_args()
    if args.capture:
        require(not args.path.exists() and not args.path.resolve().is_relative_to(b.SUITE.parent),
                "write new captures outside the checkout")
        report = capture(args.diagnostic)
        with args.path.open("x", encoding="utf8", newline="\n") as f:
            json.dump(report, f, indent=2)
            f.write("\n")
    else:
        report = counter.load_record(args.path.read_bytes())
    verify(report, diagnostic=args.diagnostic)
    for role, row in report["rows"].items():
        print(role, row["verdict"])


if __name__ == "__main__":
    main()
