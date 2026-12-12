"""Replay native P-OBSERVE controls or collect with --capture RUST NATIVE."""
from argparse import ArgumentParser
from contextlib import ExitStack
from datetime import datetime, timezone
from hashlib import sha256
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
import observe_peer as o
from replay import require
import wire

SCHEMA = "observe-native/1"
ROOT = b.SUITE.parent
CORE = "e07fcaddd5ba6526990d974eeef7570d9b73759a"
HASHES = {
    "coaptic": "e4d2761ea01c5513a3ede206055b73e43ec4529db7e7e6233d54fe0d6b36e252",
    "libcoap": "849e135b202bf5b550c6c500b93b317920a70560f0d18c1a36940cb4d11f675f",
    "coap-rs": "9a0330763c8c71058394561c158459439334caf9a8766432e8863ec12a14109e",
    "go-coap": "816db5e2c21ab0e8b9b9df6b83cb0ee1972b5e442c3b0c60450d1df6c6e2f80f",
}
VERSIONS = {"coaptic": "0.0.10", "libcoap": "libcoap 4.3.5", "go-coap": "3.6.0", "coap-rs": "0.29.0"}
SERVERS = ("coaptic", "libcoap", "coap-rs")
POLICY = {
    "toolchains": {
        "coaptic": "Constrained, std+oscore compiled, block_wise false, unprotected",
        "rust": "1.99.0 MSVC --locked --offline --release. coaptic and coap codegen-units=10",
        "libcoap": "851533c3cf63d16984d370ce39d586ecb3694971, CMake 4.4.3, MSVC 19.44.35228.0 "
                   "Release /O2 /Ob2 /DNDEBUG, static x64, DTLS and OSCORE disabled, Q-Block compiled",
        "go": "go1.26.9 windows/amd64 v1 build -mod=readonly -trimpath CGO_ENABLED=1",
    },
    "case": "P-OBSERVE", "obligation": "Conditional on observable counter support.",
    "topology": "IPv4 UDP loopback. Unprotected. Fresh process per native role and independent wire peer.",
    "server": dict(o.POLICY["server"], transport="Native UDP", oracle="observe_native.server_lifecycle",
                   rfc=o.POLICY["server"]["rfc"] + ["7252#section-4.2", "7252#section-5.2.2",
                                                    "7252#section-5.2.3"],
                   acknowledgment="Registration ACK or separate CON/NON plus Empty ACK in either order. "
                   "Two seconds per receipt, a local budget. Other requests expect piggybacked ACKs."),
    "client": dict(rfc=o.POLICY["client"]["rfc"], oracle="observe_native.explicit_client",
                   procedure="Observe through wrap with one stale CON. Deregister explicitly. Inject "
                   "two changed CONs after a 250–500 ms guard. Wait five seconds. GET.",
                   expected="Ordered delivery 0,1,2. Same-token Observe=1 completed. No stale or late "
                   "application delivery. GET result 4. Report reset behavior separately.",
                   limits="After a completed explicit cancellation extra CONs are diagnostic probes. "
                   "Their ACK/RST classification does not determine whether deregistration completed."),
    "limits": "One lifecycle per role. The coap-rs counter uses an extra internal PUT per change. "
              "No performance or directed application pair result. No Go server or C/Rust client here.",
    "seed": "Fixed reference MIDs and payloads. Native IDs recorded in each trace.",
}


def sources():
    files = [
        "cross-library/benchmark/observe_native.py", "cross-library/benchmark/observe_peer.py",
        "cross-library/benchmark/benchmark.py", "cross-library/benchmark/wire.py",
        "cross-library/benchmark/replay.py", "cross-library/benchmark/cases.json",
        "cross-library/peers/coaptic-udp/examples/coaptic-observe.rs",
        "cross-library/peers/coap-rs-peer/examples/rs-observe.rs",
        "cross-library/peers/coaptic-udp/Cargo.toml", "cross-library/peers/coap-rs-peer/Cargo.toml",
        "cross-library/Cargo.lock", "cross-library/Cargo.toml",
        "cross-library/peers/observe-libcoap.c", "cross-library/peers/observe-c/CMakeLists.txt",
        "tools/benchmark/peers/libcoap/CMakeLists.txt", "tools/benchmark/peers/libcoap/win32_compat.h",
        "tools/benchmark/peers/go/cmd/observe-coap/main.go", "tools/benchmark/peers/go/go.mod",
        "tools/benchmark/peers/go/go.sum", "tools/interop/observe_controls.py",
        "tools/interop/observe_counter.py", "tools/interop/run.py",
    ]
    return {name: o.digest(ROOT/name) for name in files}


def server_lifecycle(step):
    """Use the shared counter schedule and retain actual NON and ACK envelopes."""
    mids = iter(range(64, 100))
    missing, receipts, notes = [], [], []
    seen = set()

    def read(packet, body, token, observed):
        msg = wire.decode(packet)
        opts = dict(msg.options)
        require(len(opts) == len(msg.options) and set(opts) <= {4, 6, 28}
                and (6 in opts) == observed and (6 not in opts or len(opts[6]) <= 3)
                and (28 not in opts or int.from_bytes(opts[28], "big") == len(body)),
                "counter response options")
        require(msg.token == token and msg.code == (69 if body else 68) and msg.body == body,
                "counter method, token or body")
        return msg, o.counter.sequence(packet) if observed else None

    def request(who, token, body, observe=None):
        mid = next(mids)
        opts = [] if observe is None else [(6, b"" if observe == 0 else b"\x01")]
        tx = o.counter.coap_message(1 if body else 2, mid, token, opts + o.counter.PATH)
        step(who, "send", tx)
        packet = step(who, "receive", 2)
        empty = b"\x60\x00" + tx[2:4]
        early = packet == empty and observe == 0
        if early:
            packet = step(who, "receive", 2)
        msg, serial = read(packet, body, token, observe == 0)
        if msg.type in (wire.NON, wire.CON) and observe == 0:
            require(msg.mid not in seen, "reused separate MID")
            seen.add(msg.mid)
            if msg.type == wire.CON:
                step(who, "send", b"\x60\x00" + msg.mid)
            # Separate responses can race the Empty ACK (RFC 7252 section 5.2.3).
            ack = empty if early else step(who, "ack_wait", 2)
            require(ack in (empty, b""), "wrong separate acknowledgment")
            if not ack:
                missing.append(mid)
            kind = "CON" if msg.type == wire.CON else "NON"
            receipts.append(kind + (" with ACK" if ack else " without ACK"))
        else:
            require(not early and msg.type == wire.ACK and msg.mid == tx[2:4], "response ACK identity")
            if observe == 0:
                receipts.append("ACK")
        return serial

    def change():
        request("write", b"\xb0", b"")

    def update(token, previous, body, reset=False):
        change()
        msg, serial = read(step("watch", "receive", 5), body, token, True)
        require(msg.type in (wire.CON, wire.NON) and msg.mid not in seen and o.counter.newer(previous, serial),
                "notification type, MID or order")
        seen.add(msg.mid)
        notes.append("CON" if msg.type == wire.CON else "NON")
        if reset or msg.type == wire.CON:
            step("watch", "send", (b"\x70\x00" if reset else b"\x60\x00") + msg.mid)
        return serial

    first = [request("watch", b"\xb1", b"0", 0)]
    for body in (b"1", b"2"):
        first.append(update(b"\xb1", first[-1], body))
    require(sum((b-a) % (1 << 24) for a, b in zip(first, first[1:])) <= 1 << 23, "serial rate")
    request("watch", b"\xb1", b"2", 1)
    change()
    step("watch", "quiet", 5)
    second = [request("watch", b"\xb2", b"3", 0)]
    second.append(update(b"\xb2", second[-1], b"4", reset=True))
    change()
    step("watch", "quiet", 5)
    request("write", b"\xb3", b"5")
    return dict(status="FAIL" if missing else "PASS", registrations=receipts,
                missing_ack_mids=missing, notifications=notes, serials=[first, second],
                explicit=True, reset=True, final="5",
                reason="No ACK for CON registration within budget" if missing else "Counter lifecycle completed")


def server_result(row):
    trace = row["trace"]
    events = iter(trace)
    ports, end = {}, 0

    def step(who, action, arg):
        nonlocal end
        e = next(events, None)
        require(e and e["who"] == who and e["action"] == action, "server event")
        port = e["port"]
        require(type(port) is int and 0 < port <= 65535 and port != row["port"]
                and ports.setdefault(who, port) == port, "server socket identity")
        require(type(e["start"]) is int and e["start"] >= end and type(e["elapsed"]) is int
                and 0 < e["elapsed"] <= 6*o.NS, "server event timing")
        end = e["start"] + e["elapsed"]
        raw = bytes.fromhex(e["wire"])
        if action == "send":
            require(raw == arg, "changed request or receipt")
        elif action == "quiet" or (action == "ack_wait" and not raw):
            require(not raw and e["elapsed"] >= arg*o.NS, "interrupted or short silence")
        else:
            require(4 <= len(raw) <= 1472 and e["elapsed"] <= arg*o.NS, "response length or deadline")
        return raw

    require(type(row["port"]) is int and 0 < row["port"] <= 65535, "invalid origin")
    result = server_lifecycle(step)
    require(not list(events) and len(set(ports.values())) == 2 and end-trace[0]["start"] < 128*o.NS,
            "server trailing event, merged sockets or serial time")
    return dict(result, quiet_ns=[e["elapsed"] for e in trace if e["action"] == "quiet"])


def capture_server(command):
    row = dict(trace=[])
    with ExitStack() as stack:
        port = row["port"] = stack.enter_context(b.server(command, {}, mode="serve"))
        address = (b.LOOPBACK, port)
        sockets = {who: stack.enter_context(b.datagram_socket()) for who in ("watch", "write")}

        def step(who, action, arg):
            sock = sockets[who]
            start = time.perf_counter_ns()
            if action == "send":
                packet = arg
                require(sock.sendto(packet, address) == len(packet), "short send")
            else:
                packet, sender = o.receive_for(sock, arg * o.NS)
                require(sender is None or (sender == address and packet), "wrong server")
            row["trace"].append(dict(who=who, action=action, wire=packet.hex(), port=sock.getsockname()[1],
                                     start=start, elapsed=time.perf_counter_ns()-start))
            return packet

        server_lifecycle(step)
    row["verdict"] = server_result(row)
    return row


def explicit_client(step):
    initial = None
    cancel_mid = None

    def with_cancel(action, arg=None):
        nonlocal initial, cancel_mid
        if action == "app" and arg == "CANCEL 2":
            packet = step("rx")
            token = o.read_get(initial, True)
            cancel_mid = int.from_bytes(packet[2:4], "big")
            expected = o.counter.coap_message(1, cancel_mid, token, [(6, b"\x01"), *o.counter.PATH])
            require(packet == expected and packet[2:4] != initial[2:4], "invalid explicit deregistration")
            step("tx", o.response(cancel_mid, token, b"2", ack=True))
        value = step(action, arg)
        if action == "rx":
            if initial is None:
                initial = value
            elif cancel_mid is not None and len(value) >= 4 and value[1] == 1:
                require(int.from_bytes(value[2:4], "big") != cancel_mid, "readback reused cancel MID")
        return value

    result = o.lifecycle(with_cancel)
    require(cancel_mid is not None, "missing explicit exchange")
    return dict(status="PASS", reason="Explicit cancellation confirmed, no further application deliveries",
                deregistration_mid=cancel_mid, immediate_reset=result["status"],
                post_cancel=result["post_cancel"], received=result["received"], final=result["final"])


def client_result(row):
    port, peer = row["port"], row["peer"]
    require(type(port) is int and type(peer) is int and 0 < port <= 65535 and
            0 < peer <= 65535 and port != peer, "invalid client socket")
    trace = row["trace"]
    events = iter(trace)
    end = 0
    cancellation = None

    def step(action, arg=None):
        nonlocal end, cancellation
        event = next(events, None)
        require(event and type(event["start"]) is int and event["start"] >= end and event["peer"] == peer,
                "missing, foreign or overlapping event")
        value = o.event_value(event, action, arg)
        prior = end
        end = event["start"] + event["elapsed"]
        if prior and action in ("rx", "app"):
            require(end-prior <= 3*o.NS, "client deadline")
        if action == "app" and arg == "CANCEL 2":
            cancellation = end
        if action == "tx" and cancellation is not None:
            require(o.GUARD <= event["start"] - cancellation <= 2*o.GUARD, "cancellation guard")
            cancellation = None
        return value

    result = explicit_client(step)
    require(not list(events) and end-trace[0]["start"] < 25*o.NS, "unexpected event or client deadline")
    return result


def capture_client(command):
    row = dict(trace=[])
    with b.datagram_socket() as sock:
        row["port"] = sock.getsockname()[1]
        proc = subprocess.Popen([*command, "watch", str(row["port"])], stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, encoding="ascii")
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
                packet, sender = o.receive_for(sock, 3 * o.NS if action == "rx" else arg)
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
            return o.event_value(event, action, arg)

        try:
            explicit_client(step)
        finally:
            b.stop(proc)
            reader.join(timeout=1)
            proc.stdin.close()
            proc.stdout.close()
    row["verdict"] = client_result(row)
    return row


def build_rust(directory):
    raw = (directory/"build.log").read_text(encoding="utf-8-sig")
    targets = {"coap", "coaptic", "coaptic-observe", "rs-observe"}
    artifacts = {}
    entries = [json.loads(line) for line in raw.splitlines() if line.startswith("{")]
    require(entries[-1] == dict(reason="build-finished", success=True), "unfinished Cargo build")
    for item in entries:
        if item["reason"] != "compiler-artifact" or item["target"]["name"] not in targets:
            continue
        name = item["target"]["name"]
        require(name not in artifacts, "duplicate Cargo artifact")
        package = item["package_id"].rsplit("#", 1)[-1]
        receipt = dict(fresh=item["fresh"], features=item["features"], profile=item["profile"], package=package)
        if item["executable"]:
            receipt["sha256"] = b.digest(Path(item["executable"]))
        artifacts[name] = receipt
    require(set(artifacts) == targets, "missing Cargo artifact")
    return artifacts


def verify_build(build):
    expected = {"coaptic-observe": HASHES["coaptic"], "rs-observe": HASHES["coap-rs"],
                "coap": None, "coaptic": None}
    require(set(build) == set(expected), "unknown Rust targets")
    packages = {"coap": "coap@0.29.0", "coaptic": "coaptic@0.0.10",
                "coaptic-observe": "0.1.0", "rs-observe": "0.1.0"}
    for name, binary in expected.items():
        entry = build[name]
        require(entry["package"] == packages[name] and entry["fresh"] is False and entry["profile"] == dict(opt_level="3", debuginfo=0,
                debug_assertions=False, overflow_checks=False, test=False)
                and entry["features"] == (["oscore", "std"] if name == "coaptic" else [])
                and entry.get("sha256") == binary, "different library or adapter build")


def collect(rust, native, diagnostic=False):
    commands = {"coaptic": [rust/"coaptic-observe.exe"], "coap-rs": [rust/"rs-observe.exe"],
                "libcoap": [native/"Release/observe-libcoap.exe"], "go-coap": [native/"observe-client.exe"]}
    core = ROOT / "coaptic-benchmark-source"

    def inputs():
        suite = b.git(b.SUITE, "rev-parse", "HEAD")
        require(b.git(core, "rev-parse", "HEAD") == CORE and b.git(core, "status", "--porcelain") == "",
                "unexpected library checkout")
        files = sources()
        if not diagnostic:
            for name, expected in files.items():
                raw = subprocess.check_output(["git", "show", f"{suite}:{name}"], cwd=b.SUITE)
                require(sha256(raw.replace(b"\r\n", b"\n")).hexdigest() == expected, "uncommitted source")
        hashes = {name: b.digest(cmd[0]) for name, cmd in commands.items()}
        require(hashes == HASHES, "unrecognized native build")
        versions = {name: b.capture([*cmd, "version"]) for name, cmd in commands.items()}
        require(versions == VERSIONS, "wrong versions")
        build = build_rust(rust)
        verify_build(build)
        return dict(suite=suite, core=CORE, sources=files, hashes=hashes, versions=versions, rust=build)

    identity = inputs()
    rows = {name: capture_server(commands[name]) for name in SERVERS}
    rows["go-coap"] = capture_client(commands["go-coap"])
    for name, row in rows.items():
        row.update(role="client" if name == "go-coap" else "server", binary=HASHES[name])
    require(inputs() == identity, "changed inputs")
    return dict(**identity, diagnostic=diagnostic, policy=POLICY, rows=rows, python=sys.version,
                schema=SCHEMA, python_sha256=b.digest(Path(sys.executable)),
                target=platform.machine(), os=platform.platform(), finished=datetime.now(timezone.utc).isoformat())


def verify(data, suite=None, diagnostic=False):
    require(data["schema"] == SCHEMA and all(type(data[key]) is str and data[key].strip()
            for key in ("python", "os", "target")) and re.fullmatch("[0-9a-f]{64}", data["python_sha256"])
            and datetime.fromisoformat(data["finished"]).tzinfo is not None, "missing runtime")
    require(data["policy"] == POLICY and data["diagnostic"] is diagnostic and data["sources"] == sources()
            and data["core"] == CORE and re.fullmatch("[0-9a-f]{40}", data["suite"])
            and (suite is None or data["suite"] == suite) and data["hashes"] == HASHES
            and data["versions"] == VERSIONS and set(data["rows"]) == set(HASHES), "Observe inputs")
    verify_build(data["rust"])
    seen = set()
    verdicts = {}
    for name, row in data["rows"].items():
        require(row["binary"] == HASHES[name] and row["role"] == ("server" if name in SERVERS else "client"),
                "misidentified peer")
        clock = tuple(event["elapsed"] for event in row["trace"])
        require(clock not in seen, "repeated clock")
        seen.add(clock)
        result = server_result(row) if name in SERVERS else client_result(row)
        require(result == row["verdict"], "changed outcome")
        verdicts[name] = result
    return verdicts


def load_pinned(path, digest, suite):
    raw = path.read_bytes()
    require(sha256(raw).hexdigest() == digest, "unexpected Observe capture")
    data = json.loads(raw)
    verify(data, suite=suite)
    return data


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("record", type=Path)
    parser.add_argument("--capture", nargs=2, type=Path, metavar=("RUST", "NATIVE"))
    args = parser.parse_args()
    if args.capture:
        require(not args.record.exists(), "choose new output")
        result = collect(*args.capture)
        verify(result)
        with args.record.open("x", encoding="utf8", newline="\n") as out:
            json.dump(result, out, indent=2)
            out.write("\n")
    else:
        result = json.loads(args.record.read_bytes())
    print(verify(result))
