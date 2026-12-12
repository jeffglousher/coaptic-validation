"""Bounded UDP link emulation on loopback. Never attributes a result to physical routing.

From cross-library/benchmark use the acquisition interpreter and dependencies:
  python -B link_schedule.py capture RECORD BIN_DIR NEW_OUTPUT
  python -B link_schedule.py audit RECORD OUTPUT
RECORD supplies the five candidate_common peer build receipts. Audit accepts
a combined record with link_schedule when OUTPUT is omitted.
"""
import argparse
from collections import Counter
from hashlib import sha256
from itertools import permutations
import json
from pathlib import Path
import platform
import select
import subprocess
import sys
import time

import benchmark as b
from release_inventory import STACKS, replay_m_failure
from replay import Trace, check_block, replay_udp, request_for, require
import wire

REQUEST, RESPONSE, STALE = "NET-PC-OUTAGE", "NET-PC-ACK-LOSS", "NET-PC-STALE-BLOCK2"
GET = dict(path="test", kind="pair", body="qualification", code=69)
LARGE = dict(path="large", kind="pair-block2", representation="offset-pattern-1024", code=69)
POLICY = dict(
    scope="IPv4 UDP loopback, unprotected CON, one outstanding request, piggybacked ACK. "
          "User-space two-socket relay, no private subnet or physical routing claim.",
    seed="Fixed zero-based datagram ordinals, no random fault selection. Peer-issued MIDs and tokens.",
    obligation="Fixture requires exact 2.05 and payload. Block2 request M must be zero. "
               "One verified application completion per transfer and a fresh GET against the "
               "same running server on a different relay socket with a new client process.",
    limits="Single exchange per profile, no CPU, RTT, durable-state or persistent-client claim. "
           "Recorded send times attest relay submission only. Faults before invalid requests "
           "are distinct from faults not reached. An outage test alone cannot establish idempotence.",
    cases={
        REQUEST: dict(rfc=["7252#section-4.2", "7252#section-5.8.1"],
                      procedure="Drop the first GET /test before forwarding. Require one identical retry."),
        RESPONSE: dict(rfc=["7252#section-4.2", "7252#section-4.5"],
                       procedure="Drop the first valid ACK. Relay the identical retry and verify both replies."),
        STALE: dict(rfc=["7252#section-4.5", "7959#section-2.2", "7959#section-2.4"],
                    procedure="Retain a copy of the first ACK of a 1024-byte download. After NUM 1 is "
                              "delivered and NUM 2 ACK received upstream, inject the old NUM 0 ACK. "
                              "Wait 25 ms without client traffic, release NUM 2, finish 16 x 64 bytes."),
    },
    retry_ns=[1_000_000_000, 6_000_000_000], quiet_ns=[25_000_000, 250_000_000],
    max_exchange_ns=12_000_000_000, max_datagrams=65, oracle="link_schedule.verify",
)


def sources():
    root = Path(b.__file__).resolve().parent
    paths = [Path(__file__), *(root / name for name in
             ("benchmark.py", "wire.py", "replay.py", "release_inventory.py"))]
    return {p.name: sha256(p.read_bytes().replace(b"\r\n", b"\n")).hexdigest() for p in paths}


def identity(common):
    peers = common["implementations"]
    hashes = {key: peers[key]["executable_sha256"] for key in STACKS}
    require(len(set(hashes.values())) == len(STACKS) and all(
        peers[k]["adapter"] == "READY" and peers[k]["observed_version"] == peers[k]["expected_version"]
        for k in STACKS), "peer preflight")
    return dict(hashes=hashes, adapter=peers["aiocoap"]["bundled_adapter_source_sha256"],
                build=common["suite_checkout"], core=common["coaptic_checkout"])


def commands(directory, receipt):
    binaries = ("coaptic-udp", "common-libcoap", "common-coap", "coap-rs-peer")
    result = {name: [str((directory / (file + (".exe" if sys.platform == "win32" else ""))).resolve())]
              for name, file in zip(("coaptic", "libcoap", "go-coap", "coap-rs"), binaries)}
    script = b.PEERS / "aiocoap_peer.py"
    result["aiocoap"] = [sys.executable, str(script)]
    require(b.digest(script) == receipt["adapter"] and b.package_version("aiocoap") == "0.4.16",
            "Python adapter mismatch")
    require({k: b.digest(Path(cmd[0])) for k, cmd in result.items()} == receipt["hashes"],
            "changed executables")
    return result


EARLY_EXIT = "client exited before current reply"
ORIGINAL = "75af47bc672efe7200c851cd189854da4699b8da"
ORIGINAL_DRIVER = "03def2428fbab9b270b7db5cd1c5d83babac80ebaad27f42cb053809035e97d6"
ORIGINAL_PARTIAL = dict(status="PARTIAL", reason="failure needs a matching replay oracle")
DIAGNOSTICS = {"none", "block-number-mismatch-2-0", "block-number-mismatch",
               "etag-mismatch", "panic", "other", "over-limit"}


def diagnostic(stderr):
    # Called only after the child has exited. Never archive free-form errors.
    if len(stderr) > 4096:
        return "over-limit"
    if "Block number mismatch: expected 2, got 0" in stderr:
        return "block-number-mismatch-2-0"
    if "Block number mismatch" in stderr:
        return "block-number-mismatch"
    if "ETag mismatch" in stderr:
        return "etag-mismatch"
    if "panicked at" in stderr:
        return "panic"
    return "other" if stderr else "none"


def check_stop(proc, row, start, before):
    # Observation time is an upper bound on exit, not a kernel exit timestamp.
    exit_code = proc.poll()
    if exit_code is None:
        return
    stopped = time.monotonic_ns() - start
    stdout, stderr = proc.stdout.read(4097), proc.stderr.read(4097)
    row.update(alive_before_ns=before, exit_observed_ns=stopped,
               client_exit=exit_code, client_diagnostic=diagnostic(stderr),
               stdout_class="over-limit" if len(stdout) > 4096 else "present" if stdout else "none")
    raise ValueError(EARLY_EXIT)


def check_prefix(row, historical):
    packets = row["datagrams"]
    require(len(packets) == 12 and same_packet(packets[3], packets[11]),
            "missing or changed stale response")
    # Two full exchanges, followed by a third upstream response held by
    # the relay. Only the stale copy is delivered on the last hop.
    trace = Trace("pair", packets)
    mids, metadata, body = set(), {}, bytearray()
    for index in range(3):
        _, req = request_for(trace, LARGE, index, 2, False)
        require(req.mid not in mids, "prefix reused MID")
        mids.add(req.mid)
        raw = trace.transfer("server") if index < 2 else trace.packet("server-to-relay")
        check_ack(req, raw, True)
        check_block(req, wire.decode(raw), index, 2, body, metadata)
    trace.packet("relay-to-client")
    require(not list(trace.events), "extra prefix datagram")
    lo, hi = POLICY["quiet_ns"]
    injected = packets[11]["ns"]
    common = {"datagrams", "start_ns", "end_ns", "error"}
    if historical:
        require(set(row) == common and injected + lo <= row["end_ns"] <= injected + hi,
                "invalid archived stop window")
        return "PARTIAL"
    require(set(row) == common | {"alive_before_ns", "quiet_end_ns", "exit_observed_ns",
                                  "client_exit", "client_diagnostic", "stdout_class"},
            "incomplete stop receipt")
    before, quiet, stopped = row["alive_before_ns"], row["quiet_end_ns"], row["exit_observed_ns"]
    require(type(before) is type(quiet) is type(stopped) is int
            and packets[10]["ns"] <= before <= injected and injected + lo <= quiet <= stopped
            <= min(injected + hi, row["end_ns"]), "stop clock")
    require(type(row["client_exit"]) is int and -2**31 <= row["client_exit"] < 2**32
            and row["stdout_class"] in ("none", "present", "over-limit")
            and row["client_diagnostic"] in DIAGNOSTICS, "invalid client stop evidence")
    return "FAIL"


def run_leg(command, port, schedule, row, start, down, up):
    case = LARGE if schedule == STALE else GET
    server = b.LOOPBACK, port
    packets = row["datagrams"]

    def stamp():
        require(len(packets) <= POLICY["max_datagrams"], "trace bound")
        packets[-1]["ns"] = time.monotonic_ns() - start

    def read(sock, timeout, direction, expected=None):
        remaining = (POLICY["max_exchange_ns"] + row["start_ns"] - (time.monotonic_ns() - start)) / 1e9
        require(remaining > 0, "exchange deadline")
        raw, addr = b.receive(sock, row, min(remaining, timeout), direction)
        stamp()
        require(addr[0] == b.LOOPBACK and (expected is None or addr == expected), "wrong endpoint")
        return raw, addr

    def send(sock, direction, data, addr):
        b.send(sock, row, direction, data, addr)
        stamp()

    with b.client(command, down.getsockname()[1], case["path"]) as proc:
        client = None
        first_ack = None
        for index in range(16 if schedule == STALE else 1):
            raw, client = read(down, 3, "client-to-relay", client)
            request = b.check_request(raw, case, down.getsockname()[1])
            if schedule in (REQUEST, RESPONSE):
                if schedule == RESPONSE:
                    send(up, "relay-to-server", raw, server)
                    dropped, _ = read(up, 2, "server-to-relay", server)
                    check_ack(request, dropped, False)
                retry, _ = read(down, 6, "client-to-relay", client)
                require(retry == raw, "retry changed bytes")
            send(up, "relay-to-server", raw, server)
            reply, _ = read(up, 2, "server-to-relay", server)
            check_ack(request, reply, schedule == STALE)
            if index == 0:
                first_ack = reply
            if index == 2:
                before = time.monotonic_ns() - start
                require(proc.poll() is None, "client stopped before injection")
                send(down, "relay-to-client", first_ack, client)
                deadline = packets[-1]["ns"] + POLICY["quiet_ns"][0] + start
                while (left := deadline - time.monotonic_ns()) > 0:
                    if select.select([down], [], [], left / 1e9)[0]:
                        read(down, 1, "client-to-relay", client)
                        raise ValueError("client advanced before current reply")
                row["quiet_end_ns"] = time.monotonic_ns() - start
                check_stop(proc, row, start, before)
            send(down, "relay-to-client", reply, client)
        b.client_result(proc, case, row)
        require(not select.select([down, up], [], [], 0)[0], "unexpected trailing traffic")


def check_ack(request, data, large):
    ack = wire.decode(data)
    require(ack.mid == request.mid and ack.token == request.token and ack.type == wire.ACK
            and ack.code == 69, "unmatched ACK")
    if large:
        require(wire.block2(ack)[2] == 2 and len(ack.body) == 64, "expected 64-byte block")
        options = [(n, v) for n, v in ack.options if n != 23]
        require([n for n, _ in options] in ([4, 12], [4, 12, 28]) and options[1][1] == b"*"
                and (len(options) == 2 or options[2][1] == b"\x04\x00"), "wrong block metadata")
    else:
        require(ack.options in ([], [(12, b"")], [(12, b"*")]) and ack.body == b"qualification",
                "unexpected control response")


def observe(command, port, schedule, start, down, up):
    row = dict(start_ns=time.monotonic_ns() - start, datagrams=[])
    try:
        run_leg(command, port, schedule, row, start, down, up)
    except (wire.Mismatch, ValueError, subprocess.TimeoutExpired, OSError) as exc:
        row["error"] = str(exc)[:256] if isinstance(exc, (wire.Mismatch, ValueError)) else type(exc).__name__
    row["end_ns"] = time.monotonic_ns() - start
    return row


def exercise(client, server, schedule):
    start = time.monotonic_ns()
    with b.server(server, {}) as port, b.datagram_socket() as down, b.datagram_socket() as up:
        trial = observe(client, port, schedule, start, down, up)
        # Keep both old sockets open during recovery so the OS cannot reuse
        # either relay port and server-side duplicate caches cannot mask work.
        with b.datagram_socket() as fresh_down, b.datagram_socket() as fresh_up:
            fresh = observe(client, port, None, start, fresh_down, fresh_up)
    return dict(port=port, trial=trial, fresh=fresh)


def same_packet(first, second):
    return all(first[k] == second[k] for k in ("direction", "local_port", "peer_port", "hex"))


def audit_leg(row, schedule, port, historical=False):
    packets = row["datagrams"]
    start, end = row["start_ns"], row["end_ns"]
    require(type(start) is type(end) is int and 0 <= start < end <= start + POLICY["max_exchange_ns"],
            "exchange time")
    require(4 <= len(packets) <= POLICY["max_datagrams"], "missing or excessive trace")
    previous = start
    for packet in packets:
        require(type(packet["ns"]) is int and previous <= packet["ns"] <= end, "packet clock")
        previous = packet["ns"]
        require(type(packet["local_port"]) is type(packet["peer_port"]) is int
                and 0 < packet["local_port"] <= 65535 and 0 < packet["peer_port"] <= 65535,
                "invalid port")
        if "server" in packet["direction"]:
            require(packet["peer_port"] == port, "wrong server")
    ports = packets[0]["local_port"], packets[1]["local_port"] if schedule != REQUEST else packets[2]["local_port"]
    if schedule == STALE and row.get("error") == EARLY_EXIT:
        return ports, check_prefix(row, historical), True
    if "error" in row:
        # Confirm an invalid request from bytes. Never infer a disruption
        # outcome when the protocol failure preceded the scheduled fault.
        require(schedule == STALE and set(row) == {"start_ns", "end_ns", "datagrams", "error"},
                "unclassified failure needs review")
        replay_m_failure(dict(id="I-BLOCK2", kind="pair-block2", path="large"), dict(
            observed=dict(datagrams=packets, elapsed_ms=(end-start)//1_000_000),
            role="pair", reason=row["error"]))
        return ports, "FAIL", False

    fields = {"start_ns", "end_ns", "datagrams", "client_exit", "client_stdout"}
    require(set(row) - {"client_stderr"} == (fields | ({"quiet_end_ns"} if schedule == STALE else set()))
            and type(row["client_exit"]) is int, "inconsistent result fields")
    if schedule in (REQUEST, RESPONSE):
        retry = 1 if schedule == REQUEST else 3
        require(len(packets) == retry + 4 and same_packet(packets[0], packets[retry]),
                "wrong drop or retry")
        if schedule == RESPONSE:
            require(same_packet(packets[1], packets[4]) and same_packet(packets[2], packets[5]),
                    "duplicate exchange differs")
        delta = packets[retry]["ns"] - packets[0]["ns"]
        lo, hi = POLICY["retry_ns"]
        require(lo <= delta <= hi, "outside retry window")
        normal = packets[retry:]
    elif schedule == STALE:
        require(len(packets) == 65 and same_packet(packets[3], packets[11]), "wrong duplicate ACK")
        quiet = row["quiet_end_ns"]
        lo, hi = POLICY["quiet_ns"]
        require(type(quiet) is int and packets[11]["ns"] + lo <= quiet <= packets[12]["ns"]
                <= packets[11]["ns"] + hi, "wrong delayed response window")
        normal = packets[:11] + packets[12:]
    else:
        require(schedule is None and len(packets) == 4, "wrong fresh exchange")
        normal = packets
    case = LARGE if schedule == STALE else GET
    for i in range(0, len(normal), 4):
        check_ack(wire.decode(bytes.fromhex(normal[i]["hex"])),
                  bytes.fromhex(normal[i+2]["hex"]), schedule == STALE)
    evidence = dict(datagrams=normal, client_exit=row["client_exit"], client_stdout=row["client_stdout"])
    if schedule == STALE:
        evidence["blocks"] = 16
    replay_udp("pair", case, evidence)
    return ports, "PASS", schedule is not None


def grade(row, historical=False):
    port = row["port"]
    require(type(port) is int and 0 < port <= 65535, "server port")
    old, result, reached = audit_leg(row["trial"], row["case"], port, historical)
    new, recovery, _ = audit_leg(row["fresh"], None, port)
    require(len(set(old + new)) == 4 and row["trial"]["end_ns"] <= row["fresh"]["start_ns"],
            "overlap or reused relay")
    return dict(status=result, fault_reached=reached, recovery=recovery,
                useful=int(result == "PASS") + int(recovery == "PASS"))


def coverage():
    return [(name, client, server) for name in POLICY["cases"]
            for client, server in permutations(STACKS, 2)]


def signature(leg):
    # Exclude endpoint labels, ephemeral ports and the clock origin. A
    # copied trace must not become independent by changing those fields.
    # Deterministic payloads and MIDs may recur with different timings.
    packets = leg["datagrams"]
    origin = packets[0]["ns"]
    return tuple((p["ns"] - origin, p["direction"], p["hex"]) for p in packets)


def verify(data, common):
    historical = data["runner"] == ORIGINAL
    expected = sources()
    if historical:
        expected["link_schedule.py"] = ORIGINAL_DRIVER
    require(data["policy"] == POLICY and data["sources"] == expected
            and data["identity"] == identity(common) and data["post"] == data["identity"]
            and data["environment"] == common["environment"], "changed inputs")
    runner = data["runner"]
    require(isinstance(runner, str) and len(runner) == 40 and runner != "0"*40
            and all(c in "0123456789abcdef" for c in runner),
            "missing runner source")
    require([(r["case"], r["client"], r["server"]) for r in data["rows"]] == coverage(),
            "missing or duplicated pair")
    totals = {k: Counter() for k in POLICY["cases"]}
    seen = set()
    for row in data["rows"]:
        outcome = grade(row, historical)
        partial = historical and row["case"] == STALE and row["client"] == "coap-rs"
        require((outcome["status"] == "PARTIAL") == partial, "changed stop coverage")
        expected_outcome = ORIGINAL_PARTIAL if partial else outcome
        for leg in ("trial", "fresh"):
            trace = signature(row[leg])
            require(trace not in seen, "reused timed datagram trace")
            seen.add(trace)
        require(json.dumps(row["outcome"], sort_keys=True) == json.dumps(expected_outcome, sort_keys=True),
                "contradictory grade")
        counts = totals[row["case"]]
        counts[outcome["status"]] += 1
        counts["fault_reached"] += outcome["fault_reached"]
        counts["fresh"] += outcome["recovery"] == "PASS"
        counts["useful"] += outcome["useful"]
    return totals


def capture(common, directory):
    receipt = identity(common)
    env = common["environment"]
    require(sys.version == env["python"] and platform.platform() == env["platform"], "host changed")
    runner = b.git(b.SUITE, "rev-parse", "HEAD")
    require(b.git(b.SUITE, "status", "--porcelain") == "", "dirty suite")
    peers = commands(directory, receipt)
    data = dict(policy=POLICY, runner=runner, sources=sources(), environment=env, identity=receipt, rows=[])
    for case, client, server in coverage():
        row = dict(case=case, client=client, server=server)
        try:
            row.update(exercise(peers[client], peers[server], case))
            row["outcome"] = grade(row)
        except (b.Blocked, OSError, ValueError, IndexError, StopIteration, wire.Mismatch) as exc:
            # Retain unexpected outcomes for diagnosis. No blanket offline
            # acceptance of unverifiable failures or missing prerequisites.
            row["outcome"] = dict(status="BLOCKED" if isinstance(exc, (b.Blocked, OSError)) else "PARTIAL",
                                  reason=str(exc)[:256])
        data["rows"].append(row)
        print(case, client, server, row["outcome"]["status"], flush=True)
    commands(directory, receipt)
    require(runner == b.git(b.SUITE, "rev-parse", "HEAD") and sources() == data["sources"], "source changed")
    data["post"] = receipt
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    live = sub.add_parser("capture")
    live.add_argument("record", type=Path)
    live.add_argument("directory", type=Path)
    live.add_argument("output", type=Path)
    offline = sub.add_parser("audit")
    offline.add_argument("record", type=Path)
    offline.add_argument("output", type=Path, nargs="?")
    args = parser.parse_args()
    record = b.load(args.record)
    common = record["candidate_common"]
    if args.action == "capture":
        with args.output.open("x", encoding="utf8") as fp:
            data = capture(common, args.directory)
            json.dump(data, fp, allow_nan=False, separators=(",", ":"))
    else:
        data = b.load(args.output) if args.output else record["link_schedule"]
    totals = verify(data, common)
    print(json.dumps(totals, sort_keys=True))
    return int(args.action == "capture" and any(c["FAIL"] for c in totals.values()))


if __name__ == "__main__":
    raise SystemExit(main())
