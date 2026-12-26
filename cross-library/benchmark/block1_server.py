"""Independent atomic Block1 server checks for a missing final prefix and SZX reduction."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import socket
import subprocess
import time

import wire
from upload_trace import PEERS, Server, coap_message
from wire import check, Mismatch

MODES = ("gap", "reduce")
LIMIT_NS = 2_000_000_000
BODY = bytes(i % 251 for i in range(2000))
PROFILE = dict(
    transport="Windows IPv4 loopback, UDP CON, unprotected, NSTART 1, one client socket per case.",
    requirement="Atomic POST /upload, octet-stream, 2000 bytes i modulo 251. Read accepted:called via GET.",
    rfc=["7959#section-2.3", "7959#section-2.5", "7959#section-2.9.2", "7252#section-5.2.2"],
    gap="R-BLOCK1-GAP. Skip NUM 1..6, send final NUM 7. Require 4.08 and 0:0. "
        "Complete a new tagged upload from the same endpoint, ending 1:1.",
    reduce="P-BLOCK1-REDUCE. Send 256 bytes then 128-byte blocks from NUM 2. "
           "Require 2.31 with matching NUM, M and SZX before 2.01 and 1:1.",
    limit_ns=LIMIT_NS,
    limits="Finite 2 s response budget including separate replies. An Empty ACK alone earns no completion. "
           "Only this atomic profile requires exact sizes and an M-set Continue. No client, long-term "
           "cleanup, persistence or throughput claim. Cases are isolated in new server processes.",
)


def schedule(mode):
    """Yield (request, expected response code, expected counter bytes, Block1 value)."""
    check(mode in MODES, "unknown mode")
    mid = 400

    def read(expected):
        nonlocal mid
        mid += 1
        return coap_message(1, mid, mid.to_bytes(2, "big"), [(11, b"upload")]), 69, expected, None

    def post(num, szx, token, *, missing=False):
        nonlocal mid
        mid += 1
        size = 16 << szx
        more = (num + 1) * size < len(BODY)
        block = (num << 4) | (8 if more else 0) | szx
        opts = [(11, b"upload"), (12, b"*"), (27, bytes([block])), (292, token)]
        raw = coap_message(2, mid, token, opts, BODY[num*size:(num+1)*size])
        return raw, 136 if missing else 95 if more else 65, None, block

    yield read(b"0:0")
    yield post(0, 4, b"1")
    if mode == "gap":
        yield post(7, 4, b"1", missing=True)
        yield read(b"0:0")
        for n in range(8):
            yield post(n, 4, b"2")
    else:
        # Offset 256 is NUM=2 at SZX=3. NUM=1 would overlap the initial block.
        for n in range(2, 16):
            yield post(n, 3, b"1")
    yield read(b"1:1")


def exchange(sock, request, origin):
    start = time.perf_counter_ns()
    check(sock.send(request) == len(request), "short UDP send")
    event = dict(start=start-origin, sent=request.hex(), replies=[], ack=None, timeout=False)
    for _ in range(2):
        while (remaining := LIMIT_NS - (time.perf_counter_ns() - start)) > 0:
            sock.settimeout(remaining / 1e9)
            try:
                raw = sock.recv(65535)
                break
            except TimeoutError:
                continue  # Some Windows timers return before the requested timeout.
        else:
            event["timeout"] = True
            break
        event["replies"].append(dict(ns=time.perf_counter_ns() - start, data=raw.hex()))
        if len(event["replies"]) == 1 and raw == b"\x60\x00" + request[2:4]:
            continue
        if len(raw) >= 4 and raw[0] >> 4 == 4 and raw[1] >> 5 in (2, 4, 5):
            ack = b"\x60\x00" + raw[2:4]
            check(sock.send(ack) == len(ack), "short separate ACK")
            event["ack"] = ack.hex()
        break
    event["elapsed"] = time.perf_counter_ns() - start
    return event


def response(event, request, code, counts, block):
    packets = event["replies"]
    if event["timeout"]:
        raise Mismatch("no separate reply" if packets else "no response")
    check(packets[-1]["ns"] <= LIMIT_NS, "late reply")
    msg = wire.decode(bytes.fromhex(packets[-1]["data"]), block1_response=block is not None)
    check(msg.token == request[4:4+(request[0] & 15)], "token")
    if len(packets) == 1:
        check(msg.type == wire.ACK and msg.mid == request[2:4], "piggybacked ACK")
    else:
        check(msg.type in (wire.NON, wire.CON), "separate reply")
    check(msg.code == code, f"expected {code} got {msg.code}")
    check(msg.block2_fields is None, "unexpected Block2")
    check(all(n != 6 for n, _ in msg.options), "unexpected Observe")
    echoes = [int.from_bytes(value, "big") for n, value in msg.options if n == 27]
    if counts is not None:
        check(all(n == 12 and int.from_bytes(v, "big") == 0 for n, v in msg.options),
              "unexpected counter metadata")
        return msg.body
    elif code == 95:
        check(not msg.body and echoes == [block], "atomic Continue NUM/M/SZX or payload")
    elif code == 65:
        check(not msg.body and echoes in ([], [block]), "unexpected final echo or payload")


def grade(mode, events):
    """Reject broken receipts. Preserve observed server failures separately."""
    steps = list(schedule(mode))
    check(len(events) == len(steps), "wrong event count")
    issues, readings, end = [], [], 0
    for i, (step, event) in enumerate(zip(steps, events)):
        request = step[0]
        start = event["start"]
        check(type(start) is int and start >= end and event["sent"] == request.hex(), "wrong dispatch")
        replies = event["replies"]
        check(type(event["timeout"]) is bool and len(replies) <= 2, "invalid response count")
        seen = 0
        for packet in replies:
            raw = bytes.fromhex(packet["data"])
            check(raw.hex() == packet["data"] and len(raw) <= 65535, "invalid datagram")
            check(type(packet["ns"]) is int and packet["ns"] > seen, "response clock")
            seen = packet["ns"]
        empty = bool(replies and replies[0]["data"] == "6000" + request[2:4].hex())
        check(len(replies) == int(empty) + int(not event["timeout"]), "impossible Empty ACK trace")
        if event["timeout"]:
            check(seen <= LIMIT_NS, "late Empty ACK")
            seen = LIMIT_NS
        check(type(event["elapsed"]) is int and event["elapsed"] >= seen, "elapsed clock")
        end = start + event["elapsed"]
        final = bytes.fromhex(replies[-1]["data"]) if replies and not event["timeout"] else b""
        con = len(final) >= 4 and final[0] >> 4 == 4 and final[1] >> 5 in (2, 4, 5)
        check(event["ack"] == ("6000" + final[2:4].hex() if con else None), "wrong separate ACK")
        if step[2] is not None:
            readings.append("unavailable")
        try:
            body = response(event, *step)
            if step[2] is not None:
                # Only a matching 2.05 response establishes a counter reading.
                parts = body.split(b":", 2)
                if len(parts) == 2 and all(0 < len(v) <= 10 and v.isdigit() for v in parts):
                    readings[-1] = body.decode("ascii")
                check(body == step[2], f"expected {step[2].decode()} counters")
        except Mismatch as exc:
            issues.append([i, str(exc)])
    return dict(status="FAIL" if issues else "PASS", issues=issues, counts=readings,
                exchanges=len(events), timeouts=sum(e["timeout"] for e in events))


def sources():
    here = Path(wire.__file__).resolve().parent
    paths = [Path(__file__), here/"upload_trace.py", here/"wire.py"]
    paths.append(here.parents[1]/"tools/interop/run.py")
    return {p.name: sha256(p.read_bytes().replace(b"\r\n", b"\n")).hexdigest() for p in paths}


def measure(exe, mode):
    with Server(exe, "udp") as server, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.connect(("127.0.0.1", server.number))
        origin = time.perf_counter_ns()
        events = [exchange(sock, step[0], origin) for step in schedule(mode)]
        check(server.proc.poll() is None, "server exited")
        return dict(ready=server.ready, local_port=sock.getsockname()[1],
                    events=events, verdict=grade(mode, events))


def verify(section, record):
    expected = record["candidate_process"]["capture"]["executables"]
    check(section["profile"] == PROFILE and section["sources"] == sources(), "changed source or profile")
    check(section["binaries"] == expected and set(section["rows"]) == set(PEERS), "server identity")
    stacks = {"coaptic": "coaptic UDP", "coap-rs": "coap 0.28.1 / webrtc-dtls 0.12.0",
              "libcoap": "libcoap 4.3.5b"}
    seen, results = set(), {}
    for peer, rows in section["rows"].items():
        check(set(rows) == set(MODES), "mode coverage")
        results[peer] = {}
        for mode, row in rows.items():
            ready = row["ready"]
            port, client = ready["port"], row["local_port"]
            check(all(type(p) is int and 0 < p < 65536 for p in (port, client)) and port != client,
                  "invalid socket pair")
            check(ready["event"] == "ready" and ready["peer"] == peer and ready["stack"] == stacks[peer]
                  and ready["transport"] == "udp" and ready["schema"] == "coaptic-peer/2"
                  and (peer != "libcoap" or ready["libcoap_patch_sha256"] == "none"), "wrong server")
            signature = json.dumps(row["events"], sort_keys=True, allow_nan=False)
            check(signature not in seen, "duplicated trace")
            seen.add(signature)
            result = grade(mode, row["events"])
            check(json.dumps(result, sort_keys=True) == json.dumps(row["verdict"], sort_keys=True),
                  "changed verdict")
            results[peer][mode] = result
    return results


def capture(record, binaries):
    def identity():
        check(not subprocess.check_output(["git", "status", "--porcelain"]), "dirty checkout")
        return subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()

    def digests():
        return {name: dict(sha256=sha256(path.read_bytes()).hexdigest()) for name, path in binaries.items()}

    hashes = digests()
    check(hashes == record["candidate_process"]["capture"]["executables"], "binary mismatch")
    runner = identity()
    rows = {name: {mode: measure(path, mode) for mode in MODES} for name, path in binaries.items()}
    check(identity() == runner and digests() == hashes, "changed checkout or binaries")
    return dict(profile=PROFILE, runner=runner, sources=sources(), binaries=hashes, rows=rows)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("record", type=Path)
    parser.add_argument("output", type=Path)
    for name in PEERS:
        parser.add_argument("--" + name, required=True, type=Path)
    args = parser.parse_args()
    record = json.loads(args.record.read_bytes())
    section = capture(record, {name: getattr(args, name.replace("-", "_")) for name in PEERS})
    with args.output.open("x", encoding="utf8") as out:
        json.dump(section, out, allow_nan=False)
    results = verify(section, record)
    for name, modes in results.items():
        print(name, modes)
    raise SystemExit(int(any(row["status"] != "PASS" for modes in results.values() for row in modes.values())))
