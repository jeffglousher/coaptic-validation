"""Atomic Block1 over unprotected UDP. Independent origin, client and directed relay tests."""
import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
from hashlib import sha256
from itertools import permutations
import json
from pathlib import Path
import platform
import subprocess
import sys
import time

import benchmark as b
from release_inventory import STACKS
from replay import require
from upload_trace import coap_message
import wire

ORIGIN = "reference"
BODY = wire.LARGE_BODY
POLICY = dict(
    cases=["P-BLOCK1", "I-BLOCK1"], rfc=["7959#section-2.3", "7959#section-2.5",
        "7959#section-2.9.1", "7252#section-5.8.3", "9175#section-3.3"],
    requirement="Atomic PUT /sink. Each complete 1024-byte offset pattern produces exactly one effect.",
    obligation="Conditional on Block1 with atomic server processing. Fixture selects CON and piggybacked ACK.",
    topology="IPv4 loopback, unprotected. One live client, one origin and at most one relay, NSTART 1.",
    procedure="Fresh endpoints. Read independent server counter before, immediately before final block "
              "and after upload. Client-only test receives reference ACKs and checks final receipt.",
    expected="Exact contiguous blocks. Atomic 2.31 with M and no payload then 2.04. Counts 0,0,1. "
             "One 64-byte block per step for both senders. No size negotiation in this fixture.",
    limits="One transaction per case. No concurrency, performance, refusal, retransmit or security claim.",
    body_sha256=sha256(BODY).hexdigest(), deadline_ms=2000, client_deadline_ms=10000,
    oracle="upload_matrix.grade",
)
VERSIONS = {"coaptic": "0.0.10", "libcoap": "libcoap 4.3.5", "go-coap": "3.6.0",
            "coap-rs": "0.29.0", "aiocoap": "0.4.16"}


def plan():
    for impl in STACKS:
        yield impl, ORIGIN
        yield ORIGIN, impl
    yield from permutations(STACKS, 2)


def role(client, server):
    return "server" if client == ORIGIN else "client" if server == ORIGIN else "pair"


def put(n):
    opts = [(11, b"sink"), (12, b"*"), (27, bytes([16*n + (10 if n < 15 else 2)])),
            (292, b"U")]
    return coap_message(3, 0x5000 + n, (0xa100 + n).to_bytes(2, "big"), opts, BODY[64*n:64*n+64])


def probe(n):
    return coap_message(1, 0x5100+n, bytes([0xb0+n]), [(11, b"sink")])


def request(raw):
    """Parse only the selected PUT profile, preserving exact client bytes."""
    check = wire.check
    check(len(raw) >= 4 and raw[0] >> 4 == 4 and raw[1] == 3, "expected CON PUT")
    tkl = raw[0] & 15
    pos = 4 + tkl
    check(tkl <= 8 and len(raw) > pos, "token length")
    options = {}
    tags = []
    number = 0
    while pos < len(raw) and raw[pos] != 255:
        first = raw[pos]
        delta, pos = wire.extended(raw, pos+1, first >> 4)
        size, pos = wire.extended(raw, pos, first & 15)
        number += delta
        check(pos+size <= len(raw) and number in (3, 7, 11, 12, 27, 60, 292),
              "truncated or unexpected PUT option")
        check(number == 292 or number not in options, "duplicate PUT option")
        value = raw[pos:pos+size]
        if number == 292:
            check(size <= 8, "oversized Request-Tag")
            tags.append(value)
        options[number] = value
        pos += size
    check(options.get(11) == b"sink" and options.get(12) == b"*", "path or content format")
    check(3 not in options and 7 not in options, "authority")
    if 60 in options:
        check(len(options[60]) <= 4 and int.from_bytes(options[60], "big") == len(BODY), "Size1")
    check(27 in options and len(options[27]) <= 3 and pos+1 < len(raw), "missing Block1 or body")
    block = options[27]
    n, more, exp = wire.decode_block2(block)
    return raw[2:4], raw[4:4+tkl], tags, block, n, more, exp, raw[pos+1:]


def reference_ack(tx):
    mid, token, _, block, _, more, _, _ = request(tx)
    return wire.response(wire.ACK, 95 if more else 68, mid, token,
                         b"" if more else sha256(tx).digest()[:8], bytes([0xd0+len(block), 14])+block)


def reply(event, tx):
    check = wire.check
    check(event["tx"] == tx.hex(), "wrong request")
    check(event["rx"] is not None, "no response")
    check(event["ns"] <= POLICY["deadline_ms"]*1_000_000, "response outside budget")
    msg = wire.decode(bytes.fromhex(event["rx"]), block1_response=True)
    check(msg.type == wire.ACK and msg.mid == tx[2:4] and msg.token == tx[4:4+(tx[0] & 15)],
          "response type, MID or token mismatch")
    formats = (b"", b"\x01\x01") if msg.code >= 128 else (b"",)
    check(all(n == 27 or (n == 12 and v in formats) for n, v in msg.options), "unexpected response option")
    return msg


def check_count(event, n):
    msg = reply(event, probe(n))
    wire.check(msg.code == 69 and msg.body == (b"1" if n == 2 else b"0")
               and 27 not in dict(msg.options), f"wrong effect count at probe {n}")


def grade(row):
    """Replay from bytes, never from the adapter's declared success."""
    client, server = row["client"], row["server"]
    require((client, server) in set(plan()), "unplanned endpoint")
    checks, events = row["checks"], row["blocks"]
    require(all(type(e["at"]) is int for e in checks), "invalid probe index")
    require(type(row["elapsed_ns"]) is int and row["elapsed_ns"] > 0, "invalid upload duration")
    for event in checks + events:
        require(type(event["ns"]) is int and event["ns"] > 0, "missing interval")
        require(isinstance(event["tx"], str) and (event["rx"] is None or isinstance(event["rx"], str)),
                "missing datagram")
    check = wire.check
    offset, mids, sizes, first_tag = 0, set(), set(), None
    require(row["elapsed_ns"] >= sum(e["ns"] for e in checks + events), "overlapping serial intervals")
    signals = []
    try:
        check(row["elapsed_ns"] <= POLICY["client_deadline_ms"]*1_000_000, "trial deadline")
        if server != ORIGIN:
            check(len(checks) >= 1 and checks[0]["at"] == 0, "missing initial counter")
            check_count(checks[0], 0)
        else:
            require(not checks, "no independent effect counter on reference")
        for i, event in enumerate(events):
            tx = bytes.fromhex(event["tx"])
            if client == ORIGIN:
                check(i < 16 and tx == put(i), "changed reference client")
            mid, token, tags, block, n, more, exp, body = request(tx)
            size = 16 << exp
            sizes.add(size)
            check(mid not in mids, "repeated MID")
            mids.add(mid)
            if first_tag is None:
                first_tag = tags
            check(tags == first_tag, "Request-Tag changed during upload")
            check(n * size == offset and size == 64, "wrong offset or single block")
            check(body == BODY[offset:offset+size] and len(body) == size, "different body")
            offset += size
            check(more == (offset < len(BODY)), "inconsistent M bit")
            if not more and server != ORIGIN:
                check(len(checks) >= 2 and checks[1]["at"] == i, "missing pre-final counter")
                check_count(checks[1], 1)
            if server == ORIGIN:
                require(event["rx"] == reference_ack(tx).hex(), "changed client stimulus")
            if ORIGIN not in (client, server):
                require(event["forwarded"] == event["tx"] and event["returned"] == event["rx"],
                        "relay changed message")
            msg = reply(event, tx)
            opt = dict(msg.options).get(27)
            if more:
                check(msg.code == 95 and not msg.body, "expected empty 2.31 Continue")
                if opt is None or wire.decode_block2(opt) != (n, True, exp):
                    signals.append(i)
            else:
                body_ok = msg.body == (sha256(tx).digest()[:8] if server == ORIGIN else b"stored")
                check(msg.code == 68 and body_ok, "final response")
                if opt is not None:
                    check(wire.decode_block2(opt) == (n, False, exp), "final Block1 fields")
                check(i+1 == len(events), "trailing block")
        check(offset == len(BODY), "incomplete transfer")
        if server != ORIGIN:
            check(len(checks) == 3 and checks[2]["at"] == len(events), "missing final counter")
            check_count(checks[2], 2)
        if client != ORIGIN:
            receipt = row["receipt"]
            check(receipt["exit"] == 0 and type(receipt["exit"]) is int
                  and receipt["stdout"] == f"RESULT 68 {msg.body.hex()}".strip(), "client completion")
        check(row["stop"] == "complete", "transport stopped early")
        check(not signals, "atomic Continue NUM/M/SZX mismatch")
        status, reason = "PASS", "Exact body and all applicable wire, receipt and effect checks passed."
    except wire.Mismatch as exc:
        status, reason = "FAIL", str(exc)
    return dict(status=status, reason=reason, block_sizes=sorted(sizes), checked_prefix=offset, invalid_continue=signals)


def exchange(sock, data):
    start = time.perf_counter_ns()
    sock.send(data)
    try:
        rx = sock.recv(65535).hex()
    except TimeoutError:
        rx = None
    return dict(tx=data.hex(), rx=rx, ns=time.perf_counter_ns()-start)


def live(client, server, commands):
    row = dict(client=client, server=server, blocks=[], checks=[], stop="incomplete")
    diagnostics = {}
    with ExitStack() as stack:
        if server != ORIGIN:
            port = stack.enter_context(b.server(commands[server], diagnostics, mode="serve"))
            def remote():
                sock = stack.enter_context(b.datagram_socket())
                sock.connect((b.LOOPBACK, port))
                sock.settimeout(POLICY["deadline_ms"]/1000)
                return sock
            origin, observer = remote(), remote()

            def count(i):
                row["checks"].append(dict(exchange(observer, probe(i)), at=len(row["blocks"])))
            start_trial = time.perf_counter_ns()
            count(0)
        else:
            start_trial = time.perf_counter_ns()
        if client != ORIGIN:
            relay = stack.enter_context(b.datagram_socket())
            relay.settimeout(POLICY["deadline_ms"]/1000)
            cmd = commands[client] + ["put", f"127.0.0.1:{relay.getsockname()[1]}"]
            process = stack.enter_context(subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                                           text=True, encoding="utf-8", errors="replace"))
            stack.callback(b.stop, process)
            source = None
        deadline = time.monotonic() + POLICY["client_deadline_ms"]/1000
        for i in range(64):
            if time.monotonic() > deadline:
                row["stop"] = "client deadline"
                break
            if client == ORIGIN:
                tx = put(i)
            else:
                try:
                    tx, addr = relay.recvfrom(65535)
                except TimeoutError:
                    row["stop"] = "missing client block"
                    break
                source = source or addr
                require(addr == source and addr[0] == b.LOOPBACK, "unexpected client")
            parsed_at = time.perf_counter_ns()
            try:
                more = request(tx)[5]
            except wire.Mismatch:
                row["blocks"].append(dict(tx=tx.hex(), rx=None, ns=time.perf_counter_ns()-parsed_at, rejected=True))
                row["stop"] = "invalid request"
                break
            if not more and server != ORIGIN:
                count(1)
            if server == ORIGIN:
                start = time.perf_counter_ns()
                response = reference_ack(tx)
                event = dict(tx=tx.hex(), rx=response.hex(), ns=time.perf_counter_ns()-start)
            else:
                event = exchange(origin, tx)
            row["blocks"].append(event)
            if client != ORIGIN:
                if event["rx"] is not None:
                    relay.sendto(bytes.fromhex(event["rx"]), source)
                if server != ORIGIN:
                    event.update(forwarded=tx.hex(), returned=event["rx"])
            if event["rx"] is None:
                row["stop"] = "origin timeout"
                break
            if not more:
                row["stop"] = "complete"
                break
            if bytes.fromhex(event["rx"])[1:2] != b"\x5f":
                row["stop"] = "early response"
                break
        if client != ORIGIN:
            try:
                stdout, stderr = process.communicate(timeout=2)
            except subprocess.TimeoutExpired:
                b.stop(process)
                stdout, stderr = process.communicate()
                row["stop"] = "client timeout"
            diagnostic = ("final Block1 omitted" if "Block1 option completely ignored" in stderr else
                          "other diagnostic" if stderr.strip() else "none")
            row["receipt"] = dict(exit=process.returncode, stdout=stdout.strip()[:256], diagnostic=diagnostic)
        if server != ORIGIN:
            count(2)
        row["elapsed_ns"] = time.perf_counter_ns() - start_trial
    row["result"] = grade(row)
    return row
