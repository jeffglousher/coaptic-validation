"""Directed Q-Block2 option handling on the retained /large UDP servers.

A correct negative response is evidence of refusal, never transfer credit.
No synthetic protocol success is inferred from raw option constants.
The archived pilot used schema 1, which did not correlate separate replies.
Its digest is 760d3b73ffc92a5781c97a6331a5ced99b7ec9b063709bfe76ab7714f559e318.
Never promote this earlier attempt to a schema 2 result.
"""
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
import re
import select
import sys
from time import perf_counter_ns as clock

import psutil

import audit_release
import benchmark as b
import five
import long_blocks as lb
from q_clock import check_births
from replay import require
import wire

PEERS = five.PEERS
PHASES = ("before", "q-first", "q-repeat", "after")
PLAN = b.HERE/"evidence/windows-20261211/extended/long-blocks/plan.json"
PIN = "5d4c351e235c6a212c5902bf87d99976b7c9c1d5636eb2a89b7cd89dc399425a"
NS = 1_000_000_000
TIMEOUT, QUIET, LIMIT = 2*NS, NS//10, 8
POLICY = dict(
    case="Q2-REQUEST-SERVER", reference="P-QBLOCK", obligation="Conditional, server",
    rfc=["7252#section-4.4", "7252#section-5.2.2", "7252#section-5.2.3",
         "7252#section-5.3.2", "7252#section-5.4.1", "7252#section-5.5.2", "7252#section-5.9.2.3",
         "7959#section-2.4", "9177#section-4.1", "9177#section-4.2",
         "9177#section-4.4", "9177#section-4.6", "9177#section-7.1"],
    profile="Unprotected Windows IPv4 UDP loopback, direct CON GET /large. One driver socket, "
            "same fresh server process per four phases. One outstanding request. No proxy or loss.",
    procedure="Complete an ordinary 16-block read. Try Q-Block2 twice. Complete a fresh ordinary "
              "read. SZX=2 M=0 requests just one block, starting at NUM=0. Advance only on a "
              "correct block. Stop that phase on any error or refusal. Never translate options.",
    expected="Two exact ordinary bodies and either two exact Q2 bodies with stable ETag, "
             "Size2=1024 and 16 correlated 2.05 replies each, or two 4.02 refusals on block zero. "
             "Allow a piggybacked ACK or an Empty ACK with a separate NON, in either order. "
             "An exact 4.02 Q2 echo without Size2 records refusal but leaves metadata open. "
             "Refusals require empty or printable ASCII diagnostics in this fixture. "
             "Only Go with a diagnostic naming unknown option 31 gets a scoped nonimplementation "
             "verdict. Ordinary Block2 fallback is a failure.",
    seed="byte[i]=(i+53*(i//256)) mod 256 for 1024 bytes. MID=0x1000+64*peer+16*phase+NUM, "
         "token=MID xor 0xa5a5. Zero-based indices. No reused MID or token.",
    oracle="q2_server.verify replays each exact request and bounded receive sequence including "
           "the remote UDP port, both socket owners, ID, token, metadata and representation bytes.",
    limits="This probes single-block requests on the retained common builds only. Refusal is a "
           "handling PASS with no transfer credit. Alternate response modes, native clients, "
           "2,000-byte Q-enabled peers, Q1, separate CON, accelerated delivery and performance remain separate. "
           "The two refusal probes deliberately check repeatability under RFC 7252 section 5.9.2.3 "
           "using distinct identifiers. No retry or fallback policy for a production client.",
    timing="5 s READY, shared clock offset with 20 ms slack per birth, 2 s per exchange, 100 ms quiet after each Q reply and each final ordinary "
           "block. A deadline or an ambiguous response cannot prove absence of support.",
    timeout_ns=TIMEOUT, quiet_ns=QUIET, max_packets=LIMIT, phases=list(PHASES), peers=list(PEERS))


def encoded(data):
    return json.dumps(data, sort_keys=True, allow_nan=False, separators=(",", ":"))


def same(actual, expected, reason):
    require(encoded(actual) == encoded(expected), reason)


def header(suite, diagnostic):
    require(re.fullmatch("[0-9a-f]{40}", suite) and type(diagnostic) is bool, "suite")
    require(lb.observe_peer.digest(PLAN) == PIN, "different baseline")
    baseline = b.load(PLAN)["inputs"]
    # Preserve the sealed executable and host identities. Bind the currently
    # executing source independently of historical instrumentation changes.
    inputs = {k:v for k,v in baseline.items() if k not in ("sources", "suite")}
    sources = {p.name:lb.observe_peer.digest(p) for p in (
        Path(__file__), *(b.HERE/n for n in ("long_blocks.py", "paced_blocks.py",
        "q_clock.py", "five.py", "benchmark.py", "wire.py", "observe_peer.py", "soak_audit.py", "replay.py")),
        b.PEERS/"aiocoap_peer.py", b.SUITE.parent/"tools/benchmark/peers/go/cmd/common-coap/main.go")}
    return dict(schema="q2-server/2", suite=suite, diagnostic=diagnostic, plan=PIN,
                core=inputs["core"], inputs=inputs, sources=sources, policy=deepcopy(POLICY))


def pin(stage, suite, diagnostic):
    src = header(suite, diagnostic)
    native = Path(os.environ["CARGO_TARGET_DIR"])/"debug"
    binary = stage/"scaled-replay/udp-features/coaptic-udp.exe"
    commands = {"coaptic":[binary], "repeat":[binary], "libcoap":[native/"common-libcoap.exe"],
                "go-coap":[native/"common-coap.exe"], "coap-rs":[stage/"five-release/fixed-rs.exe"],
                "aiocoap":[Path(sys._base_executable), "-I", "-B", b.PEERS/"aiocoap_peer.py"]}
    # The input, independently of the list of tests in audit_release.py.
    require(lb.observe_peer.digest(audit_release.CAPTURE/"results.json") ==
            "4698d57c5bd7f279c8b7199c3bbac718890a77284e99cc92dc0da787f6e5e671",
            "different archive")
    base = audit_release.load_archive()
    actual = lb.verify_identity(commands, base, diagnostic)
    require(actual.pop("suite") == suite, "different checkout")
    actual.pop("sources")
    same(actual, src["inputs"], "different host or binary")
    require(src["sources"]["main.go"] ==
            base["candidate_common"]["implementations"]["go-coap"]["bundled_adapter_source_sha256"],
            "changed Go adapter")
    if not diagnostic:
        script = Path(__file__).resolve()
        target = "cross-library/benchmark/q2_server.py"
        require(script.parent == b.HERE and b.git(b.SUITE.parent, "ls-files", "--error-unmatch", target)
                == target and b.git(b.SUITE.parent, "status", "--porcelain", "--untracked-files=all") == "",
                "not a clean installed runner")
    return commands, src


def request(name, phase, n):
    mid = 0x1000 + PEERS.index(name)*64 + PHASES.index(phase)*16 + n
    # Path option 11 to Block2 (23) or Q-Block2 (31). 0..15 and SZX=2 fit one byte.
    option = (b"\xd1\x07" if phase.startswith("q-") else b"\xc1") + bytes([(n << 4) | 2])
    return wire.request("large", mid=mid.to_bytes(2, "big"), token=(mid ^ 0xa5a5).to_bytes(2, "big"),
                        extra_options=option)


def parse(raw):
    """The ordinary GET decoder intentionally rejects critical option 31."""
    pos = 6  # ACK base header and the verified two-byte token
    options, number, body = {}, 0, b""
    while pos < len(raw):
        head = raw[pos]
        pos += 1
        if head == 255:
            require(pos < len(raw), "empty payload")
            body = raw[pos:]
            break
        delta, pos = wire.extended(raw, pos, head >> 4)
        length, pos = wire.extended(raw, pos, head & 15)
        number += delta
        require(number <= 65535 and number not in options and pos+length <= len(raw),
                "invalid option")
        options[number] = raw[pos:pos+length]
        pos += length
    return options, body


def response(name, phase, n, raw, prior, separate=False):
    sent = request(name, phase, n)
    if (len(raw) < 6 or raw[0] != (0x52 if separate else 0x62)
            or raw[4:6] != sent[4:6] or (not separate and raw[2:4] != sent[2:4])):
        return "uncorrelated", None
    try:
        if not phase.startswith("q-"):
            return "block", five.check("P-BLOCK2", sent, raw, n, prior)
        options, body = parse(raw)
        if raw[1] == 130 and n == 0:
            # Some common libcoap builds copy the offending critical
            # option into the 4.02. Observe refusal and metadata separately.
            if options == {31:b"\x02"} and body == b"Bad Option":
                return "4.02-echo-no-size2", None
            if options not in ({}, {12:b""}, {12:b"\x00"}):
                return "ambiguous-4.02", None
            if any(octet < 0x20 or octet > 0x7e for octet in body):
                return "ambiguous-4.02", None
            if name == "go-coap" and body != b"unknown critical option(s): 31":
                return "ambiguous-4.02", None
            return "4.02", None
        if raw[1] >> 5 != 2:
            return "other-error", None
        if 23 in options and 31 not in options:
            return "classic-fallback", None
        if 31 not in options:
            return "ignored-critical", None
        if raw[1] != 69 or set(options) != {4, 12, 28, 31}:
            return "wrong-q-reply", None
        etag = options[4]
        expected = (n, n < 15, 2)
        if (not 1 <= len(etag) <= 8 or (prior is not None and etag != prior)
                or options[12] != b"*" or options[28] != b"\x04\x00"
                or not 1 <= len(options[31]) <= 3 or wire.decode_block2(options[31]) != expected
                or body != wire.LARGE_BODY[64*n:64*(n+1)]):
            return "wrong-q-reply", None
        return "block", etag
    except (wire.Mismatch, ValueError):
        return "malformed", None


def owner(pid, cmd, peer, local):
    server = psutil.Process(pid)
    driver = psutil.Process()
    require(server.ppid() == driver.pid and Path(server.exe()).samefile(cmd[0])
            and server.cmdline()[1:] == [*(str(arg) for arg in cmd[1:]), "benchmark-serve"]
            and not server.children(recursive=True), "different server")
    lb.owner(server, [peer])
    lb.owner(driver, [local])
    require(server.is_running(), "server exited")
    return dict(pid=pid, birth_us=round(server.create_time()*1_000_000), image=b.digest(Path(server.exe())),
                driver=driver.pid, port=peer, local=local)


def read(sock, target, event):
    raw, address = sock.recvfrom(65535)
    at = clock()
    origin = address[1] if address[0] == b.LOOPBACK else 0
    # Preserve bounded expected-peer traffic. Do not archive an unrelated
    # process's bytes or address. An unowned datagram invalidates this event.
    valid = address == target and len(raw) <= 1472
    event["rx"].append(dict(at=at, port=origin, size=len(raw),
                            hex=raw.hex() if valid else None, sha256=hashlib.sha256(raw).hexdigest()))


def separate_candidate(packet):
    data = packet["hex"] or ""
    return data.startswith(("6000", "52"))


def exchange(sock, target, row, phase, n):
    raw = request(row["peer"], phase, n)
    event = dict(phase=phase, number=n, request=raw.hex(), start=clock(), rx=[])
    require(sock.sendto(raw, target) == len(raw), "short datagram")
    event["sent"] = clock()
    row["events"].append(event)
    stop = event["sent"] + TIMEOUT
    while len(event["rx"]) < LIMIT:
        left = stop-clock()
        if left <= 0:
            # No pending reads. Also inspect the queue at each deadline.
            try:
                read(sock, target, event)
            except BlockingIOError:
                break
        elif select.select([sock], [], [], left/NS)[0]:
            read(sock, target, event)
        else:
            continue
        # For a separate response, wait for both packets before starting
        # the quiet period. The same absolute two-second cap applies.
        count = 2 if phase.startswith("q-") and separate_candidate(event["rx"][0]) else 1
        if len(event["rx"]) == count:
            stop = event["rx"][-1]["at"] + (QUIET if phase.startswith("q-") or n == 15 else 0)
    event["end"] = clock()
    return event


def capture(name, cmd):
    row = dict(peer=name, start=clock(), ready=None, before=None, after=None,
               rechecked=None, events=[], issue=None, end=None)
    phase = "startup"
    diagnostics = {}
    try:
        with b.server(cmd, diagnostics, include_pid=True) as (port, pid), b.datagram_socket() as sock:
            sock.setblocking(False)
            target = (b.LOOPBACK, port)
            local = sock.getsockname()[1]
            row["before"] = owner(pid, cmd, port, local)
            row["ready"] = clock()
            phase = "traffic"
            mids = set()
            for mode in PHASES:
                prior = None
                for n in range(16):
                    e = exchange(sock, target, row, mode, n)
                    outcome, prior = classify(name, mode, n, e, prior, port, mids)
                    if outcome != "block":
                        break
            phase = "owner"
            row["after"] = owner(pid, cmd, port, local)
            row["rechecked"] = clock()
            # A final pending datagram must be visible even during teardown.
            try:
                read(sock, target, row["events"][-1])
            except BlockingIOError:
                pass
            else:
                phase = "late"
                row["events"][-1]["end"] = clock()
                raise ValueError("late packet")
            phase = "shutdown"
        if diagnostics:
            row["issue"] = "shutdown"
    except (OSError, psutil.Error, b.Blocked, ValueError, subprocess.TimeoutExpired):
        row["issue"] = phase
    row["end"] = clock()
    return row


def order(*points):
    require(all(type(t) is int and t > 0 for t in points)
            and all(a < b for a,b in zip(points, points[1:])), "noncausal timing")


def number(v, lo, hi):
    return type(v) is int and lo <= v <= hi


def classify(name, phase, n, e, prior, port, mids):
    rx = e["rx"]
    require(set(e) == {"phase","number","request","start","sent","rx","end"}
            and e["phase"] == phase and number(e["number"], n, n)
            and e["request"] == request(name, phase, n).hex()
            and type(rx) is list and len(rx) <= LIMIT+1, "wrong request")
    order(e["start"], e["sent"], *(p["at"] for p in rx), e["end"])
    for packet in rx:
        require(set(packet) == {"at","port","size","hex","sha256"}
                and number(packet["port"], 0, 65535) and number(packet["size"], 0, 65535)
                and re.fullmatch("[0-9a-f]{64}",packet["sha256"]), "receive metadata")
        if packet["port"] == port and packet["size"] <= 1472:
            value = packet["hex"]
            require(type(value) is str and len(value) == 2*packet["size"]
                    and re.fullmatch("[0-9a-f]*",value)
                    and hashlib.sha256(bytes.fromhex(value)).hexdigest() == packet["sha256"], "wire bytes")
        else:
            require(packet["hex"] is None, "unexpected data")
    if not rx:
        require(e["end"]-e["sent"] >= TIMEOUT, "early timeout")
        return "timeout", None
    separate = phase.startswith("q-") and separate_candidate(rx[0])
    if len(rx) > (2 if separate else 1):
        return "extra", None
    if any(p["hex"] is None for p in rx):
        return "unowned-or-oversize", None
    if rx[-1]["at"]-e["sent"] > TIMEOUT:
        return "late", None
    if separate and len(rx) == 1:
        require(e["end"]-e["sent"] >= TIMEOUT, "early separate timeout")
        return "missing-separate-packet", None
    if phase.startswith("q-") or n == 15:
        require(e["end"]-rx[-1]["at"] >= QUIET, "quiet interval")
    raw = bytes.fromhex(rx[0]["hex"])
    if separate:
        # Directional MID spaces are independent. Match the Empty ACK
        # against the request MID and the NON against its token.
        other = bytes.fromhex(rx[1]["hex"])
        empty = b"\x60\x00" + bytes.fromhex(e["request"])[2:4]
        if raw == empty:
            raw = other
        elif other != empty:
            return "uncorrelated", None
        if raw[:1] != b"\x52":
            return "extra", None
        if raw[2:4] in mids:
            return "reused-non-mid", None
        mids.add(raw[2:4])
    return response(name, phase, n, raw, prior, separate)


def binding(value, image):
    require(set(value) == {"pid","birth_us","image","port","driver","local"}
            and value["image"] == image and number(value["pid"], 1, 2**32-1)
            and number(value["birth_us"], 10**15, 10**16)
            and number(value["driver"], 1, 2**32-1) and value["driver"] != value["pid"]
            and number(value["port"], 1, 65535) and number(value["local"], 1, 65535)
            and value["port"] != value["local"], "owner binding")


def grade(row, name, image):
    require(set(row) == {"peer","start","ready","before","after","rechecked","events",
                         "issue","end","status","actual"} and row["peer"] == name, "peer row")
    issue = row["issue"]
    order(row["start"], row["end"])
    require(issue in (None,"startup","traffic","owner","late","shutdown"), "unrecognized issue")
    require(type(row["events"]) is list and len(row["events"]) <= 64, "event cap")
    if row["before"] is None:
        require(issue == "startup" and row["ready"] is row["after"] is row["rechecked"] is None
                and not row["events"], "missing owner")
        return "BLOCKED", dict(transfer="NOT TESTED", attempts=[], ordinary=[], useful_bytes=0)
    binding(row["before"], image)
    order(row["start"], row["ready"], row["end"])
    if row["after"] is not None:
        binding(row["after"], image)
        same(row["before"], row["after"], "changed owner")
        order(row["ready"], row["rechecked"], row["end"])
    else:
        require(issue in ("traffic","owner") and row["rechecked"] is None, "missing recheck")

    ordinary, attempts, mids = [], [], set()
    index = 0
    last = row["ready"]
    for phase in PHASES:
        prior = None
        count = 0
        for n in range(16):
            if index == len(row["events"]):
                require(issue == "traffic", "missing exchange")
                outcome = "interrupted"
                break
            e = row["events"][index]
            index += 1
            order(last, e["start"], e["end"], row["end"])
            last = e["end"]
            outcome, prior = classify(name, phase, n, e, prior, row["before"]["port"], mids)
            if outcome != "block":
                break
            count += 1
        else:
            outcome = "complete"
        result = dict(phase=phase, outcome=outcome, blocks=count)
        (attempts if phase.startswith("q-") else ordinary).append(result)
        if outcome == "interrupted":
            break
    require(index == len(row["events"]), "unconsumed exchange")
    if row["after"] is not None and issue != "late":
        order(last, row["rechecked"])
    results = [item["outcome"] for item in attempts]
    ok = (not issue and row["ready"] - row["start"] <= 5*NS and len(ordinary) == 2
          and all(x["outcome"] == "complete" for x in ordinary))
    state, transfer = "PARTIAL", "PARTIAL"
    if ok:
        if results == ["complete"]*2:
            state, transfer = "PASS", "PASS"
        elif results == ["4.02"]*2 and all(x["blocks"] == 0 for x in attempts):
            state, transfer = "PASS", ("NOT IMPLEMENTED" if name == "go-coap" else "NOT TESTED")
        elif results == ["4.02-echo-no-size2"]*2:
            transfer = "NOT TESTED"
        elif any(outcome in ("ignored-critical","classic-fallback","wrong-q-reply","reused-non-mid") for outcome in results):
            state, transfer = "FAIL", "FAIL"
    return state, dict(ordinary=ordinary, attempts=attempts, transfer=transfer,
                       useful_bytes=1024*results.count("complete"))


def verify(doc, suite, diagnostic=False):
    same({k:v for k,v in doc.items() if k not in ("rows","utc","start","end")},
         header(suite, diagnostic), "source or policy")
    require(datetime.fromisoformat(doc["utc"]).tzinfo == timezone.utc, "timestamp")
    rows = doc["rows"]
    require(type(rows) is list and len(rows) == len(PEERS), "incomplete schedule")
    last, seen, driver = doc["start"], set(), None
    for row, name in zip(rows, PEERS, strict=True):
        order(last, row["start"], row["end"], doc["end"])
        last = row["end"]
        expected = grade(row, name, doc["inputs"]["hashes"][name])
        same([row["status"],row["actual"]], expected, "changed verdict")
        if (owner := row["before"]) is not None:
            key = owner["pid"], owner["birth_us"]
            require(key not in seen and driver in (None,owner["driver"]), "reused owner or different driver")
            seen.add(key)
            driver = owner["driver"]
    check_births((row,row["before"]) for row in rows)
    return [r["status"] for r in rows]


def acquire(stage, suite, diagnostic=False):
    stage = Path(stage).resolve(strict=True)
    commands, before = pin(stage, suite, diagnostic)
    doc = dict(before, utc=datetime.now(timezone.utc).isoformat(), start=clock(), rows=[])
    for name in PEERS:
        row = capture(name, commands[name])
        row.update(status=None, actual=None)
        row["status"], row["actual"] = grade(row, name, before["inputs"]["hashes"][name])
        doc["rows"].append(row)
    doc["end"] = clock()
    same(pin(stage,suite,diagnostic)[1], before, "inputs changed")
    verify(doc, suite, diagnostic)
    return doc


def replay(raw, suite, sha256, diagnostic=False):
    require(type(raw) is bytes and 0 < len(raw) <= 1024*1024, "record size")
    data = raw.replace(b"\r\n", b"\n")
    require(hashlib.sha256(data).hexdigest() == sha256, "external record pin")

    def unique(items):
        fields = dict(items)
        require(len(items) == len(fields), "duplicate field")
        return fields
    return verify(json.loads(data, object_pairs_hook=unique), suite, diagnostic)
