"""Collect or replay the scoped, unprotected RFC 9177 native process pairs."""
from argparse import ArgumentParser
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import platform
import re
import subprocess
import sys

import benchmark as b
from replay import require
import wire

ROOT = b.SUITE.parent
sys.path.insert(0, str(ROOT / "tools/interop"))
import run

SCHEMA = "qblock-pairs/1"
CORE = "da69b4973f02807067f0b7eb7ea4aca2ad68c89e"
BUILD = "f5314ec3b9ac9aa43a30d04d57320c34fb3979da"
LOCK = "fd1fd2e52adbb36a9423fa40a0dea4c4cecbd71c43bd1e415933a1988dcc854b"
HASHES = {
    "coaptic": "d016df3c3d7b3e5610c67cce75ad3e4e23885e4442199982bfaa9ba4acf4eb8e",
    "libcoap": "574c5f8f9e4a1efb89675245daa401139fd579c55c81487440ca580b23ac3fec",
}
DIRECTIONS = ("coaptic->libcoap", "libcoap->coaptic")
BODY = bytes(i % 251 for i in range(2000))
DEADLINE = 12_000
POLICY = dict(
    case="P-QBLOCK", obligation="Conditional",
    rfc=["9177#section-4.2", "9177#section-4.3", "9177#section-4.4", "9177#section-4.6",
         "9177#section-6", "9177#section-7", "7252#section-4.2", "7252#section-5.3"],
    requirement="Complete native Q-Block1 and Q-Block2 transfers without a classic Blockwise fallback.",
    applicability="Two independent native client/server stacks, both directions. Unprotected UDP IPv4 "
                  "loopback through a forwarding relay. One outstanding operation. No injected faults.",
    procedure="Same server for GET /upload, CON POST /upload with Q-Block1, GET /upload. Fresh server "
              "for CON GET /large with Q-Block2. One client process per operation. Retain native "
              "discovery separately from payload accounting. 12000 ms per client plus 4 s process guard.",
    expected="Two 1024/976-byte blocks each way. One Request-Tag, Size1=2000, 2.01 and accepted:calls "
             "0:0 to 1:1. Download 2.05 with constant ETag and Size2=2000. Match body on wire and at client.",
    oracle="qblock_campaign.grade, exact native process receipts and bidirectional UDP datagrams",
    seed="byte[i]=i mod 251 for i=0..1999, SZX=6. Native IDs, tags and tokens retained.",
    limits="One serial transfer per method and direction. Windows native process builds. No OSCORE, "
           "congestion, recovery, performance or memory comparison. The libcoap probe adds setup time.",
    toolchains={
        "coaptic": "0.0.10, Rust 1.99.0 MSVC dev opt=0, 14 codegen units, default+std+oscore. "
                   "PeerProfile 4x1472 datagrams and 2x4096 bodies each way, dedup 8, Observe 4.",
        "libcoap": "4.3.5 (4.3.5b banner) 851533c3cf63d16984d370ce39d586ecb3694971, stock, "
                   "CMake 4.4.3 MSVC 19.44.35228.0 x64 Release /O2 /Ob2 /DNDEBUG, Mbed TLS 3.6.7, "
                   "DTLS and OSCORE compiled, Q-Block enabled, single-body native reassembly.",
    },
)
STEPS = {"upload": ("before", "upload", "after"), "large": ("large",)}
ANSWERS = {"before": (69, b"0:0"), "upload": (65, b""), "after": (69, b"1:1"), "large": (69, BODY)}


def sources():
    files = ["tools/interop/run.py", "tools/interop/libcoap/peer.c", "crates/peer-coaptic/src/main.rs"]
    files += [f"cross-library/benchmark/{name}" for name in
              ("benchmark.py", "replay.py", "wire.py", "qblock_campaign.py")]
    return {name: sha256((ROOT / name).read_bytes().replace(b"\r\n", b"\n")).hexdigest() for name in files}


def decode(raw):
    # The common GET decoder deliberately rejects both POST and critical Q options.
    # Reuse its bounds-checked option extension codec and constrain every field below.
    require(4 <= len(raw) <= 1472 and raw[0] >> 6 == 1 and (raw[0] & 15) <= 8, "base header")
    pos = 4 + (raw[0] & 15)
    require(pos <= len(raw), "truncated token")
    token = raw[4:pos]
    opts, number, body = {}, 0, b""
    while pos < len(raw):
        head = raw[pos]
        pos += 1
        if head == 255:
            require(pos < len(raw), "empty payload marker")
            body = raw[pos:]
            break
        delta, pos = wire.extended(raw, pos, head >> 4)
        size, pos = wire.extended(raw, pos, head & 15)
        number += delta
        require(pos + size <= len(raw) and number not in (23, 27), "truncated or classic Block option")
        opts.setdefault(number, []).append(raw[pos:pos + size])
        pos += size
    return wire.Message((raw[0] >> 4) & 3, raw[1], raw[2:4], token, opts, body, None)


def endpoint(value):
    require(isinstance(value, list) and len(value) == 2 and value[0] == "127.0.0.1"
            and type(value[1]) is int and 0 < value[1] <= 65535, "UDP loopback endpoint")
    return tuple(value)


class Exchange:
    def __init__(self, step, port, previous):
        events = step["trace"]
        require(isinstance(events, list) and 2 <= len(events) <= 64, "empty or unbounded trace")
        client, front, back, server = map(endpoint, (events[0]["source"], step["front"],
                                                    step["back"], ["127.0.0.1", port]))
        require(len({client, front, back, server}) == 4, "aliased sockets")
        self.items = []
        self.last = previous
        for event in events:
            direction = event["direction"]
            route = tuple(endpoint(event[key]) for key in ("source", "destination", "relay"))
            expected = (client, server, back) if direction == "request" else (server, client, front)
            require(route == expected and direction in ("request", "response"), "unowned packet")
            require(type(event["time_ns"]) is int and event["time_ns"] > self.last, "capture clock")
            self.last = event["time_ns"]
            raw = bytes.fromhex(event["hex"])
            require(event["action"] == "forward" and event["forwarded_hex"] == raw.hex() == event["hex"],
                    "changed relay bytes")
            self.items.append((direction, decode(raw)))
        self.ids = set()

    def take(self, direction, kind, code):
        require(self.items, "missing packet")
        actual, msg = self.items.pop(0)
        require((actual, msg.type, msg.code) == (direction, kind, code), "packet direction, type or code")
        require(bool(msg.token) == bool(code), "unexpected token length")
        if kind != wire.ACK:
            require((direction, msg.mid) not in self.ids, "reused message ID")
            self.ids.add((direction, msg.mid))
        return msg

    def ack(self, request, code=0, body=b"", direction="response"):
        reply = self.take(direction, wire.ACK, code)
        require(reply.mid == request.mid and reply.token == (request.token if code else b"")
                and not reply.options and reply.body == body, "acknowledgement mismatch")


def tag(msg):
    tags = msg.options.get(292, [])
    require(len(tags) == 1 and len(tags[0]) <= 8, "Request-Tag")
    return tags


def etag(msg):
    tags = msg.options.get(4, [])
    require(len(tags) == 1 and 1 <= len(tags[0]) <= 8, "ETag")
    return tags


def discovery(x):
    """Validate the retained C client's GET /.well-known/core probe independently."""
    tokens, body, entity = set(), bytearray(), None
    # 16-byte payloads. NUM 0, explicit 1..9, and request from 10 to the end.
    for start, count, qs in ((0, 1, [b""]), (1, 9, [bytes([i << 4]) for i in range(1, 10)]),
                             (10, 5, [b"\xa8"])):
        request = x.take("request", wire.NON if start else wire.CON, 1)
        require(not request.body and request.token not in tokens
                and request.options == {11: [b".well-known", b"core"], 31: qs}, "discovery request")
        tokens.add(request.token)
        if not start:
            x.ack(request)
        for num in range(start, start + count):
            block = x.take("response", wire.NON, 69)
            entity = entity or etag(block)
            require(block.token == request.token and len(block.body) == (5 if num == 14 else 16)
                    and block.options == {4: entity, 12: [b"("], 28: [b"\xe5"],
                                          31: [bytes([num << 4 | (8 if num < 14 else 0)])]},
                    "discovery response")
            body.extend(block.body)
    require(sha256(body).hexdigest() == "2deb8a345f074e20d175da44bcc81e9ecfaf22403a5c8ade87a24e4ea7443bc6", "changed probe body")
    return tokens


def readback(x, body):
    req = x.take("request", wire.CON, 1)
    opts = {11: [b"upload"]}
    if 292 in req.options:
        opts[292] = tag(req)
    require(not req.body and req.options == opts, "upload counter request")
    x.ack(req, 69, body)


def upload(x, probes):
    identity = None
    for index, value in enumerate((b"\x0e", b"\x16")):
        req = x.take("request", wire.CON, 2)
        identity = identity or tag(req)
        require(req.token not in probes and req.body == BODY[index * 1024:(index + 1) * 1024]
                and req.options == {11: [b"upload"], 12: [b"*"], 19: [value],
                                    60: [b"\x07\xd0"], 292: identity}, "Q-Block1 data")
        x.ack(req, 65 if index else 0)


def download(x, probes):
    req = x.take("request", wire.CON, 1)
    opts = {11: [b"large"], 31: [b"\x0e"]}
    if 292 in req.options:
        opts[292] = tag(req)
    require(req.token not in probes and not req.body and req.options == opts, "Q-Block2 request")
    # Either an Empty ACK followed by two NONs, or piggyback then separate CON.
    separate = bool(x.items and x.items[0][1].code == 0)
    if separate:
        x.ack(req)
    entity, metadata = None, None
    for index, value in enumerate((b"\x0e", b"\x16")):
        kind = wire.NON if separate else (wire.ACK, wire.CON)[index]
        block = x.take("response", kind, 69)
        entity = entity or etag(block)
        if metadata is None:
            metadata = {k: block.options[k] for k in (12, 14) if k in block.options}
            require(metadata.get(12, [b"*"]) == [b"*"] and metadata.get(14, [b"<"]) == [b"<"],
                    "representation metadata")
        require(block.token == req.token and (kind != wire.ACK or block.mid == req.mid)
                and block.body == BODY[index * 1024:(index + 1) * 1024]
                and block.options == {4: entity, 28: [b"\x07\xd0"], 31: [value], **metadata},
                "Q-Block2 data")
        if kind == wire.CON:
            x.ack(block, direction="request")


def grade(row, direction, flow, previous=0):
    client, server = direction.split("->")
    ready = row["server"]
    banner = (dict(stack="libcoap 4.3.5b", libcoap_patch_sha256="none")
              if server == "libcoap" else dict(stack="coaptic UDP"))
    require(ready == dict(schema=run.SCHEMA, event="ready", transport="udp", peer=server,
                          port=ready["port"], **banner) and row["alive"] is True, "server identity")
    require(set(row) == {"server", "alive", *STEPS[flow]}, "incomplete operation set")
    for name in STEPS[flow]:
        step = row[name]
        x = Exchange(step, ready["port"], previous)
        previous = x.last
        result = step["result"]
        code, body = ANSWERS[name]
        clock = ("QueryPerformanceCounter" if client == "libcoap" else "std::time::Duration")
        elapsed = run.validate_timing(result)
        require(result["event"] == "response" and result["schema"] == run.SCHEMA
                and type(result["exit_code"]) is int and result["exit_code"] == 0
                and type(result["code"]) is int and result["code"] == code and result["payload_hex"] == body.hex()
                and result["clock"]["name"] == clock and result.get("echo_retries", 0) == 0
                and type(result["host_total_ns"]) is int and 0 < elapsed <= DEADLINE * 1_000_000
                and elapsed <= result["host_total_ns"] <= (DEADLINE + 4000) * 1_000_000
                and result["host_total_us"] == result["host_total_ns"] / 1000
                and result["elapsed_us"] == elapsed / 1000, "client receipt or deadline")
        if name in ("before", "after"):
            readback(x, body)
        else:
            tokens = discovery(x) if client == "libcoap" else set()
            (upload if name == "upload" else download)(x, tokens)
        require(not x.items, "unexpected extra datagram")
    return previous


def outcomes(rows):
    require(set(rows) == set(DIRECTIONS), "missing directed pair")
    details, grades, last = {}, {}, 0
    for direction in DIRECTIONS:
        require(set(rows[direction]) == set(STEPS), "missing flow")
        details[direction] = {}
        for flow, steps in STEPS.items():
            row = rows[direction][flow]
            try:
                last = grade(row, direction, flow, last)
                result = dict(status="PASS", blocks=2, body_bytes=len(BODY),
                              probe_datagrams=len(row[flow]["trace"]) - 4,
                              datagrams=sum(len(row[k]["trace"]) for k in steps))
                if flow == "upload":
                    result.update(accepted=1, handler_calls=1)
            except (ValueError, RuntimeError, wire.Mismatch) as error:
                result = dict(status="FAIL", reason=str(error))
            details[direction][flow] = result
        grades[direction] = ("PASS" if all(o["status"] == "PASS" for o in details[direction].values())
                             else "FAIL")
    return dict(details=details, grades=grades)


def capture(client, server, flow):
    with run.Server(server, "udp") as service:
        row = dict(server=service.ready)
        for name in STEPS[flow]:
            with run.Proxy(service.number, "profiles") as relay:
                step = row[name] = dict(front=list(relay.front.getsockname()),
                                        back=list(relay.back.getsockname()), trace=relay.trace)
                step["result"] = run.request(client, "udp", relay.number, path=flow, timeout=DEADLINE,
                    method="POST" if name == "upload" else "GET", payload=BODY if name == "upload" else b"",
                    qblock1=name == "upload", qblock2=name == "large")
        row["alive"] = service.proc.poll() is None
    return row


def identity(stage, diagnostic):
    prepared = stage / "scaled-replay/plug"
    exes = dict(coaptic=stage / "upload-rust/protected/peer-coaptic.exe",
                libcoap=b.SUITE / "target/interop-stock/Release/peer-libcoap.exe")
    require(b.git(prepared, "rev-parse", "HEAD") == BUILD
            and b.git(prepared / "coaptic", "rev-parse", "HEAD") == CORE
            and b.git(prepared / "coaptic", "status", "--porcelain") == ""
            and b.digest(prepared / "Cargo.lock") == LOCK, "changed retained build")
    hashes = {name: b.digest(path) for name, path in exes.items()}
    require(hashes == HASHES, "wrong stock binaries")
    suite, files = b.git(ROOT, "rev-parse", "HEAD"), sources()
    if not diagnostic:
        for name, expected in files.items():
            raw = subprocess.check_output(["git", "show", f"{suite}:{name}"], cwd=ROOT)
            require(sha256(raw.replace(b"\r\n", b"\n")).hexdigest() == expected, "uncommitted source")
    return exes, dict(core=CORE, build=BUILD, lock=LOCK, hashes=hashes, sources=files,
                      suite=suite, diagnostic=diagnostic)


def collect(stage, diagnostic=False):
    exes, provenance = identity(stage, diagnostic)
    data = dict(**provenance, schema=SCHEMA, policy=POLICY, rows={}, python=sys.version,
                python_sha256=b.digest(Path(sys.executable)), os=platform.platform(), target=platform.machine())
    for direction in DIRECTIONS:
        client, server = direction.split("->")
        data["rows"][direction] = {}
        for flow in STEPS:
            data["rows"][direction][flow] = capture(exes[client], exes[server], flow)
            print(direction, flow, "observed", flush=True)
    require(identity(stage, diagnostic) == (exes, provenance), "changed binaries or source")
    data["finished"] = datetime.now(timezone.utc).isoformat()
    return data


def verify(data, suite=None, diagnostic=False):
    require(data["schema"] == SCHEMA and data["policy"] == POLICY and data["sources"] == sources()
            and data["diagnostic"] is diagnostic and data["core"] == CORE and data["build"] == BUILD
            and data["lock"] == LOCK and data["hashes"] == HASHES
            and re.fullmatch("[0-9a-f]{40}", data["suite"]) and (suite is None or data["suite"] == suite),
            "unexpected Q-Block inputs")
    require(all(type(data[key]) is str and data[key].strip() for key in ("os", "python", "target"))
            and re.fullmatch("[0-9a-f]{64}", data["python_sha256"])
            and datetime.fromisoformat(data["finished"]).tzinfo is not None, "missing runtime")
    replay = outcomes(data["rows"])
    require(json.dumps(replay, sort_keys=True) == json.dumps({k: data[k] for k in replay}, sort_keys=True),
            "changed Q-Block outcomes")
    return replay["grades"]


def load_pinned(path, digest, suite):
    raw = path.read_bytes()
    require(sha256(raw).hexdigest() == digest, "changed Q-Block record")
    data = json.loads(raw)
    verify(data, suite=suite)
    return data


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("record", type=Path)
    parser.add_argument("--capture", type=Path, metavar="STAGE")
    parser.add_argument("--diagnostic", action="store_true", help="uncommitted pilot, never release evidence")
    args = parser.parse_args()
    if args.capture:
        observed = args.record.with_suffix(".observed.json")
        require(not args.record.exists() and not observed.exists(), "choose a fresh record")
        data = collect(args.capture, args.diagnostic)
        # Keep the original observations even if grading fails.
        with observed.open("x", encoding="utf8", newline="\n") as out:
            json.dump(data, out, indent=2, allow_nan=False)
        data.update(outcomes(data["rows"]))
        verify(data, diagnostic=args.diagnostic)
        with args.record.open("x", encoding="utf8", newline="\n") as out:
            json.dump(data, out, indent=2, allow_nan=False)
            out.write("\n")
    grades = verify(json.loads(args.record.read_bytes()), diagnostic=args.diagnostic)
    print(grades)
    if "PASS" not in grades.values() or "FAIL" in grades.values():
        raise SystemExit(1)
