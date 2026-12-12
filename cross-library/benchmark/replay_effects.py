"""RFC 8613 volatile replay effects with independent loopback pairs and public C.1 inputs."""
from argparse import ArgumentParser
from datetime import datetime, timezone
from hashlib import sha256
from importlib import metadata
import json
from pathlib import Path
import platform
import re
import subprocess
import sys

import benchmark as b
from replay import require
import asyncio
from contextlib import asynccontextmanager
import socket
import time

import aiocoap
from aiocoap.credentials import CredentialsMap
from aiocoap.oscore_sitewrapper import OscoreSiteWrapper
from aiocoap.resource import Resource, Site
import qblock_campaign as native
import process_audit
from oscore_qblock1 import FixtureContext, incoming, request_plain, response_plain
import run

STEPS = {
    "baseline": (0, 1, 69, b"0"),
    "accepted": (2, 2, 68, b""),
    "initial_read": (3, 1, 69, b"1"),
    "duplicate": None,
    "duplicate_read": (4, 1, 69, b"1"),
    "replay": None,
    "replay_read": (5, 1, 69, b"1"),
    "fresh": (6, 2, 68, b""),
    "final": (7, 1, 69, b"2"),
}
SECOND = ("replay", "replay_read", "fresh", "final")
DIRECTIONS = tuple(f"{a}->{b}" for a in (*native.HASHES, "aiocoap")
                   for b in (*native.HASHES, "aiocoap") if a != b)
WINDOW = 500_000_000


class Counter(Resource):
    def __init__(self):
        super().__init__()
        self.value = 0

    async def render_post(self, request):
        if not request.remote.authenticated_claims:
            return aiocoap.Message(code=aiocoap.UNAUTHORIZED)
        self.value += 1
        return aiocoap.Message(code=aiocoap.CHANGED)

    async def render_get(self, request):
        if not request.remote.authenticated_claims:
            return aiocoap.Message(code=aiocoap.UNAUTHORIZED)
        return aiocoap.Message(code=aiocoap.CONTENT, payload=str(self.value).encode("ascii"))


@asynccontextmanager
async def service(name, exes, row):
    if name != "aiocoap":
        with run.Server(exes[name], "oscore") as server:
            row["server"] = server.ready
            yield server.number
            row["alive"] = server.proc.poll() is None
        return
    site, counter, credentials = Site(), Counter(), CredentialsMap()
    site.add_resource(("counter",), counter)
    context = FixtureContext(server=True)
    context.authenticated_claims = ["public-fixture"]
    credentials["public-fixture"] = context
    port = run.port()
    server = await aiocoap.Context.create_server_context(
        OscoreSiteWrapper(site, credentials), bind=("127.0.0.1", port), transports=["simplesocketserver"])
    row["server"] = dict(schema=run.SCHEMA, event="ready", peer=name, stack="aiocoap 0.4.16",
                         transport="oscore", port=port)
    try:
        yield port
        row["handler_calls"] = counter.value
    finally:
        await server.shutdown()


async def application(client, exes, port, operation):
    seq, method, *_ = operation
    if client != "aiocoap":
        return await asyncio.to_thread(run.request, exes[client], "oscore", port, sequence=seq,
            path="counter", method="POST" if method == 2 else "GET", timeout=5000)
    uri = f"coap://127.0.0.1:{port}/"
    ctx = await aiocoap.Context.create_client_context(transports=["oscore", "simple6"])
    try:
        fixture = FixtureContext(server=False, sequence=seq)
        fixture.authenticated_claims = ["public-fixture"]
        ctx.client_credentials[uri + "*"] = fixture
        message = aiocoap.Message(code=aiocoap.Code(method), uri=uri + "counter")
        start = time.monotonic_ns()
        reply = await asyncio.wait_for(ctx.request(message).response, 5)
        return dict(event="response", code=int(reply.code), payload_hex=reply.payload.hex(),
                    elapsed_ns=time.monotonic_ns() - start)
    finally:
        await ctx.shutdown()


def probe(relay, accepted, duplicate):
    # Only the local public-vector POST. The relay's upstream port is unchanged
    # for the duplicate and distinct for the changed-envelope replay.
    message = accepted if duplicate else run.replay_envelope(accepted)
    dest = ("127.0.0.1", relay.number)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        start = time.monotonic_ns()
        sent = sock.sendto(message, dest)
        received = []
        # Preserve the full post-forward quiet interval even if the relay
        # did not run immediately after sendto.
        while (left := start + WINDOW + 20_000_000 - time.monotonic_ns()) > 0:
            sock.settimeout(left / 1e9)
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                # Windows can wake before the requested observation deadline.
                continue
            require(addr == dest and len(received) < 4, "unexpected probe datagram")
            received.append(data.hex())
            if data and (data[0] >> 4) & 3 == 0 and len(data) >= 4:
                sock.sendto(b"\x60\x00" + data[2:4], dest)
        return dict(sent=sent, start_ns=start, end_ns=time.monotonic_ns(), received=received)


async def capture(direction, exes):
    client, server = direction.split("->")
    row = dict(steps={})
    async with service(server, exes, row) as port:
        # A probe and its immediate authenticated readback traverse the same
        # bound socket. A timeout without evidence of that path is insufficient.
        with run.Proxy(port, "dtls-reconnect") as first, run.Proxy(port, "dtls-reconnect") as second:
            accepted = None
            for name, operation in STEPS.items():
                relay = second if name in SECOND else first
                index = len(relay.trace)
                entry = row["steps"][name] = dict(start_ns=time.monotonic_ns())
                try:
                    if operation:
                        entry["result"] = await application(client, exes, relay.number, operation)
                    else:
                        entry["result"] = await asyncio.to_thread(probe, relay, accepted, name == "duplicate")
                except Exception as exc:
                    entry["result"] = dict(event="error", error=type(exc).__name__)
                await asyncio.sleep(0.03)
                trace = entry["trace"] = relay.trace[index:]
                entry["end_ns"] = time.monotonic_ns()
                if name == "accepted" and trace:
                    accepted = bytes.fromhex(trace[0]["hex"])
        row["packets"] = [len(first.trace), len(second.trace)]
    return row


SCHEMA = "oscore-replay-effects/1"
PACKAGES = {"aiocoap": "0.4.16", "cbor2": "5.8.0", "cryptography": "49.0.0",
            "filelock": "3.32.0", "cbor-diag": "1.2.0", "cffi": "2.1.0", "lakers-python": "0.6.2"}
PY_SOURCE = "bf920ac18e26fc0a4353feb695839db0fea2574f6434fc497916668fccc205bc"
POLICY = dict(
    case="S-OSCORE-INTEROP", profile="volatile-replay-effects", obligation="Conditional",
    rfc=["8613#section-7.4", "8613#section-8.2", "8613#section-8.4", "7252#section-4.5"],
    requirement="Reusing an already accepted Partial IV must not repeat a protected POST effect.",
    applicability="All six directed Coaptic, libcoap and aiocoap pairs. IPv4 UDP loopback, "
                  "one volatile server per direction, fresh clients and one serial request at a time.",
    procedure="GET /counter. POST and read. Repeat the exact CON on its original server-facing socket "
              "and read. Repeat the ciphertext with new outer MID, token and source and read. "
              "POST with fresh sequence and read. Both repeats and their following authenticated "
              "reads share a relay path. Observe each repeat for at least 500 ms. 5 s per application request.",
    seed="Public RFC 8613 C.1, empty client ID, server ID 01, AES-CCM-16-64-128. "
         "PIVs 0 (1 for Echo), 2, 3, duplicate 2, 4, replay 2, 5, 6, 7. Native tokens and MIDs captured.",
    expected="Authenticated counter 0,1,1,1,2. Duplicate may return a cached response. "
             "Changed envelope must be silent or receive a correlated 4.01. Two fresh 2.04 responses.",
    oracle="replay_effects.grade, process_audit.exchange_shape and authenticated public-vector decode",
    limits="One in-window replay per pair, no persistence, exhaustion, performance or proof of delivery "
           "for a silent UDP probe. The decoder shares aiocoap crypto where aiocoap participates.",
    toolchains={**native.POLICY["toolchains"], "aiocoap": "0.4.16 OscoreSiteWrapper and "
                "simplesocketserver or native oscore/simple6 client, volatile 64-entry replay window."},
)


def route(step, server_port, previous):
    start, end, trace = step["start_ns"], step["end_ns"], step["trace"]
    require(type(start) is type(end) is int and previous < start < end and 1 <= len(trace) <= 6,
            "missing or unordered exchange")
    client = native.endpoint(trace[0]["source"])
    server = ("127.0.0.1", server_port)
    back = native.endpoint(trace[0]["relay"])
    require(len({client, server, back}) == 3, "aliased sockets")
    front = None
    last = start
    for p in trace:
        require(type(p["time_ns"]) is int and last < p["time_ns"] < end, "out-of-order datagram")
        last = p["time_ns"]
        raw = bytes.fromhex(p["hex"])
        require(4 <= len(raw) <= 1472 and raw[0] >> 6 == 1 and (raw[0] & 15) <= 8
                and raw.hex() == p["hex"] == p["forwarded_hex"] and p["action"] == "forward",
                "malformed or altered datagram")
        if raw[1] == 0:
            require(len(raw) == 4 and raw[0] == 0x60, "malformed Empty ACK")
        else:
            require(raw[0] & 15, "missing correlation token")
        path = tuple(native.endpoint(p[key]) for key in ("source", "destination", "relay"))
        if p["direction"] == "response":
            front = front or path[2]
            require(path == (server, client, front) and front not in (client, server, back), "return path")
        else:
            require(p["direction"] == "request" and path == (client, server, back), "request path")
    return front, back


def verify_receipt(event, client, server, trace, code, body, challenge):
    if client == "aiocoap":
        process_audit.verify_python_event(event, trace, server, code, body)
        return
    process_audit.check_event(event)
    clock = "std::time::Duration" if client == "coaptic" else "QueryPerformanceCounter"
    require(event["exit_code"] == 0 and event["code"] == code and event["payload_hex"] == body.hex()
            and event["clock"]["name"] == clock and 0 < event["elapsed_ns"] <= 5_000_000_000
            and event["host_total_ns"] <= 9_000_000_000
            and event["elapsed_us"] == event["elapsed_ns"] / 1000
            and event["host_total_us"] == event["host_total_ns"] / 1000, "process receipt")
    if client == "coaptic":
        require(type(event["echo_retries"]) is int and event["echo_retries"] == int(challenge),
                "unexpected Echo retry")


def verify_application(step, client, server, operation):
    sequence, method, code, body = operation
    trace = step["trace"]
    challenge = server == "libcoap" and sequence == 0
    # The existing state verifier uses index 0 for the initial Echo challenge,
    # index 1 for a normal request and index 2 for a wrong-key control.
    process_audit.exchange_shape(trace, server, 0 if challenge else 1, step["start_ns"])
    packets = [bytes.fromhex(p["hex"]) for p in trace if bytes.fromhex(p["hex"])[1]]
    echo = None
    for index in range(1 + int(challenge)):
        request, reply = packets[2 * index:2 * index + 2]
        outer, answer = incoming(request), incoming(reply)
        require(outer.opt.oscore == bytes([9, sequence + index])
                and outer.token == answer.token, "request PIV or response token")
        plain, _ = request_plain(request)
        process_audit.fixture_options(plain, client, False, echo is not None)
        require((int(plain.code), plain.opt.uri_path, plain.payload, plain.opt.echo)
                == (method, ("counter",), b"", echo), "wrong authenticated method, path or Echo")
        result = response_plain(reply, request)
        if challenge and not index:
            echo = result.opt.echo
            require(int(result.code) == 129 and not result.payload and echo and len(echo) == 8
                    and [int(o.number) for o in result.opt.option_list()] == [252], "Echo challenge")
        else:
            require((int(result.code), result.payload) == (code, body)
                    and not list(result.opt.option_list()), "wrong authenticated application effect")
    event = step["result"]
    verify_receipt(event, client, server, trace, code, body, challenge)
    span = max(p["time_ns"] for p in trace if p["direction"] == "response") - trace[0]["time_ns"]
    require(span <= event["elapsed_ns"] <= event.get("host_total_ns",event["elapsed_ns"])
            <= step["end_ns"] - step["start_ns"], "inconsistent elapsed time")
    return request, reply


def verify_repeat(step, accepted, duplicate):
    request, reply = accepted
    expected = request if duplicate else run.replay_envelope(request)
    trace, result = step["trace"], step["result"]
    require(len(trace) in (1, 2) and trace[0]["direction"] == "request"
            and trace[0]["hex"] == expected.hex(), "wrong repeated ciphertext or envelope")
    start, end = result["start_ns"], result["end_ns"]
    require(type(result["sent"]) is int and result["sent"] == len(expected)
            and type(start) is type(end) is int and step["start_ns"] <= start < trace[0]["time_ns"]
            and trace[-1]["time_ns"] < end <= step["end_ns"] and WINDOW <= end - start <= 2_000_000_000
            and result["received"] == [p["hex"] for p in trace[1:]], "unproven repeat observation window")
    if len(trace) == 1:
        require(end - trace[0]["time_ns"] >= WINDOW, "incomplete silent observation")
        return "silent"
    require(trace[1]["direction"] == "response", "missing probe response")
    raw = bytes.fromhex(trace[1]["hex"])
    if duplicate and raw == reply:
        # The original response was authenticated by verify_application.
        return "identical protected response"
    outer, answer = incoming(expected), incoming(raw)
    suffix = b"\xff"+answer.payload if answer.payload else b""
    require(raw[4:] == answer.token + answer.opt.encode() + suffix, "noncanonical refusal")
    require(int(answer.mtype) == 2 and int(answer.code) == 129
            and answer.token == outer.token and answer.mid == outer.mid
            and answer.opt.oscore is None and answer.opt.encode() in (b"", b"\xd0\x01"),
            "unexpected response to repeated PIV")
    return "4.01"


def grade(direction, row):
    client, server = direction.split("->")
    ready = row["server"]
    stack = {"coaptic": "coaptic OSCORE", "libcoap": "libcoap 4.3.5b", "aiocoap": "aiocoap 0.4.16"}
    extra = {"libcoap_patch_sha256": "none"} if server == "libcoap" else {}
    port = process_audit.socket_port(("127.0.0.1", ready["port"]))
    require(ready == dict(event="ready", schema=run.SCHEMA, peer=server, port=port, transport="oscore",
                          stack=stack[server], **extra), "wrong server")
    if server == "aiocoap":
        require(type(row["handler_calls"]) is int and row["handler_calls"] == 2, "handler effects")
    else:
        require(row["alive"] is True, "server exited")
    require(set(row["steps"]) == set(STEPS), "missing or extra step")
    paths = {}
    mids, clients = set(), set()
    previous = 0
    probes, counters, counts = {}, [], [0, 0]
    accepted = None
    for key, operation in STEPS.items():
        step = row["steps"][key]
        front, back = route(step, port, previous)
        previous = step["end_ns"]
        lane = int(key in SECOND)
        counts[lane] += len(step["trace"])
        clients.add(native.endpoint(step["trace"][0]["source"]))
        if key != "duplicate":
            for p in step["trace"]:
                if p["direction"]=="request" and p["hex"][2:4] != "00":
                    ident = (lane,p["hex"][4:8])
                    require(ident not in mids, "reused request MID on relay")
                    mids.add(ident)
        require(paths.setdefault((lane, "back"), back) == back, "upstream changed")
        if front:
            require(paths.setdefault((lane, "front"), front) == front, "downstream changed")
        if operation:
            pair = verify_application(step, client, server, operation)
            if key == "accepted":
                accepted = pair
            if operation[1] == 1:
                counters.append(int(bytes.fromhex(step["result"]["payload_hex"])))
        else:
            probes[key] = verify_repeat(step, accepted, key == "duplicate")
    require(clients.isdisjoint(paths.values()), "client aliases another relay")
    require(len(set(paths.values())) == 4 and counts == row["packets"], "aliased relays or late packets")
    return dict(status="PASS", counters=counters, packets=sum(counts), **probes)


def sources():
    files = native.sources()
    for module in (process_audit, sys.modules["oscore_qblock1"], sys.modules[__name__]):
        path = Path(module.__file__).resolve()
        files[path.relative_to(native.ROOT).as_posix()] = sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
    return files


def identity(stage, diagnostic):
    exes, info = native.identity(stage, diagnostic)
    files = sources()
    if not diagnostic:
        for name in files.keys() - info["sources"].keys():
            raw = subprocess.check_output(["git", "show", f"{info['suite']}:{name}"], cwd=native.ROOT)
            require(sha256(raw.replace(b"\r\n", b"\n")).hexdigest() == files[name], "uncommitted source")
    versions = {name: metadata.version(name) for name in PACKAGES}
    root = Path(aiocoap.__file__).parent
    hashes = {p.relative_to(root).as_posix(): sha256(p.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
              for p in sorted(root.rglob("*.py"))}
    package = sha256(json.dumps(hashes, sort_keys=True).encode()).hexdigest()
    require(package == PY_SOURCE and versions == PACKAGES, "different Python environment")
    info.update(sources=files, packages=versions, aiocoap_sha256=package)
    return exes, info


async def collect(stage, diagnostic=False):
    exes, info = identity(stage, diagnostic)
    data = dict(**info, schema=SCHEMA, policy=POLICY, rows={}, python=sys.version,
                python_sha256=b.digest(Path(sys.executable)), os=platform.platform(), target=platform.machine())
    for direction in DIRECTIONS:
        data["rows"][direction] = await capture(direction, exes)
        print(direction, "observed", flush=True)
    require(identity(stage, diagnostic) == (exes, info), "changed binaries or source")
    data["finished"] = datetime.now(timezone.utc).isoformat()
    return data


def outcomes(rows):
    require(set(rows) == set(DIRECTIONS), "missing or extra direction")
    results = {}
    previous = 0
    for direction in DIRECTIONS:
        row = rows[direction]
        require(row["steps"]["baseline"]["start_ns"] > previous, "overlapping or reused transcripts")
        previous = row["steps"]["final"]["end_ns"]
        try:
            results[direction] = grade(direction, row)
        except (ValueError, RuntimeError, AssertionError) as error:
            results[direction] = dict(status="FAIL", reason=str(error))
    return dict(details=results, grades={direction: value["status"] for direction, value in results.items()})


def verify(data, suite=None, diagnostic=False):
    expected = sources()
    if data["suite"] == "0fe1cbbfafa58ee8bbfd5f041e0555f7cb767128":
        expected["cross-library/benchmark/replay_effects.py"] = (
            "8d11a0d6d469bfd6bece381ea78bfe174b04c240f4ceeaffe9cae11e6f3a9e27")
    require(data["schema"] == SCHEMA and data["policy"] == POLICY and data["sources"] == expected
            and data["diagnostic"] is diagnostic and data["core"] == native.CORE and data["build"] == native.BUILD
            and data["lock"] == native.LOCK and data["hashes"] == native.HASHES
            and data["aiocoap_sha256"] == PY_SOURCE and data["packages"] == PACKAGES
            and re.fullmatch("[0-9a-f]{40}", data["suite"]) and (suite is None or data["suite"] == suite),
            "unexpected replay inputs")
    require(all(type(data[key]) is str and data[key].strip() for key in ("os", "python", "target"))
            and re.fullmatch("[0-9a-f]{64}", data["python_sha256"])
            and datetime.fromisoformat(data["finished"]).tzinfo is not None, "missing runtime")
    replay = outcomes(data["rows"])
    require(json.dumps(replay, sort_keys=True) == json.dumps({k: data[k] for k in replay}, sort_keys=True),
            "changed replay outcomes")
    return replay["grades"]


def load_pinned(path, digest, suite):
    raw = path.read_bytes()
    require(sha256(raw).hexdigest() == digest, "changed replay record")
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
        data = asyncio.run(collect(args.capture, args.diagnostic))
        with observed.open("x", encoding="utf8", newline="\n") as out:
            json.dump(data, out, indent=2, allow_nan=False)
        data.update(outcomes(data["rows"]))
        verify(data, diagnostic=args.diagnostic)
        with args.record.open("x", encoding="utf8", newline="\n") as out:
            json.dump(data, out, indent=2, allow_nan=False)
            out.write("\n")
    grades = verify(json.loads(args.record.read_bytes()), diagnostic=args.diagnostic)
    print(grades)
    if "FAIL" in grades.values():
        raise SystemExit(1)
