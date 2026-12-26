"""Deterministic server checks for whole FETCH and Q-Block2 repair on loopback."""
import argparse
from contextlib import ExitStack
from dataclasses import dataclass
from hashlib import sha256
import itertools
import json
from pathlib import Path
import queue
import select
import subprocess
import sys
import threading
import time

import psutil

import q1_cancel as harness
from q1_cancel import require, wire

HERE = Path(__file__).resolve().parent
FIXTURE = HERE.parent / "peers/coaptic-udp/examples/q2-fetch.rs"
PROFILE = "unprotected-app-fetch-q2/2"
REPAIR_PROFILE = "unprotected-app-fetch-q2-repairs/1"
CASES = ("timeout", "continue", "repair", "repeat", "payload", "etag", "format",
         "repair-reject", "past-end", "capacity", "other-port",
         "no-etag-repair", "no-etag-end")
MODES = ("immediate", "deferred")
NEVER = (1 << 64) - 1
BODY = bytes(i % 251 for i in range(11264))
WAIT = 2625
LIFETIME = 12000


@dataclass(frozen=True)
class Repair:
    numbers: tuple
    # Empty means one 4.00 and no partial response in this service profile.
    expected: tuple = ()
    first_more: bool = False


REPAIRS = {
    "first": Repair((0,), (0,)),
    "last-in-set": Repair((9,), (9,)),
    "first-pair": Repair((0, 3), (0, 3)),
    "last": Repair((21,), (21,)),
    "mixed-first": Repair((0, 22)),
    "mixed-next": Repair((3, 12, 22)),
    "past-continue": Repair((30,), first_more=True),
    "overlap": Repair((3, 5), tuple(range(3, 10)), first_more=True),
    "duplicate": Repair((3, 3)),
    "descending": Repair((5, 3)),
}
REPAIR_CASES = tuple(f"{name}/{tag}" for name in REPAIRS for tag in ("with", "without"))


def roster(profile=PROFILE):
    require(profile in (PROFILE, REPAIR_PROFILE), "unknown campaign")
    cases = REPAIR_CASES if profile == REPAIR_PROFILE else CASES
    rows = list(itertools.product(cases, MODES, (False, True)))
    return [[case, mode, con, rep] for rep, order in enumerate((rows, rows[::-1]))
            for case, mode, con in order]


def selector(length):
    # Total encoded length, including the CBOR byte-string header.
    if length == 10:
        return b"\x49" + bytes(range(9))
    require(259 <= length <= 1100, "unsupported selector length")
    return b"\x59" + (length - 3).to_bytes(2, "big") + bytes(i % 251 for i in range(length - 3))


def block_option(number, more):
    block = 16 * number + 8 * more + 5
    return 31, block.to_bytes(1 + (block >= 256), "big")


def fetch(con, mid, token, data, number=0, more=True, change=None, *, validator=True, rest=()):
    tag = b"Filter" if change == "etag" else b"filter"
    fmt = b"*" if change == "format" else b"<"
    if change == "payload":
        data = data[:-1] + bytes([data[-1] ^ 1])
    opts = [(4, tag)] if validator else []
    opts += [(11, b"series"), (12, fmt), block_option(number, more)]
    opts.extend(block_option(n, False) for n in rest)
    return wire.coap_message(5, mid, token, opts, data, non=not con)


@dataclass(frozen=True)
class Step:
    at: int
    due: int
    request: bytes = b""
    blocks: tuple = ()
    token: bytes = b"orig"
    error: int = 0
    action: str = "poll"
    dispatch: bool = False
    pending: bool = False
    occupied: bool = True
    channel: int = 0


def schedule(case, mode, con, rep):
    require((case in CASES or case in REPAIR_CASES) and mode in MODES, "unknown FETCH profile")
    deferred = mode == "deferred"
    start = 10 + 317 * rep
    # A CON duplicate record survives the response and its TX body.
    idle = (start - (10 if case == "capacity" else 0)) + 247000 if con else NEVER
    size = (491 if deferred else 1001) if case == "capacity" else 10
    data = selector(size)
    if case == "capacity":
        over = fetch(con, 100, b"full", selector(size + 1))
        # No deferred handle means the fixture itself rejects this request.
        yield Step(start - 10, idle, over, error=128 if deferred else 163,
                   dispatch=True, occupied=False)
    validator = not (case.startswith("no-etag-") or case.endswith("/without"))
    first = fetch(con, 101, b"orig", data, validator=validator)
    expiry = start + LIFETIME if deferred else idle
    due = start + int(deferred) + WAIT
    if deferred:
        yield Step(start, expiry, first, dispatch=True, pending=True, occupied=False)
        yield Step(start + 1, due, blocks=tuple(range(10)), action="complete")
    else:
        yield Step(start, due, first, tuple(range(10)), dispatch=True)

    if case in REPAIR_CASES:
        repair = REPAIRS[case.split("/")[0]]
        now = start + 40
        token = b"zero"
        request = fetch(con, 118, token, data, repair.numbers[0], repair.first_more,
                        validator=validator, rest=repair.numbers[1:])
        if repair.expected:
            due = now + WAIT
            yield Step(now, due, request, repair.expected, token)
        else:
            yield Step(now, due, request, error=128)
    if case == "other-port":
        other = fetch(con, 102, b"orig", data, 10)
        yield Step(start + 10, due, other, error=128 if deferred else 163,
                   channel=1, dispatch=True)
    if case in ("repair", "repeat", "repair-reject", "no-etag-repair"):
        for i, delta in enumerate((40, 2490, 4990) if case == "repeat" else (40,)):
            now = start + delta
            token = f"fix{i+3}".encode()
            request = fetch(con, 103 + i, token, data, 3 + i, False, validator=validator)
            due = now + WAIT
            yield Step(now, due, request, (3 + i,), token)
    if case == "continue":
        now = start + 90
        yield Step(now, now + WAIT, fetch(con, 106, b"next", data, 10), tuple(range(10, 20)))
        due = now + WAIT
    for pos, nums in enumerate((tuple(range(10, 20)), (20, 21))):
        if pos == 0 and case == "continue":
            continue
        if case in ("payload", "etag", "format", "repair-reject", "past-end", "no-etag-end", "capacity"):
            change = "payload" if case in ("repair-reject", "capacity") else case
            gap = case in ("past-end", "no-etag-end")
            request = fetch(con, 107 + pos, b"gap2" if gap else b"orig", data,
                            22 if gap else 3, False, change, validator=validator)
            yield Step(due - 1, due, request, error=128)
        else:
            yield Step(due - 1, due)
        yield Step(due, expiry if pos else due + WAIT, blocks=nums,
                   occupied=deferred or not pos)
        due += WAIT
    if deferred:
        yield Step(expiry - 1, expiry)
        yield Step(expiry, idle, occupied=False)
    yield Step(expiry + 1 if deferred else due - WAIT + 1, idle, occupied=False)


def expected_block(number):
    # Encode the fixed response independently of the request builder and decoder.
    value = 16 * number + 8 * (number < 21) + 5
    width = 1 if number < 16 else 2
    return (b"\x48snapshot\x81\x2a\xd2\x03\x2c\x00" + bytes([0x30 + width])
            + value.to_bytes(width, "big") + b"\xff" + BODY[512 * number:512 * (number + 1)])


def score(spec, row):
    """A harness discrepancy is invalid evidence. A service mismatch is a recorded failure."""
    con = spec[2]
    require(harness.encode(row["spec"]) == harness.encode(spec), "trial identity")
    ports = row["ports"]
    owner = row["owner"]
    require(len(ports) == 2 and len(owner) == 3 and owner == row["after"]
            and all(type(n) is int and n > 0 for n in ports + owner)
            and len(set(ports + [owner[2]])) == 3 and max(*ports, owner[2]) <= 65535,
            "process or port identity")
    calls = 0
    seen = set()
    errors = []
    for wanted, event in zip(schedule(*spec), row["steps"], strict=True):
        action, tick, request = wanted.action, wanted.at, wanted.request
        port = ports[wanted.channel]
        require(harness.encode(event["cmd"]) == harness.encode(
            [action, tick, wanted.channel, request.hex()]), "changed stimulus")
        lines = event["lines"]
        rx = [f"RX {port} {request.hex()}"] if request else []
        require([s for s in lines if s.startswith("RX ")] == rx, "request delivery")
        require(lines[:len(rx)] == rx, "output before receipt")
        require(lines and lines[-1].startswith("STATE "), "missing state")
        tx = [f"TX {to} {raw}" for to, raw in event["out"]]
        require([s for s in lines if s.startswith("TX ")] == tx, "asymmetric delivery")
        reads = [s for s in lines if s.startswith("READ ")]
        failures = [s for s in lines if s in ("NO_HANDLE", "POLL_ERROR", "COMPLETE_ERROR")]
        require(len(lines) == 1 + len(rx) + len(tx) + len(reads) + len(failures),
                "unknown fixture output")
        problems = set(failures)
        expected = ([f"READ {calls+1} {wire.coap_payload(request).hex()}"]
                    if wanted.dispatch else [])
        if reads != expected:
            problems.add("handler")
        calls += len(reads)
        state = (f"STATE {calls} {int(wanted.occupied)} {wanted.due} "
                 f"{str(wanted.pending).lower()}")
        if lines[-1] != state:
            problems.add("state")
        packets = []
        for to, raw in event["out"]:
            packet = bytes.fromhex(raw)
            require(len(packet) >= 4 and raw == packet.hex(), "corrupt datagram record")
            if to != port:
                problems.add("recipient")
            if packet[0] >> 4 == 5:
                key = to, packet[2:4]
                if key in seen:
                    problems.add("repeated MID")
                seen.add(key)
            packets.append(packet)
        if wanted.error:
            if len(packets) != 1:
                problems.add("refusal count")
            for p in packets:
                allowed = (b"", b"\xd1\x01\x01") if wanted.error == 163 else (b"",)
                if (p[0] != (0x64 if con else 0x54) or p[1] != wanted.error
                        or p[4:8] != request[4:8] or (con and p[2:4] != request[2:4])
                        or p[8:] not in allowed):
                    problems.add("refusal")
        else:
            if con and request:
                ack = b"\x60\x00" + request[2:4]
                if ack in packets:
                    packets.remove(ack)
                else:
                    problems.add("missing ACK")
            if len(packets) != len(wanted.blocks):
                problems.add("block count")
            for p, number in zip(packets, wanted.blocks):
                if (p[:2] != b"\x54\x45" or p[4:8] != wanted.token
                        or p[8:] != expected_block(number)):
                    problems.add("block bytes or token")
        if problems:
            errors.append([tick, sorted(problems)])
    return errors


def acquire(image, digest, spec):
    require(harness.digest(image) == digest, "image changed")
    with ExitStack() as resources:
        sockets = [resources.enter_context(harness.bind()) for _ in range(2)]
        row = dict(spec=spec, ports=[s.getsockname()[1] for s in sockets], steps=[])
        proc = resources.enter_context(subprocess.Popen(
            [str(image), spec[1]], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True, encoding="ascii"))
        lines = queue.Queue(maxsize=128)
        thread = threading.Thread(target=harness.reader, args=(proc.stdout, lines), daemon=True)
        thread.start()
        try:
            label, port = lines.get(timeout=5).split()
            require(label == "READY", "startup")
            address = (harness.HOST, int(port))
            row["owner"] = harness.owner(proc.pid, image, address[1])
            for step in schedule(*spec):
                cmd = f"{step.action} {step.at}"
                event = dict(cmd=[step.action, step.at, step.channel, step.request.hex()],
                             lines=[], out=[])
                row["steps"].append(event)
                if step.request:
                    n = sockets[step.channel].sendto(step.request, address)
                    require(n == len(step.request), "short send")
                proc.stdin.write(cmd + "\n")
                proc.stdin.flush()
                for _ in range(55):
                    line = lines.get(timeout=3)
                    if line == "DONE " + cmd:
                        break
                    event["lines"].append(line)
                else:
                    raise ValueError("fixture line budget")
                expected = sum(line.startswith("TX ") for line in event["lines"])
                while len(event["out"]) < expected:
                    ready = select.select(sockets, [], [], 1)[0]
                    require(ready, "missing external delivery")
                    for sock in ready:
                        frame, sender = sock.recvfrom(1473)
                        require(sender == address and len(frame) <= 1472, "datagram origin or size")
                        event["out"].append([sock.getsockname()[1], frame.hex()])
                require(not select.select(sockets, [], [], 0)[0], "extra datagram")
            row["after"] = harness.owner(proc.pid, image, address[1])
            proc.stdin.write("quit\n")
            proc.stdin.flush()
            proc.wait(timeout=3)
            thread.join(timeout=1)
            require(not thread.is_alive() and lines.empty() and not proc.stderr.read()
                    and proc.returncode == 0 and not select.select(sockets, [], [], .02)[0],
                    "unclean terminal state")
            require(harness.digest(image) == digest, "image changed during trial")
            return row
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=3)
            thread.join(timeout=1)


def plan(image, receipt, profile=PROFILE):
    helpers = [Path(module.__file__) for module in (harness, harness.q, wire)]
    return dict(profile=profile, image=harness.digest(image), build=harness.digest(receipt),
                sources={p.name: harness.source_digest(p) for p in [Path(__file__), FIXTURE, *helpers]},
                roster=roster(profile))


def save(path, data):
    raw = harness.encode(data)
    with path.open("xb") as stream:
        stream.write(raw)
    return sha256(raw).hexdigest()


def load(path, digest):
    raw = path.read_bytes()
    require(sha256(raw).hexdigest() == digest, "unverified " + path.name)
    data = json.loads(raw)
    require(harness.encode(data) == raw, "noncanonical " + path.name)
    return data


def capture(folder, image, receipt, profile=PROFILE):
    require(not folder.resolve().is_relative_to(harness.ROOT), "use private storage outside suite")
    require(receipt.stat().st_size > 0 and not receipt.samefile(image), "separate build receipt")
    frozen = plan(image, receipt, profile)
    folder.mkdir()
    start = time.monotonic()
    manifest = dict(plan=save(folder / "plan.json", frozen), trials=[])
    for i, spec in enumerate(frozen["roster"]):
        row = dict(image=frozen["image"], **acquire(image, frozen["image"], spec))
        manifest["trials"].append(save(folder / f"{i:03}.json", row))
        require(time.monotonic() - start < 480, "campaign time budget")
    require(plan(image, receipt, profile) == frozen, "changed inputs")
    return save(folder / "manifest.json", manifest)


def verify(folder, image, receipt, seal, profile=PROFILE):
    manifest = load(folder / "manifest.json", seal)
    frozen = load(folder / "plan.json", manifest["plan"])
    require(harness.encode(frozen) == harness.encode(plan(image, receipt, profile)),
            "different schedule, image, receipt or driver")
    expected = {"manifest.json", "plan.json"} | {f"{i:03}.json" for i in range(len(frozen["roster"]))}
    require({p.name for p in folder.iterdir()} == expected, "unexpected evidence inventory")
    seen = set()
    results = []
    for i, (spec, digest) in enumerate(zip(frozen["roster"], manifest["trials"], strict=True)):
        row = load(folder / f"{i:03}.json", digest)
        require(row["image"] == frozen["image"], "sample from different image")
        errors = score(spec, row)
        identity = tuple(row["owner"][:2])
        require(identity not in seen, "copied process")
        seen.add(identity)
        results.append(dict(index=i, spec=spec, errors=errors, sample=digest,
                            verdict="FAIL" if errors else "PASS"))
    return dict(profile=profile, seal=seal, results=results)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("capture", "verify"))
    parser.add_argument("directory", type=Path)
    parser.add_argument("--image", required=True, type=Path)
    parser.add_argument("--receipt", required=True, type=Path)
    parser.add_argument("--seal")
    parser.add_argument("--repairs", action="store_true",
                        help="run the separate repair-list profile instead of the base cases")
    args = parser.parse_args()
    profile = REPAIR_PROFILE if args.repairs else PROFILE
    image = args.image.resolve(strict=True)
    if args.action == "capture":
        if args.seal is not None:
            parser.error("use --seal only for verify")
        print(capture(args.directory, image, args.receipt, profile))
        return 0
    if not args.seal:
        parser.error("verify requires an independently retained --seal")
    record = verify(args.directory, image, args.receipt, args.seal, profile)
    print(json.dumps(record, indent=2))
    return int(any(row["errors"] for row in record["results"]))


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ValueError, OSError, subprocess.SubprocessError, queue.Empty, KeyError, TypeError,
            IndexError, psutil.Error) as exc:
        print(f"incomplete FETCH evidence ({type(exc).__name__}): {exc}", file=sys.stderr)
        raise SystemExit(2) from exc
