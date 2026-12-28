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
STEP_LINES = 55  # Includes the terminal DONE line.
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

INTERRUPT_PROFILE = "unprotected-app-fetch-q2-interrupt/1"
RETRY_PROFILE = "unprotected-app-fetch-q2-retry/1"
# Each key names the repair request, accepted content count and validator.
INTERRUPTS = {
    f"{style}/{cut}/{tag}": (style, cut)
    for cut, style, tag in itertools.product((3, 9, 13, 19), ("list", "tail", "sparse"),
                                             ("without", "with"))
    if style != "sparse" or cut % 10 != 9
}
RETRIES = {
    f"{style}/{cut}/{tag}": (style, cut)
    for cut, style, tag in itertools.product((3, 9), ("only", "after", "before"),
                                             ("without", "with"))
}
RECOVERY = {**INTERRUPTS, **RETRIES}

OWNERSHIP_PROFILE = "unprotected-app-q2-read-ownership/1"
OWNERSHIP = {
    f"{method}/{rival}/{cut}": (method, rival, cut)
    for method, rival, cut in itertools.product(("GET", "FETCH"),
                                               ("repair", "continue-con", "continue-non"), (3, 9))
}


def roster(profile=PROFILE):
    if profile == OWNERSHIP_PROFILE:
        rows = [(case, "deferred", con) for method in ("GET", "FETCH") for con in (True, False)
                for case, value in OWNERSHIP.items() if value[0] == method]
    elif profile == INTERRUPT_PROFILE:
        rows = [(case, mode, False) for mode in MODES for case in INTERRUPTS]
    elif profile == RETRY_PROFILE:
        rows = [(case, "deferred", False) for case in RETRIES]
    else:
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
    due: int | None
    request: bytes = b""
    blocks: tuple = ()
    token: bytes = b"orig"
    error: int = 0
    action: str = "poll"
    dispatch: bool = False
    pending: bool = False
    occupied: bool = True
    channel: int = 0
    interrupted: int | None = None
    completion_refused: bool = False


def recovery_steps(case, mode, start):
    """Interrupt one local content send, then drive repair or explicit completion retry."""
    style, cut = RECOVERY[case]
    deferred = mode == "deferred"
    retry = case in RETRIES
    require(not retry or deferred, "retry needs a deferred handle")

    def request(mid, token, numbers, more=False):
        return fetch(False, mid, token, selector(10), numbers[0], more,
                     validator=case.endswith("/with"), rest=numbers[1:])

    first = request(101, b"orig", (0,), True)
    hit = start + int(deferred)
    if deferred:
        yield Step(start, start + LIFETIME, first, dispatch=True, pending=True, occupied=False)
    # The service contract does not prescribe timeout selection after a local I/O error.
    yield Step(hit, hit + WAIT if cut >= 10 else None, b"" if deferred else first,
               tuple(range(min(cut, 10))), action="complete" if deferred else "poll",
               dispatch=not deferred, pending=retry, interrupted=cut if cut < 10 else None)
    if cut >= 10:
        hit += WAIT
        yield Step(hit - 1, hit)
        yield Step(hit, None, blocks=tuple(range(10, cut)), interrupted=cut)

    end = 10 if cut < 10 else 20
    missing = tuple(range(cut, end))
    if retry:
        if style == "before":
            yield Step(hit + 100, None, request(102, b"fixA", missing), missing, b"fixA",
                       pending=True)
        yield Step(hit + 200, None, blocks=tuple(range(10)), action="complete")
        if style != "only":
            yield Step(hit + 300, None, request(103, b"fixB", missing), missing, b"fixB")
    else:
        parts = (missing[::2], missing[1::2]) if style == "sparse" else (missing,)
        for i, part in enumerate(parts):
            token = (b"fixA", b"fixB")[i]
            data = request(102 + i, token, part[:1] if style == "tail" else part, style == "tail")
            yield Step(hit + 100 * (i + 1), None, data, part, token)
    # The original stream resumes with its own token, including after fresh-token repairs.
    resume = hit + (400 if retry else 300)
    if end == 10:
        yield Step(resume, None, request(104, b"nxtA", (10,), True), tuple(range(10, 20)))
    yield Step(resume + 100, None, request(105, b"nxtB", (20,), True), (20, 21), occupied=deferred)
    yield Step(resume + 101, None, occupied=deferred)
    yield Step(start + LIFETIME, NEVER, occupied=False)
    yield Step(start + LIFETIME + 1, NEVER, occupied=False)


def ownership_steps(case, con, start):
    """A paced repair owns the sends while the application retains its handle."""
    method, rival, cut = OWNERSHIP[case]
    competing_con = con if rival == "repair" else rival == "continue-con"
    idle = start + 247000 if con else start + 110 + 247000 if competing_con else NEVER
    expiry = start + LIFETIME

    def request(confirm, mid, token, numbers, more):
        if method == "FETCH":
            return fetch(confirm, mid, token, selector(10), numbers[0], more,
                         validator=False, rest=numbers[1:])
        options = [(11, b"series")] + [block_option(n, more) for n in numbers]
        return wire.coap_message(1, mid, token, options, non=not confirm)

    first = request(con, 701, b"orig", (0,), True)
    yield Step(start, expiry, first, dispatch=True, pending=True, occupied=False)
    yield Step(start+1, None, blocks=tuple(range(cut)), action="complete",
               pending=True, interrupted=cut)
    missing = (3, 11, 20)
    at = start + 100
    second, third = at + WAIT, at + 2*WAIT
    yield Step(at, second, request(con, 702, b"fix0", missing, False), (3,), b"fix0", pending=True)
    yield Step(at+1, second, action="complete", pending=True, completion_refused=True)
    selection = missing if rival == "repair" else (10,)
    busy = request(competing_con, 703, b"busy", selection, rival != "repair")
    yield Step(at+10, second, busy, error=163, pending=True)
    yield Step(second-1, second, pending=True)
    yield Step(second, third, blocks=(11,), token=b"fix0", pending=True)
    yield Step(second+1, third, action="complete", pending=True, completion_refused=True)
    yield Step(third-1, third, pending=True)
    yield Step(third, expiry, blocks=(20,), token=b"fix0", pending=True)

    # Retry the whole representation only after all requested repairs went out.
    retry = third + 2
    yield Step(retry, retry+WAIT, blocks=tuple(range(10)), action="complete")
    for pos, group in enumerate((tuple(range(10, 20)), (20, 21)), 1):
        due = retry + pos*WAIT
        yield Step(due-1, due)
        yield Step(due, due+WAIT if pos == 1 else expiry, blocks=group)
    yield Step(expiry-1, expiry)
    yield Step(expiry, idle, occupied=False)
    if con:
        # The body expires first. An exact duplicate still needs the empty ACK.
        yield Step(expiry, idle, first, occupied=False)
    fresh = request(con, 704, b"orig", (0,), True)
    yield Step(expiry+1, expiry+1+LIFETIME, fresh, dispatch=True, pending=True, occupied=False)
    yield Step(expiry+2, expiry+2+WAIT, blocks=tuple(range(10)), action="complete")


def schedule(case, mode, con, rep):
    if case in OWNERSHIP:
        require(mode == "deferred", "ownership needs a deferred handle")
        yield from ownership_steps(case, con, 6 + 229*rep)
        return
    if case in RECOVERY:
        require(mode in MODES and not con, "unknown interruption profile")
        yield from recovery_steps(case, mode, 10 + 317 * rep)
        return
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


def check_interruption(step, lines, port, failures):
    positions = [i for i, line in enumerate(lines) if line.startswith("INTERRUPTED ")]
    if step.interrupted is None:
        require(not positions, "unscheduled interruption")
        return
    require(len(positions) == 1, "missing or repeated interruption")
    index = positions[0]
    count = step.interrupted % 10
    require(sum(line.startswith("TX ") for line in lines[:index]) == count,
            "interruption at wrong send")
    _, _, raw = lines[index].split()
    packet = bytes.fromhex(raw)
    require(lines[index] == f"INTERRUPTED {port} {packet.hex()}"
            and packet[:2] == b"\x54\x45" and packet[4:8] == b"orig"
            and packet[8:] == expected_block(step.interrupted), "wrong interrupted packet")
    error = "COMPLETE_ERROR" if step.action == "complete" else "POLL_ERROR"
    require(lines[index + 1:-1] == [error] and failures == [error], "interruption receipt")


def fixture_args(spec):
    case, mode = spec[:2]
    if case in OWNERSHIP:
        return [mode, str(OWNERSHIP[case][2]), "retry"]
    if case not in RECOVERY:
        return [mode]
    return [mode, str(RECOVERY[case][1])] + (["retry"] if case in RETRIES else [])


def score(spec, row):
    """A harness discrepancy is invalid evidence. A service mismatch is a recorded failure."""
    require(harness.encode(row["spec"]) == harness.encode(spec), "trial identity")
    ports = row["ports"]
    harness.check_owner(row["owner"], row["after"], ports)
    calls = 0
    seen = set()
    errors = []
    for index, (wanted, event) in enumerate(zip(schedule(*spec), row["steps"], strict=True)):
        action, tick, request = wanted.action, wanted.at, wanted.request
        # The competing Continue can use a different message type from the original.
        con = bool(request) and request[0] >> 4 == 4
        port = ports[wanted.channel]
        require(harness.encode(event["cmd"]) == harness.encode(
            [action, tick, wanted.channel, request.hex()]), "changed stimulus")
        lines = event["lines"]
        require(type(lines) is list and len(lines) < STEP_LINES, "unrecordable step")
        rx = [f"RX {port} {request.hex()}"] if request else []
        require([s for s in lines if s.startswith("RX ")] == rx, "request delivery")
        require(lines[:len(rx)] == rx, "output before receipt")
        require(lines and lines[-1].startswith("STATE "), "missing state")
        require(type(event["out"]) is list, "unrecordable delivery")
        tx = [f"TX {to} {raw}" for to, raw in event["out"]]
        require([s for s in lines if s.startswith("TX ")] == tx, "asymmetric delivery")
        reads = [s for s in lines if s.startswith("READ ")]
        if wanted.dispatch and len(reads) == 1:
            # A separate empty ACK can precede dispatch. A response built by
            # this handler, including a capacity refusal, cannot.
            ack = f"TX {port} 6000{request[2:4].hex()}"
            prior = lines[len(rx):lines.index(reads[0])]
            require(not prior or (con and prior == [ack]), "handler must precede response")
        failures = [s for s in lines if s in ("NO_HANDLE", "POLL_ERROR", "COMPLETE_ERROR")]
        redispatch = [s for s in lines if s in ("REDISPATCH true", "REDISPATCH false")]
        check_interruption(wanted, lines, port, failures)
        markers = int(wanted.interrupted is not None) + len(redispatch)
        require(len(lines) == 1 + len(rx) + len(tx) + len(reads) + len(failures) + markers,
                "unknown fixture output")
        problems = set(failures) if wanted.interrupted is None else set()
        if wanted.completion_refused:
            if lines[:-1] == ["COMPLETE_ERROR"]:
                problems.discard("COMPLETE_ERROR")
            else:
                problems.add("busy completion")
        if redispatch:
            problems.add("handler")
        expected = ([f"READ {calls+1} {wire.coap_payload(request).hex()}"]
                    if wanted.dispatch else [])
        if reads != expected:
            problems.add("handler")
        calls += len(reads)
        due = wanted.due
        if due is None:
            fields = lines[-1].split()
            require(len(fields) == 5 and fields[3].isascii() and fields[3].isdecimal()
                    and len(fields[3]) <= 20 and int(fields[3]) <= NEVER, "invalid timeout")
            due = int(fields[3])
        state = (f"STATE {calls} {int(wanted.occupied)} {due} "
                 f"{str(wanted.pending).lower()}")
        if lines[-1] != state:
            problems.add("state")
        packets = []
        for to, raw in event["out"]:
            # The other bound socket can observe a misdelivery. No third
            # socket or noninteger port can come from this capture loop.
            require(type(to) is int and to in ports, "unrecordable destination")
            packet = bytes.fromhex(raw)
            require(4 <= len(packet) <= 1472 and raw == packet.hex(), "corrupt datagram record")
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
                    if spec[0] in OWNERSHIP and packets[0] != ack:
                        problems.add("late ACK")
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
            # An expiry poll and the duplicate CON can have the same timestamp.
            if spec[0] in OWNERSHIP:
                errors.append([tick, sorted(problems), index])
            else:
                errors.append([tick, sorted(problems)])
    return errors


def acquire(image, digest, spec):
    return acquire_steps(image, digest, spec, fixture_args(spec), schedule(*spec))


def acquire_steps(image, digest, spec, arguments, steps, *, expected_mode=()):
    """Collect a scheduled loopback exchange, checking the requested fixture mode."""
    require(harness.digest(image) == digest, "image changed")
    with ExitStack() as resources:
        sockets = [resources.enter_context(harness.bind()) for _ in range(2)]
        row = dict(spec=spec, ports=[s.getsockname()[1] for s in sockets], steps=[])
        proc = resources.enter_context(subprocess.Popen(
            [str(image), *arguments], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True, encoding="ascii"))
        lines = queue.Queue(maxsize=128)
        thread = threading.Thread(target=harness.reader, args=(proc.stdout, lines), daemon=True)
        thread.start()
        try:
            label, port, *mode = lines.get(timeout=5).split()
            require(label == "READY" and mode == list(expected_mode), "startup")
            if expected_mode:
                row["mode"] = mode
            address = (harness.HOST, int(port))
            row["owner"] = harness.owner(proc.pid, image, address[1])
            for step in steps:
                cmd = f"{step.action} {step.at}"
                event = dict(cmd=[step.action, step.at, step.channel, step.request.hex()],
                             lines=[], out=[])
                row["steps"].append(event)
                event["start"] = time.monotonic_ns()
                if step.request:
                    n = sockets[step.channel].sendto(step.request, address)
                    require(n == len(step.request), "short send")
                proc.stdin.write(cmd + "\n")
                proc.stdin.flush()
                for _ in range(STEP_LINES):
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
                event["end"] = time.monotonic_ns()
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


def capture(folder, image, receipt, profile=PROFILE, *, driver=None):
    driver = driver or sys.modules[__name__]
    require(not folder.resolve().is_relative_to(harness.ROOT), "use private storage outside suite")
    require(receipt.stat().st_size > 0 and not receipt.samefile(image), "separate build receipt")
    frozen = driver.plan(image, receipt, profile)
    folder.mkdir()
    start = time.monotonic()
    manifest = dict(plan=save(folder / "plan.json", frozen), trials=[])
    for i, spec in enumerate(frozen["roster"]):
        row = dict(image=frozen["image"], **driver.acquire(image, frozen["image"], spec))
        manifest["trials"].append(save(folder / f"{i:03}.json", row))
        require(time.monotonic() - start < 480, "campaign time budget")
    require(driver.plan(image, receipt, profile) == frozen, "changed inputs")
    return save(folder / "manifest.json", manifest)


def history(row, previous):
    """Check serial chronology and compare observations independent of socket assignments."""
    steps = row["steps"]
    require(steps, "missing step history")
    origin = steps[0]["start"]
    digest = sha256()
    for event in steps:
        start, end = event["start"], event["end"]
        require(type(start) is int and type(end) is int and previous <= start < end,
                "invalid step chronology")
        previous = end
        # RX and TX have already been matched against commands and socket observations.
        effects = []
        for line in event["lines"]:
            if line.startswith(("RX ", "TX ")):
                continue
            if line.startswith(("REFUSED ", "PENDING ", "INTERRUPTED ")):
                kind, port, raw = line.split()
                effects.append([kind, row["ports"].index(int(port)), raw])
            else:
                effects.append(line)
        out = [[row["ports"].index(port), raw] for port, raw in event["out"]]
        digest.update(harness.encode([start-origin, end-origin, event["cmd"], out, effects]))
    return digest.digest(), previous


def verify(folder, image, receipt, seal, profile=PROFILE, *, driver=None):
    driver = driver or sys.modules[__name__]
    manifest = load(folder / "manifest.json", seal)
    frozen = load(folder / "plan.json", manifest["plan"])
    require(harness.encode(frozen) == harness.encode(driver.plan(image, receipt, profile)),
            "different schedule, image, receipt or driver")
    expected = {"manifest.json", "plan.json"} | {f"{i:03}.json" for i in range(len(frozen["roster"]))}
    require({p.name for p in folder.iterdir()} == expected, "unexpected evidence inventory")
    seen = set()
    histories = set()
    previous = 0
    results = []
    for i, (spec, digest) in enumerate(zip(frozen["roster"], manifest["trials"], strict=True)):
        row = load(folder / f"{i:03}.json", digest)
        require(row["image"] == frozen["image"], "sample from different image")
        errors = driver.score(spec, row)
        identity = tuple(row["owner"][:2])
        require(identity not in seen, "copied process")
        seen.add(identity)
        key, previous = history(row, previous)
        require(key not in histories, "copied step history")
        histories.add(key)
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
    profiles = parser.add_mutually_exclusive_group()
    profiles.add_argument("--ownership", dest="profile", action="store_const", const=OWNERSHIP_PROFILE,
                          help="check deferred GET and FETCH during paced repairs and competing requests")
    profiles.add_argument("--repairs", dest="profile", action="store_const", const=REPAIR_PROFILE,
                          help="run the separate repair-list profile")
    profiles.add_argument("--interrupt", dest="profile", action="store_const", const=INTERRUPT_PROFILE,
                          help="interrupt one local send and repair the missing blocks")
    profiles.add_argument("--retry", dest="profile", action="store_const", const=RETRY_PROFILE,
                          help="retain and retry a failed deferred completion")
    args = parser.parse_args()
    profile = args.profile or PROFILE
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
