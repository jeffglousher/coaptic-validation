"""Ordinary NON Q-Block2 GET with a single receive body and an independent clock."""
import re

from qblock_verified import run as wire

PROFILE = "unprotected-app-q2-retention/1"
BOUNDARY = "unprotected-app-q2-retention-boundary/1"
FIRST, SECOND = b"q1tokens", b"newtoken"
TIMERS = (4002, 12002, 28002, 60002)


def schedule():
    cases = [["finish", age, at] for age in (1, 5, None, 180)
             for at in (502, 1003, 4004, 60004)]
    for age, limit in ((1, 1002), (5, 5002), (None, 60002)):
        cases.extend(["slot", age, limit+delta] for delta in (-3, -1, 0, 1))
    cases.extend([["slot", 1, 4002], ["slot", 180, 60002]])
    cases.extend([kind, 1, at] for kind in ("bound", "cancel")
                 for at in (1001, 1002, 1003, 4002))
    order = [[0, "retention", case] for case in cases]
    return order + order[::-1]


def boundaries():
    """Place an incoming datagram at each offset, independent of GET start."""
    order = []
    for age in (1, 4, 5, 12, 28, None):
        limit = limit_ms(age)
        for kind in ("finish", "slot"):
            # A rival block arrives two ticks after its request starts.
            lead = 2 if kind == "slot" else 0
            for arrival in (limit-1, limit, limit+1):
                order.append([0, "retention", [kind, age, arrival-lead]])
    return order + order[::-1]


def body(other):
    return bytes((i*7+(73 if other else 1)) % 251 for i in range(1529 if other else 2819))


def fragment(n, age, other=False):
    data = body(other)
    start = n*1024
    block = n*16 + (14 if start+1024 < len(data) else 6)
    opts = [(4, b"two" if other else b"one"), (12, b"*")]
    if age is not None:
        opts.append((14, bytes([age])))
    opts += [(28, len(data).to_bytes(2, "big")), (31, bytes([block]))]
    return wire.coap_message(69, (0x6000 if other else 0x5000)+n,
                             SECOND if other else FIRST, opts, data[start:start+1024], non=True)


def limit_ms(age):
    # Both initial blocks arrive at 2 ms. Later repair requests do not refresh them.
    return 2 + 1000*min(247, 60 if age is None else age)


def steps(case):
    kind, age, at = case
    yield ("bound" if kind == "bound" else "first"), 0, None
    for n in (0, 2):
        yield "poll", 2, fragment(n, age)
    for tick in sorted(set(TIMERS) | {limit_ms(age)}):
        if tick < at:
            yield "poll", tick, None
    if kind == "finish":
        yield "poll", at, fragment(1, age)
        yield "read", at, None
        return
    yield "poll", at, None
    if kind == "cancel":
        yield "cancel", at, None
    yield "other", at, None
    yield "poll", at+2, fragment(0, 60, True)
    yield "poll", at+3, fragment(1, 60, True)
    yield "check", at+3, None
    if kind == "slot":
        yield "cancel", at+4, None
    yield "read", at+4, None


def request(mid, other, repair):
    opts = [(11, b"data"), (15, b"right" if other else b"left"),
            (31, b"\x16" if repair else b"\x0e")]
    return wire.coap_message(1, mid, SECOND if other else FIRST, opts, non=True)


def completion(other, tick, age):
    data = body(other)
    value = "None" if age is None else f"Some({age})"
    return ["CODE Code(69)", "CALL "+(SECOND if other else FIRST).hex(),
            "PEER true Some(NonConfirmable)", f"MID Some({24576 if other else 20480})",
            f"META Some(42) {value}", "ETAG "+(b"two" if other else b"one").hex(),
            "PAYLOAD 1024 true true", f"AT Some({tick})",
            "DATA "+data[:128].hex(), "BODY "+data.hex()]


def judge(row, step):
    kind, age, at = row["case"]
    limit = limit_ms(age)
    faults = []
    marks = dict(limit_ms=limit, repairs=[], faults=faults)
    mids = set()
    cancelled = False
    rival = False

    def expect(ok, why):
        if not ok and why not in faults:
            faults.append(why)

    for action, tick, packet in steps(row["case"]):
        frames, effects = step(action, tick, packet)
        # Every observation needs a separate post-command storage and timer receipt.
        state = effects[-1] if effects else ""
        if state == "WRONG_PEER":
            expect(False, "wrong peer")
            effects = effects[:-1]
            state = effects[-1] if effects else ""
        match = re.fullmatch(r"SLOT ([01]) NEXT (None|Some\((\d+)\))", state)
        if not match:
            raise ValueError("missing retention receipt")
        held = match[1] == "1"
        wake = None if match[3] is None else int(match[3])
        lines = effects[:-1]
        start = action in ("first", "bound", "other")
        repair = action == "poll" and bool(frames)
        expect(len(frames) == int(start or repair), "datagram count")
        for frame in frames:
            mid = int.from_bytes(frame[2:4], "big")
            expect(mid not in mids, "reused message ID")
            mids.add(mid)
            expect(frame == request(mid, action == "other", repair), "request identity or selector")
        if repair:
            # A poll can also process a rival packet after a timer came due.
            repairs = marks["repairs"]
            previous = repairs[-1] if repairs else 2
            expect(len(repairs) < 4 and tick-previous >= 4000 * (2**len(repairs)), "repair timing")
            repairs.append(tick)
            expect(not cancelled and tick < limit, "repair after retirement")
        if action == "poll" and not rival:
            if tick >= limit:
                expect(not held, "partial body retained")
            elif kind != "finish" or tick < at:
                expect(held, "early release")
                expect(wake is not None and tick < wake <= limit, "expiry absent from timer")
            if kind == "finish" and tick == at and tick < limit:
                expect(held and wake is None, "completed body missing before collection")
            if tick == 2:
                marks["first_timer_ms"] = wake
                expect(wake == min(4002, limit), "initial timer")
        if action == "poll" and rival:
            full = kind == "slot" and at+2 < limit
            if tick == at+2:
                expect(held, "no active body after admission")
            else:
                expect(held == (not full or tick < limit), "occupancy before rival collection")
        if action == "other":
            rival = True
            marks["first_rival_block_ms"] = at+2
            expect(held == (tick < limit and not cancelled), "occupancy at launch")
        elif action in ("first", "bound"):
            expect(not held, "premature allocation")
        if action == "cancel":
            cancelled = True
            expect(not held, "cancellation did not release")
            expect(lines in (["CANCEL true"], ["CANCEL false"]), "cancellation receipt")
            if tick < limit:
                expect(lines == ["CANCEL true"], "active cancellation failed")
        elif action == "check":
            # Admission happens on arrival of the new response, not at GET launch.
            full = kind == "slot" and at+2 < limit
            expected = ["FAIL BlockTransfer(Saturated)"] if full else completion(True, at+2, 60)
            expect(lines == expected, "full-slot result" if full else "second delivery")
            expect(held == (full and tick < limit), "occupancy after rival collection")
            marks["rival"] = lines[0][:72] if lines else "absent"
        elif action == "read":
            if kind == "finish" and at < limit:
                expected = completion(False, 2, age)
            elif kind == "bound":
                expected = ["FAIL DeadlineExceeded"]
            elif (kind == "cancel" and at < limit) or (kind == "slot" and at+3 < limit):
                expected = ["FAIL Cancelled"]
            else:
                expected = ["FAIL TimedOut"]
            expect(lines == expected, "first call disposition")
            expect(not held and wake is None, "undrained state")
            marks["first"] = lines[0][:72] if lines else "absent"
        else:
            expect(not lines, "unexpected effect")
    return ("FAIL" if faults else "PASS"), marks
