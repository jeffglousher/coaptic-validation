"""Check NON Q-Block2 response progress and spacing between repair sets."""
import qblock_verified as q
from qblock_verified import run as wire

PROFILE = "unprotected-app-q2-repair-spacing/1"
BODY = bytes(n % 251 for n in range(373))
INITIAL = b"orig"
GAPS = {
    "first": [6, 9], "middle": [11, 19], "last": [20, 23],
    "edge": [9, 10], "edge2": [19, 20], "pair": [8, 10],
    "skip": [6, 23], "three": [6, 8, 11, 19, 21, 23],
}
OFFSETS = (1999, 2000, 2624, 2625, 2999, 3000)


LATE_PROFILE = "unprotected-app-q2-late-poll/1"


def late_schedule():
    cases = [[0, "q2spacing", case] for case in
             ("late-three-same", "late-three-fresh", "progress-late-same")]
    return cases + cases[::-1]


def late_offsets(first):
    # No polls during the stall. The interval for the last set starts at
    # actual delivery of the middle set, even after several missed timers.
    return (8000,) if first else (0, 1, *OFFSETS)


def schedule():
    cases = [[0, "q2spacing", f"{state}-{gap}-{kind}"]
             for state in ("live", "completed") for gap, nums in GAPS.items()
             if state == "completed" or max(nums) < 20 for kind in ("same", "fresh")]
    return cases + cases[::-1]


def uint(value):
    return value.to_bytes((value.bit_length()+7)//8, "big")


def request(mid, token, numbers, more=False):
    opts = [(11, b"large")] + [(31, uint(16*n + 8*more)) for n in numbers]
    return wire.coap_message(1, mid, token, opts, non=True)


def decode(packet, token, seen, tick):
    """Check one datagram against its own NUM, including the short tail."""
    opts, data = q.envelope(packet)
    n = int.from_bytes(q.single(opts, 31, 3), "big") >> 4
    age = int.from_bytes(q.single(opts, 14, 4), "big")
    expected = {4: [b"v1"], 12: [b"*"], 14: [uint(age)], 28: [uint(len(BODY))],
                31: [uint(n*16 + (8 if n < 23 else 0))]}
    if (packet[:2] != b"\x54\x45" or packet[2:4] in seen or wire.packet_token(packet) != token
            or n >= 24 or not 37-(tick+999)//1000 <= age <= 37 or opts != expected
            or data != BODY[16*n:16*(n+1)]):
        raise ValueError("response identity, bytes or metadata")
    seen.add(packet[2:4])
    return n


def judge(row, step):
    if row["case"].startswith("progress-"):
        return progress(row, step)
    state, gap, kind = row["case"].split("-")
    late = state == "late"
    completed = late or state == "completed"
    missing = GAPS[gap]
    groups = [[n for n in missing if n//10 == slot] for slot in sorted({n//10 for n in missing})]
    token = INITIAL if kind == "same" else b"next"
    start = 4100 if completed else 4050
    seen = set()
    errors = []
    marks = dict(errors=errors, offsets=[], reads=[], counts=[], prefix=[], repairs=[], tail=[], missing=missing)

    def finish():
        if errors:
            return "FAIL", marks
        return ("INCOMPLETE" if "blocked" in marks else "PASS"), marks

    def poll(tick, section, packet=None):
        frames, events = step("poll", tick, packet)
        for event in events:
            if event.startswith("READ "):
                marks["reads"].append([tick, event])
            elif event == "WRONG_PEER" or event.startswith("BLOCK_ERROR "):
                errors.append([tick, event])
            else:
                marks["blocked"] = f"unclassified poll at {tick}"
        nums, tail = [], []
        for frame in frames:
            try:
                # Original blocks 20..23 have never been requested as
                # repairs in the live profile. A server may send them on
                # its own while servicing a request for earlier blocks.
                repairing = section == "repairs"
                if repairing and not completed:
                    opts, _ = q.envelope(frame)
                    if int.from_bytes(q.single(opts, 31, 3), "big") >> 4 >= 20:
                        tail.append(decode(frame, INITIAL, seen, tick))
                        continue
                nums.append(decode(frame, token if repairing else INITIAL, seen, tick))
            except (ValueError, AssertionError, KeyError, IndexError):
                errors.append([tick, "invalid response"])
        if tail:
            if marks["tail"] or sorted(tail) != list(range(20, 24)):
                errors.append([tick, "incorrect automatic tail"])
            marks["tail"].append([tick, tail])
        if nums:
            marks[section].append([tick, nums])
        return sorted(nums)

    def count(tick, index):
        # A separate socket observes the effect counter without changing
        # the original request's identity or delivering a Continue.
        tag = bytes([0x71, index])
        packet = wire.coap_message(1, 0x6200+index, tag, [(11, b"sink")])
        frames, events = step("poll", tick, packet, 1)
        expected = b"\x62\x45" + packet[2:6] + b"\xff" + len(marks["reads"]).to_bytes(4, "big")
        if events or frames != [expected]:
            if events == ["POLL_ERROR"] and frames in ([], [expected]):
                marks["blocked"] = f"counter poll at {tick}"
            else:
                errors.append([tick, "read counter or unexpected traffic"])
            return False
        marks["counts"].append(len(marks["reads"]))
        return True

    prefix = [(0, 0), (50, 10)]
    if completed:
        prefix.append((100, 20))
    for tick, n in prefix:
        packet = request(0x4200+n if n else 0x4100, INITIAL, [n], True)
        got = poll(tick, "prefix", packet)
        want = list(range(n, min(n+10, 24)))
        if len(got) != len(set(got)) or set(got).difference(want):
            errors.append([tick, "duplicate or unexpected original block"])
        if marks["reads"] and marks["reads"] != [[0, "READ 1"]]:
            errors.append([tick, "unexpected original handler invocation"])
        if not marks["reads"] or set(want).difference(got):
            marks["blocked"] = f"missing original response at {tick}"
        if errors or "blocked" in marks:
            return finish()
    if not count(start-3999, 1):
        return finish()

    # Request only numbers already observed. A completed GET can have
    # released its representation. A live stream must remain intact.
    tick = start
    remaining = set(missing)
    for index, group in enumerate(groups):
        if not index:
            got = poll(tick, "repairs", request(0x4101, token, missing))
        else:
            previous = tick
            for delta in (late_offsets(index == 1) if late else OFFSETS):
                tick = previous + delta
                got = poll(tick, "repairs")
                if got or errors or "blocked" in marks:
                    break
            if got:
                marks["offsets"].append(tick-previous)
                if tick-previous < 2000:
                    errors.append([tick, "early repair"])
                if not late and tick-previous != marks["offsets"][0]:
                    errors.append([tick, "changed repair interval"])
        if got != group and (got or "blocked" not in marks):
            errors.append([tick, "wrong repair set", group, got])
        remaining.difference_update(got)
        if not remaining or "blocked" in marks or not got:
            break

    if "blocked" not in marks:
        if remaining:
            errors.append([tick, "unrepaired", sorted(remaining)])
        if poll(tick+4000, "repairs"):
            errors.append([tick+4000, "extra repair"])
    if not completed and not marks["tail"] and "blocked" not in marks:
        sent = poll(tick+4001, "tail", request(0x4214, INITIAL, [20], True))
        if sent != list(range(20, 24)) and (sent or "blocked" not in marks):
            errors.append([tick+4001, "original stream lost"])
    if "blocked" not in marks:
        count(tick+4002, 2)
    reads = marks["reads"]
    if reads != [[0, "READ 1"]]:
        if reads != [[0, "READ 1"], [start, "READ 2"]]:
            errors.append([start, "handler invocation"])
        elif not completed:
            if marks["tail"] and marks["tail"][0][0] == start:
                marks["blocked"] = "original completed on repair poll"
            else:
                errors.append([start, "handler invocation"])
    return finish()


PROGRESS_PROFILE = "unprotected-app-q2-response-progress/1"


def progress_schedule():
    cases = [[0, "q2spacing", f"progress-{mode}-{token}"]
             for mode in ("timely", "first", "second", "both") for token in ("same", "fresh")]
    return cases + cases[::-1]


def progress(row, step):
    """Withhold Continue, then distinguish autonomous delivery from recovery."""
    _, mode, kind = row["case"].split("-")
    seen = set()
    failures = []
    marks = dict(errors=failures, emissions=[], reads=[], missed=[], delayed=[], automatic=[])

    def finish():
        if failures or marks["missed"]:
            return "FAIL", marks
        return ("INCOMPLETE" if "blocked" in marks else "PASS"), marks

    def poll(tick, packet=None):
        frames, events = step("poll", tick, packet)
        for event in events:
            if event == "POLL_ERROR":
                marks["blocked"] = tick
            elif event == "READ 1" and not tick and not marks["reads"]:
                marks["reads"].append(tick)
            else:
                failures.append([tick, event])
        nums = []
        for frame in frames:
            try:
                # Continue advances the existing response. Even a fresh
                # control token leaves the original stream token in use.
                nums.append(decode(frame, INITIAL, seen, tick))
            except (ValueError, AssertionError, KeyError, IndexError):
                failures.append([tick, "invalid response"])
        if frames:
            marks["emissions"].append([tick, nums])
        return sorted(nums)

    def terminal(tick):
        # Even a burst can finish the body. Retain the failure and
        # observe the same final silence and effects for every full body.
        delivered = {n for _, group in marks["emissions"] for n in group}
        if "blocked" in marks or delivered != set(range(24)):
            return finish()
        if poll(tick+4000):
            failures.append([tick+4000, "extra blocks"])
        if "blocked" not in marks:
            packet = wire.coap_message(1, 0x6201, b"q\x01", [(11, b"sink")])
            frames, events = step("poll", tick+4001, packet, 1)
            expected = b"\x62\x45\x62\x01q\x01\xff\x00\x00\x00\x01"
            if events == ["POLL_ERROR"] and frames in ([], [expected]):
                marks["blocked"] = "counter poll"
            elif events or frames != [expected]:
                failures.append([tick+4001, "read count or unexpected traffic"])
            else:
                marks["count"] = 1
        return finish()

    late = mode == "late"
    first = poll(0, request(0x4100, INITIAL, [0], True))
    if len(first) != len(set(first)) or set(first).difference(range(10)):
        failures.append([0, "unexpected original blocks"])
    if not marks["reads"] or set(range(10)).difference(first):
        marks["blocked"] = "missing original prefix"
    if failures or "blocked" in marks:
        return terminal(0)

    tick = 0
    for n, boundary, fresh in ((10, "first", b"c-10"), (20, "second", b"c-20")):
        origin = tick
        got = []
        withheld = mode in (boundary, "both") or late
        if withheld:
            offsets = late_offsets(n == 10) if late else (*OFFSETS, 4000, 7999)
            for delta in offsets:
                tick = origin + delta
                got = poll(tick)
                if got:
                    marks["automatic"].append([n, delta])
                    if delta < 2000:
                        failures.append([tick, "premature set"])
                if got or failures or "blocked" in marks:
                    break
                if delta == 3000:
                    marks["missed"].append(n)
        if not late and not got and not failures and "blocked" not in marks:
            tick = origin + (8000 if withheld else 50)
            if withheld:
                marks["delayed"].append([n, tick])
            token = fresh if kind == "fresh" else INITIAL
            got = poll(tick, request(0x4200+n, token, [n], True))
        if got != list(range(n, min(n+10, 24))) and (got or "blocked" not in marks):
            failures.append([tick, "wrong or missing set"])
        if failures or "blocked" in marks:
            return terminal(tick)

    return terminal(tick)
