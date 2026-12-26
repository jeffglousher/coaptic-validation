"""Check NON Q-Block2 repair groups after explicit Continue requests."""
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
    state, gap, kind = row["case"].split("-")
    completed = state == "completed"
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
        if events or len(frames) != 1 or frames[0] != (
                b"\x62\x45" + packet[2:6] + b"\xff" + len(marks["reads"]).to_bytes(4, "big")):
            if events == ["POLL_ERROR"] and not frames:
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
            for delta in OFFSETS:
                tick = previous + delta
                got = poll(tick, "repairs")
                if got or errors or "blocked" in marks:
                    break
            if got:
                marks["offsets"].append(tick-previous)
                if tick-previous < 2000:
                    errors.append([tick, "early repair"])
                if tick-previous != marks["offsets"][0]:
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
