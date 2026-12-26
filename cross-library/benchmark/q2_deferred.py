"""Deferred NON Q-Block2. Score wire data and handler dispatch independently."""
from typing import NamedTuple

import qblock_verified as q
from qblock_verified import run as wire

PROFILE = "unprotected-app-q2-deferred/2"
CASES = ("one-set", "non", "con", "overlap", "repeat-non", "repeat-con",
         "fresh", "fresh-after-stream", "stream-timeout", "late", "compete",
         "parallel", "expired", "expire-queued")
FIRST = bytes(i % 251 for i in range(11264))
SECOND = b"\xa5" * len(FIRST)
ORIG, NEXT, PEER = b"orig", b"next", b"peer"


def schedule():
    cases = [[0, "q2defer", case] for case in CASES]
    return cases + cases[::-1]


def uint(value):
    return value.to_bytes((value.bit_length()+7)//8, "big")


def get(mid, blocks, token=ORIG, con=False, szx=5):
    path = b"other" if token == PEER else b"large"
    opts = [(11, path)] + [(31, uint(n*16 + 8*more + szx)) for n, more in blocks]
    return wire.coap_message(1, mid, token, opts, non=not con)


class Probe(NamedTuple):
    tick: int
    packet: bytes = b""
    nums: tuple = ()
    token: bytes = ORIG
    szx: int = 5
    offer: int = 0
    action: str = "poll"


def probes(case):
    """Fixed stimuli. Never speed up a later set to compensate for missed polls."""
    if case not in CASES:
        raise ValueError("unknown deferred case")
    stream = case in ("fresh-after-stream", "stream-timeout")
    initial = 5 if stream else 6
    yield Probe(0, get(110, [(0, stream)], con=True, szx=initial), offer=1)
    yield Probe(1, nums=tuple(range(10)) if stream else (0,), szx=initial, action="complete")
    if case == "stream-timeout":
        for start, nums in ((1, tuple(range(10, 20))), (2626, (20, 21))):
            for delta in (1999, 2000, 2624):
                yield Probe(start+delta)
            yield Probe(start+2625, nums=nums)
        return
    if stream:
        yield Probe(100, get(111, [(10, True)]), tuple(range(10, 20)))
        yield Probe(200, get(112, [(20, True)]), (20, 21))
    if case == "parallel":
        yield Probe(4, get(111, [(0, False)], PEER, True, 6), token=PEER, offer=2)
        yield Probe(5, nums=(0,), token=PEER, szx=6, action="complete")

    blocks = [(8, True)]
    if case == "overlap":
        blocks.append((9, False))
    if case not in ("one-set", "expired"):
        blocks.extend([(11, False), (20, False), (21, False)])
    fresh = case in ("fresh", "fresh-after-stream")
    token = NEXT if fresh else ORIG
    request = get(113, blocks, token, case in ("con", "repeat-con"))
    start = 4300 if stream else 20
    if fresh:
        # Only complete a new offer. A direct response starts its own
        # pacing interval on the request tick, one tick earlier.
        offered = yield Probe(start, request, token=token, offer=2)
        if offered is not False:
            start += 1
            yield Probe(start, nums=(8, 9), token=token, action="complete")
    else:
        yield Probe(start, request, (8, 9))
    if case.startswith("repeat-"):
        yield Probe(50, request)
    if case == "compete":
        # Do not interleave an unrelated early request into a queued response.
        yield Probe(50, get(114, [(4, False)]))
    if case == "parallel":
        yield Probe(40, get(114, blocks, PEER), (8, 9), PEER)
    if case in ("expired", "expire-queued"):
        if case == "expired":
            yield Probe(11000, get(114, [(5, False)]), (5,))
        else:
            yield Probe(11000, nums=(11,))
        yield Probe(12002)
        yield Probe(12003, get(115, [(5, False)]), offer=2)
        yield Probe(12004, nums=(5,), action="complete")
        yield Probe(13625)  # original late middle set plus a full interval
        return
    if case == "one-set":
        yield Probe(start+2625)
        yield Probe(start+5250)
        return
    for nums in ((11,), (20, 21)):
        if case == "late" and nums == (11,):
            start += 8000
        else:
            for delta in (1999, 2000, 2624):
                yield Probe(start+delta, token=token)
            start += 2625
        yield Probe(start, nums=nums, token=token)
        if case == "parallel":
            yield Probe(start+19)
            yield Probe(start+20, nums=nums, token=PEER)
        if case == "late":
            yield Probe(start)
            yield Probe(start+1)
    if case == "compete":
        yield Probe(start+2625, get(115, [(4, False)]), (4,))


def decode(frame, probe, seen):
    opts, data = q.envelope(frame)
    n = int.from_bytes(q.single(opts, 31, 3), "big") >> 4
    size = 16 << probe.szx
    body, tag = (SECOND, b"d2") if probe.token == PEER else (FIRST, b"d1")
    end = (n+1)*size
    expected = {4: [tag], 12: [b"*"], 28: [uint(len(body))],
                31: [uint(n*16 + 8*(end < len(body)) + probe.szx)]}
    if (frame[:2] != b"\x54\x45" or frame[2:4] in seen or wire.packet_token(frame) != probe.token
            or end > len(body) or opts != expected or data != body[n*size:end]):
        raise ValueError("wrong response identity, metadata or bytes")
    seen.add(frame[2:4])
    return n


PROGRESS = "unprotected-app-q2-deferred-progress/1"
PATTERNS = ("explicit", "first", "second", "both")


def progress_schedule():
    cases = [[0, "q2defer", f"progress-{kind}-{pattern}"]
             for kind in ("con", "non") for pattern in PATTERNS]
    return cases + cases[::-1]


def progress(case):
    """Probe missing Continue. A recovery never erases a missed deadline."""
    _, kind, pattern = case.split("-")
    if kind not in ("con", "non") or pattern not in PATTERNS:
        raise ValueError("unknown progress case")
    yield Probe(0, get(110, [(0, True)], con=kind == "con"), offer=1)
    start = 1
    initial = tuple(range(10))
    delivered = yield Probe(start, nums=initial, action="complete")
    if delivered != initial:
        return
    for index, (phase, requested) in enumerate((("first", tuple(range(10, 20))), ("second", (20, 21)))):
        packet = get(111+index, [(requested[0], True)])
        if pattern in (phase, "both"):
            for delta in (1999, 2000, 2624):
                if (yield Probe(start+delta)):
                    return
            delivered = yield Probe(start+2625, nums=requested)
            if not delivered:
                for delta in (3000, 3999):
                    if (yield Probe(start+delta)):
                        return
                start += 4000
                delivered = yield Probe(start, packet, requested)
            else:
                start += 2625
        else:
            start += 100
            delivered = yield Probe(start, packet, requested)
        if delivered != requested:
            return


def recognized(event):
    return (event in ("WRONG_PEER", "NO_HANDLE", "COMPLETE_ERROR")
            or event.startswith(("OFFER ", "BLOCK_ERROR ")))


def unexpected(actual, expected, uncertain):
    """An interrupted observation cannot establish an omission or excuse extra data."""
    return actual != expected and (not uncertain or any(actual.count(x) > expected.count(x) for x in actual))


def judge(row, step):
    errors, timeline, seen = [], [], set()
    marks = dict(errors=errors, timeline=timeline)

    def blocked(tick):
        marks["blocked"] = f"unclassified event at {tick}"
        return ("FAIL" if errors else "INCOMPLETE"), marks

    offers = 0
    case = row["case"]
    sequence = progress(case) if case.startswith("progress-") else probes(case)
    probe = next(sequence)
    while True:
        t = probe.tick
        frames, events = step(probe.action, t, probe.packet or None)
        repair = probe.token == NEXT and probe.offer == 2
        if repair:
            offered = "OFFER 2 false true" in events
            if not offered:
                probe = probe._replace(offer=0, nums=(8, 9))
            marks["repair_path"] = "offered" if offered else "direct" if frames else "unobserved"
        expected = []
        if probe.offer:
            offers = probe.offer
            expected.append(f"OFFER {offers} {str(probe.token == PEER).lower()} true")
        uncertain = not all(map(recognized, events))
        known = [e for e in events if recognized(e)]
        if unexpected(known, expected, uncertain):
            errors.append([t, "handler or destination", expected, events])
        ack = bool(probe.packet and probe.packet[0] >> 4 == 4)
        if ack:
            if frames[:1] == [b"\x60\x00"+probe.packet[2:4]]:
                frames = frames[1:]
            elif frames or not uncertain:
                errors.append([t, "missing or out-of-order empty ACK"])
        nums = []
        for frame in frames:
            try:
                nums.append(decode(frame, probe, seen))
            except (AssertionError, ValueError, IndexError, OverflowError):
                errors.append([t, "invalid response or reused MID"])
        if unexpected(sorted(nums), list(probe.nums), uncertain):
            errors.append([t, "set", list(probe.nums), nums])
        timeline.append([t, probe.action, probe.token.decode(), list(probe.nums), nums, events])
        if uncertain:
            return blocked(t)
        try:
            probe = sequence.send(offered if repair else tuple(sorted(nums)))
        except StopIteration:
            break
    for tick in (14000, 16000):
        frames, events = step("poll", tick)
        if frames or any(map(recognized, events)):
            errors.append([tick, "unexpected tail", len(frames), events])
        if not all(map(recognized, events)):
            return blocked(tick)
    counter = wire.coap_message(1, 555, b"cc", [(11, b"state")])
    frames, events = step("poll", 16001, counter)
    expected = [b"\x62\x45"+counter[2:6]+b"\xff"+offers.to_bytes(4, "big")]
    if any(map(recognized, events)) or unexpected(frames, expected, not all(map(recognized, events))):
        errors.append([16001, "handler counter"])
    if not all(map(recognized, events)):
        return blocked(16001)
    marks["expected_offers"] = offers
    return ("FAIL" if errors else "PASS"), marks
