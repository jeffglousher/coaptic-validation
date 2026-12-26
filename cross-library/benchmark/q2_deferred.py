"""Deferred NON Q-Block2. Score wire data and handler dispatch independently."""
from typing import NamedTuple

import qblock_verified as q
from qblock_verified import run as wire

PROFILE = "unprotected-app-q2-deferred/1"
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
        yield Probe(start, request, token=token, offer=2)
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
                yield Probe(start+delta)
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


def judge(row, step):
    errors, timeline, seen = [], [], set()
    marks = dict(errors=errors, timeline=timeline)

    def blocked(tick):
        marks["blocked"] = f"unclassified event at {tick}"
        return ("FAIL" if errors else "INCOMPLETE"), marks

    offers = 0
    for probe in probes(row["case"]):
        t = probe.tick
        frames, events = step(probe.action, t, probe.packet or None)
        expected = []
        if probe.offer:
            offers = probe.offer
            expected.append(f"OFFER {offers} {str(probe.token == PEER).lower()} true")
        if events != expected:
            if any(e in ("WRONG_PEER", "COMPLETE_ERROR", "NO_HANDLE") or
                   e.startswith(("BLOCK_ERROR ", "OFFER ")) for e in events if e not in expected):
                errors.append([t, "handler or destination", expected, events])
            elif any(e not in expected for e in events):
                return blocked(t)
            else:
                errors.append([t, "handler sequence", expected, events])
        ack = bool(probe.packet and probe.packet[0] >> 4 == 4)
        if ack:
            if frames[:1] == [b"\x60\x00"+probe.packet[2:4]]:
                frames = frames[1:]
            else:
                errors.append([t, "missing or out-of-order empty ACK"])
        nums = []
        for frame in frames:
            try:
                nums.append(decode(frame, probe, seen))
            except (AssertionError, ValueError, IndexError, OverflowError):
                errors.append([t, "invalid response or reused MID"])
        if sorted(nums) != list(probe.nums):
            errors.append([t, "set", list(probe.nums), nums])
        timeline.append([t, probe.action, probe.token.decode(), list(probe.nums), nums, events])
    for tick in (14000, 16000):
        frames, events = step("poll", tick)
        if events and not frames and events == ["POLL_ERROR"]:
            return blocked(tick)
        if frames or events:
            errors.append([tick, "unexpected tail", len(frames), events])
    counter = wire.coap_message(1, 555, b"cc", [(11, b"state")])
    frames, events = step("poll", 16001, counter)
    if events == ["POLL_ERROR"] and not frames:
        return blocked(16001)
    if events or frames != [b"\x62\x45"+counter[2:6]+b"\xff"+offers.to_bytes(4, "big")]:
        errors.append([16001, "handler counter"])
    marks["expected_offers"] = offers
    return ("FAIL" if errors else "PASS"), marks
