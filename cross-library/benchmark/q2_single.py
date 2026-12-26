"""Immediate Q-Block2 after an empty ACK with one transmit body."""
from collections import Counter
from typing import NamedTuple

from qblock_verified import run as wire

PROFILE = "unprotected-app-q2-immediate-selection/1"
CASES = ("one-set", "con", "non", "tail", "duplicate", "busy", "classic", "queue",
         "classic-early", "queue-early", "late")
BODY = bytes(range(184))
OTHER = b"\xa5"*184


def schedule():
    cases = [[0, "q2single", case] for case in CASES]
    return cases + cases[::-1]


def get(mid, token, nums, non=True, other=False, classic=False):
    opts = [(11, b"other" if other else b"large")]
    opts += [(23 if classic else 31, bytes([n*16]) if n else b"") for n in nums]
    return wire.coap_message(1, mid, token, opts, non=non)


class Probe(NamedTuple):
    tick: int
    request: bytes = b""
    wanted: tuple = ()
    handler: str = ""


def probes(case):
    if case not in CASES:
        raise ValueError("unknown immediate case")
    nums = (8, 9) if case == "one-set" else (8, 10, 11) if case == "tail" else (8, 10)
    initial = get(110, b"orig", nums, non=case == "non")
    yield Probe(0, initial, ("8", "9") if case == "one-set" else ("8",), "large")
    if case == "duplicate":
        yield Probe(50, initial)
    if case == "busy":
        yield Probe(50, get(111, b"next", [8]), ("busy",))
    other = case.startswith(("classic", "queue"))
    classic = case.startswith("classic")
    early = case.endswith("-early")
    if other:
        competing = get(112, b"next", [0], other=True, classic=classic)
    if case == "late":
        yield Probe(8000, wanted=("10",))
        yield Probe(8000)
        yield Probe(8001)
    else:
        yield Probe(1999)
        yield Probe(2000)
        if early:
            yield Probe(2624, competing, ("busy",), "optional")
        else:
            yield Probe(2624)
        if other and not early:
            yield Probe(2625, competing, ("busy", "10"), "optional")
        elif case == "one-set":
            yield Probe(2625)
        else:
            yield Probe(2625, wanted=("10", "11") if case == "tail" else ("10",))
        # A second poll must not be required to advance a due selection.
        yield Probe(2625)
        yield Probe(2626)
        yield Probe(5250)
    if other:
        packet = get(113, b"back", [0], other=True, classic=classic)
        yield Probe(5300, packet, ("classic" if classic else "queue",), "other")
    if case == "busy":
        yield Probe(5300, get(113, b"back", [8]), ("fresh",), "large")
    yield Probe(11000)


def expected():
    """Map exact NON packets (except MID) to independently selected output."""
    packets = {}
    for name, n in (("8", 8), ("9", 9), ("10", 10), ("11", 11), ("fresh", 8),
                    ("classic", 0), ("queue", 0)):
        other = name in ("classic", "queue")
        token = b"back" if other or name == "fresh" else b"orig"
        body, tag = (OTHER, b"v2") if other else (BODY, b"v1")
        value = bytes([16*n + (8 if n < 11 else 0)])
        opts = [(4, tag), (12, b"*")]
        opts += [(23, value)] if name == "classic" else [(28, b"\xb8"), (31, value)]
        payload = body[16*n:16*(n+1)]
        packet = wire.coap_message(69, 0, token, opts, payload=payload, non=True)
        packets[packet] = name
        if token == b"back":
            success = wire.coap_message(69, 0, b"next", opts, payload=payload, non=True)
            packets[success] = "served-"+name
    for opts in ([], [(14, b"\x01")]):
        packets[wire.coap_message(163, 0, b"next", opts, non=True)] = "busy"
    return packets


def judge(row, step):
    packets = expected()
    seen, reads, errors, timeline = set(), [], [], []
    marks = dict(reads=reads, errors=errors, timeline=timeline)

    def interrupted(tick):
        marks["blocked"] = f"unclassified poll at {tick}"
        return ("FAIL" if errors else "INCOMPLETE"), marks

    released = False
    for probe in probes(row["case"]):
        tick = probe.tick
        frames, events = step("poll", tick, probe.request or None)
        calls = [e for e in events if e.startswith("READ ")]
        known = [e for e in events if e == "WRONG_PEER" or e.startswith("BLOCK_ERROR ")]
        unknown = len(calls)+len(known) != len(events)
        if known:
            errors.append([tick, "destination or block error", known])
        # An unrelated read can be refused before or after dispatch.
        # A competing token for the retained selection must not redispatch.
        unavailable = "busy" in probe.wanted and released
        if unavailable:
            # The original timing failure stands. Nothing was queued when
            # the competing read arrived, so there is no refusal test.
            marks["pressure"] = "unavailable after early delivery"
        handler = probe.handler
        if unavailable and calls and not handler:
            handler = "large"
        if handler == "optional":
            handler = "other" if calls else ""
        want = [f"READ {len(reads)+1} {handler}"] if handler else []
        if calls != want and (calls or not unknown):
            errors.append([tick, "handler", want, calls])
        reads.extend(calls)
        if probe.request[:1] == b"\x44":
            if frames[:1] == [b"\x60\x00"+probe.request[2:4]]:
                frames = frames[1:]
            elif frames or not unknown:
                errors.append([tick, "missing or out-of-order empty ACK"])
        actual = []
        for frame in frames:
            key = frame[:2]+b"\0\0"+frame[4:]
            if key not in packets or frame[2:4] in seen:
                errors.append([tick, "wrong identity, metadata, body or MID"])
            seen.add(frame[2:4])
            actual.append(packets.get(key, "invalid"))
        if "10" in actual and "10" not in probe.wanted:
            released = True
        allowed = [Counter(probe.wanted)]
        if unavailable:
            served = ("fresh" if row["case"] == "busy" else
                      "classic" if row["case"].startswith("classic") else "queue")
            allowed.extend((Counter(["served-"+served]), Counter(["busy"])))
        got = Counter(actual)
        if not any(got == want or (unknown and not got-want) for want in allowed):
            errors.append([tick, "selection", list(probe.wanted), actual])
        timeline.append([tick, list(probe.wanted), actual, events])
        if unknown:
            return interrupted(tick)
    counter = wire.coap_message(1, 555, b"cc", [(11, b"sink")])
    frames, events = step("poll", 11001, counter)
    want = [b"\x62\x45"+counter[2:6]+b"\xff"+len(reads).to_bytes(4, "big")]
    if events == ["POLL_ERROR"] and frames in ([], want):
        return interrupted(11001)
    if events or frames != want:
        errors.append([11001, "handler counter or extra traffic"])
    return ("FAIL" if errors else "PASS"), marks
