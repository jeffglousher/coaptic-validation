"""Controlled-clock NON Q-Block1 client feedback and pacing checks.

Loaded by q1_cancel, which observes the worker and both UDP sockets.
The same token is deliberately used throughout one upload.
"""
import qblock_verified as q
from qblock_verified import run as wire

PROFILE = "unprotected-app-q1-continue/1"
BODY = bytes(i % 251 for i in range(24213))
INTERVAL = 2625
TOKEN = b"q1tokens"
CASES = (
    "valid", "lose-first", "lose-second", "lose-both", "cancel-wait",
    "prior", "future", "absent", "more-clear", "wrong-size", "wrong-token",
    "other-peer", "duplicate", "old-new-mid", "next-future",
    "invalid-then-timeout", "cancel-after-continue",
)


def schedule():
    first = [[0, "continue", case] for case in CASES]
    return first + first[::-1]


def uint(n):
    return n.to_bytes((n.bit_length() + 7) // 8, "big")


def feedback(num, mid=0x5201, tail=14, token=TOKEN):
    opts = [] if num is None else [(19, uint(16 * num + tail))]
    return wire.coap_message(95, mid, token, opts, non=True)


FIRST = feedback(9, 0x5100)
PROBES = (
    {"prior": feedback(8), "future": feedback(19), "absent": feedback(None),
     "more-clear": feedback(9, tail=6), "wrong-size": feedback(9, tail=13),
     "wrong-token": feedback(9, token=b"unlinked"), "other-peer": feedback(9)},
    {"duplicate": FIRST, "old-new-mid": feedback(9), "next-future": feedback(29),
     "invalid-then-timeout": feedback(9)},
)


class PollError(Exception):
    """The adapter could not classify this poll as a block result."""


def judge(row, step):
    if row["case"].startswith("spacing-"):
        return spacing(row, step)
    marks = dict(stage="prefix", windows=[], counts=[], terminal="uncollected", block_errors=[])
    try:
        return exercise(row, step, marks)
    except PollError as error:
        marks["incomplete_poll"] = error.args[0]
        return ("FAIL" if marks["block_errors"] or "wrong_peer" in marks else "INCOMPLETE"), marks


def exercise(row, step, marks):
    case = row["case"]
    if case not in CASES:
        raise ValueError("unknown feedback case")
    mids, parts = set(), []

    def poll(tick, packet=None, channel=0):
        frames, events = step("poll", tick, packet, channel)
        if events and events[-1] == "WRONG_PEER":
            marks["wrong_peer"] = tick
            events = events[:-1]
        if events:
            if len(events) != 1 or not events[0].startswith("BLOCK_ERROR "):
                raise PollError(tick)
            # Keep observing recovery. A returned block error still fails
            # the declared service even if a later poll makes progress.
            marks["block_errors"].append([tick, events[0]])
        return frames, []

    def window(tick, start, observation):
        frames, events = observation
        marks["counts"].append(len(frames))
        if events or len(frames) != min(10, 24 - start):
            return False
        for i, packet in enumerate(frames, start):
            try:
                opts, data = q.envelope(packet)
                expected = {11: [b"sink"], 19: [uint(i * 16 + (14 if i < 23 else 6))],
                            60: [uint(len(BODY))], 292: [b"A"]}
                if (packet[:2] != b"\x58\x03" or packet[2:4] in mids
                        or wire.packet_token(packet) != TOKEN or opts != expected
                        or data != BODY[1024*i:1024*(i+1)]):
                    return False
                mids.add(packet[2:4])
                parts.append(data)
            except (ValueError, IndexError, AssertionError, KeyError):
                return False
        marks["windows"].append(tick)
        return True

    def pending(tick):
        packets, events = step("take", tick)
        if packets or events != ["PENDING"]:
            marks["terminal"] = "early"
            return False
        return True

    def quiet(tick, packet=None):
        out, _ = poll(tick, packet, int(packet is not None and case == "other-peer"))
        if out:
            if (packet and case in ("wrong-token", "other-peer")
                    and out == [b"\x70\x00" + packet[2:4]]):
                marks["reset"] = True
            else:
                marks["unexpected_tick"] = tick
                marks["outgoing_codes"] = [p[1] for p in out]
                return False
        return pending(tick)

    def finish(tick, terminal):
        marks["terminal"] = terminal
        silent = poll(tick + 4000) == ([], [])
        ok = silent and not marks["block_errors"] and "wrong_peer" not in marks
        return ("PASS" if ok else "FAIL"), marks

    initial = step("start", 0)
    if not window(0, 0, initial):
        marks["blocked"] = "no comparable ten-block prefix"
        return "INCOMPLETE", marks
    if not pending(0):
        return "FAIL", marks
    for index, number in enumerate((9, 19)):
        origin = marks["windows"][-1]
        if case == ("cancel-wait", "cancel-after-continue")[index]:
            marks["stage"] = "cancel"
            tick = origin + 51
            if (step("cancel", tick) != ([], ["CANCEL true"])
                    or step("take", tick) != ([], ["CANCELLED"])):
                return "FAIL", marks
            return finish(tick, "cancelled")
        marks["stage"] = f"waiting after {number}"
        if case in PROBES[index] and not quiet(origin + 25, PROBES[index][case]):
            return "FAIL", marks
        lost = case in ({"lose-first", "lose-both"},
                        {"lose-second", "lose-both", "invalid-then-timeout"})[index]
        if lost:
            for delay in (1999, 2000, INTERVAL - 1):
                if not quiet(origin + delay):
                    return "FAIL", marks
            tick, packet = origin + INTERVAL, None
        else:
            tick = origin + 50
            packet = FIRST if index == 0 else feedback(19, 0x5101)
        marks["stage"] = ("timer " if lost else "continue ") + str(number)
        if not window(tick, number + 1, poll(tick, packet)) or not pending(tick):
            return "FAIL", marks

    marks["stage"] = "collect"
    if b"".join(parts) != BODY or len(mids) != 24:
        return "FAIL", marks
    final = wire.coap_message(68, 0x5102, TOKEN, [], b"stored", non=True)
    if poll(tick + 1, final) != ([], []) or step("take", tick + 1) != ([], ["STORED"]):
        return "FAIL", marks
    return finish(tick + 1, "stored")


SPACING_PROFILE = "unprotected-app-q1-repair-spacing/1"
REPAIRS = {
    "single": [21],
    "within-first": [7, 8, 9],
    "within-second": [10, 12, 19],
    "within-last": [20, 22, 23],
    "first-edge": [9, 10],
    "second-edge": [19, 20],
    "four": [8, 9, 10, 12],
    "six": [8, 9, 10, 12, 20, 23],
    "skip": [0, 23],
    "max-ten": [1, 4, 6, 9, 10, 11, 13, 19, 20, 23],
    "two-from-zero": [0, 1, 10, 11],
    "all-edges": [9, 10, 19, 20],
}


def spacing_schedule():
    first = [[0, "continue", "spacing-"+case] for case in REPAIRS]
    return first + first[::-1]


def spacing(row, step):
    """Observe useful completion even when a repair crossed a set boundary."""
    numbers = REPAIRS[row["case"].removeprefix("spacing-")]
    groups = [[n for n in numbers if n//10 == group] for group in sorted({n//10 for n in numbers})]
    seen = set()
    marks = dict(requested=numbers, emissions=[], terminal=[], errors=[])

    def observe(tick, frame=None):
        frames, events = step("start" if not tick else "poll", tick, frame)
        for event in events:
            if event == "WRONG_PEER" or event.startswith("BLOCK_ERROR "):
                marks["errors"].append([tick, event])
            else:
                marks["blocked"] = f"unclassified event at {tick}"
        return frames

    def pending(tick):
        frames, events = step("take", tick)
        marks["terminal"] = events
        return not frames and events == ["PENDING"]

    def decode(frames):
        result = []
        for packet in frames:
            try:
                opts, data = q.envelope(packet)
                n = int.from_bytes(q.single(opts, 19, 3), "big") >> 4
                want = {11: [b"sink"], 19: [uint(16*n + (14 if n < 23 else 6))],
                        60: [uint(len(BODY))], 292: [b"A"]}
                if (n >= 24 or packet[:2] != b"\x58\x03" or packet[2:4] in seen
                        or wire.packet_token(packet) != TOKEN or opts != want
                        or data != BODY[1024*n:1024*n+1024]):
                    return None
                seen.add(packet[2:4])
                result.append(n)
            except (IndexError, KeyError, ValueError, AssertionError):
                return None
        return result

    def finish():
        if marks["errors"]:
            return "FAIL", marks
        return ("INCOMPLETE" if "blocked" in marks else "PASS"), marks

    # Establish the set size and original spacing without a Continue.
    for i in range(3):
        tick = i*INTERVAL
        if i and (observe(tick-1) or "blocked" in marks or not pending(tick-1)):
            marks["blocked"] = "initial spacing"
            return finish()
        if (decode(observe(tick)) != list(range(10*i, min(24, 10*i+10)))
                or "blocked" in marks or not pending(tick)):
            marks["blocked"] = "initial upload"
            return finish()
        if marks["errors"] or "blocked" in marks:
            return finish()

    # All NUMs are below 24, so their CBOR sequence is one byte per item.
    tick = 2*INTERVAL+4000
    packet = wire.coap_message(136, 0x5640, TOKEN, [(12, uint(272))], bytes(numbers), non=True)
    remaining = set(numbers)
    for group in groups:
        if packet is not None:
            frames = observe(tick, packet)
            packet = None
        else:
            # Keep early and late emissions, including those that used a
            # newly sampled timeout. Check the original due poll separately.
            start = tick
            for delta in (1999, 2000, INTERVAL-1, INTERVAL, 2999, 3000):
                tick = start+delta
                frames = observe(tick)
                if frames:
                    break
                if "blocked" in marks:
                    return finish()
                if not pending(tick):
                    marks["errors"].append([tick, "early result"])
                    return finish()
                if delta == INTERVAL and "blocked" not in marks:
                    marks["errors"].append([tick, "missed due poll"])
            if frames and tick-start != INTERVAL:
                marks["errors"].append([tick, "wrong interval"])
        # A poll can emit attributable packets before returning an error.
        # Record their set and tick even when collection cannot continue.
        if "blocked" in marks and not frames:
            return finish()
        nums = decode(frames)
        marks["emissions"].append([tick, nums])
        if not nums or len(set(nums)) != len(nums) or not remaining.issuperset(nums):
            marks["errors"].append([tick, "missing, repeated or invalid repair"])
            return finish()
        if sorted(nums) != group:
            marks["errors"].append([tick, "wrong set"])
        if "blocked" in marks:
            return finish()
        if not pending(tick):
            marks["errors"].append([tick, "early result"])
            return finish()
        remaining.difference_update(nums)
        if not remaining:
            break
    if remaining:
        marks["errors"].append([tick, "unrepaired blocks"])
        return finish()

    terminal = wire.coap_message(68, 0x5641, TOKEN, [], b"stored", non=True)
    if observe(tick+1, terminal):
        marks["errors"].append([tick+1, "unexpected transmit"])
    if "blocked" in marks:
        return finish()
    frames, marks["terminal"] = step("take", tick+1)
    if frames or marks["terminal"] != ["STORED"]:
        marks["errors"].append([tick+1, "caller result"])
    elif observe(tick+4001):
        marks["errors"].append([tick+4001, "transmit after collection"])
    return finish()
