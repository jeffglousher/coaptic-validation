"""Bounded Q-Block1 repair admission with a controlled client clock."""
import qblock_verified as q
from qblock_verified import run as wire
from q1_continue import BODY, INTERVAL, TOKEN, uint

PROFILE = "unprotected-app-q1-repair-capacity/1"
CASES = ("single", "prefix", "fill", "overlap", "full", "partial", "delayed",
         "hold-full", "hold-partial")
ROLES = ("continue", "continue-distinct")
REPORT = 2 * INTERVAL + 4000
DUE = REPORT + INTERVAL


def schedule():
    first = [[0, role, "capacity-" + case] for case in CASES for role in ROLES]
    return first + first[::-1]


class Mismatch(Exception):
    """Confirmed endpoint behavior that disagrees with this service profile."""


class Unclassified(Exception):
    """Poll failure without an independently confirmed service fault."""


class MissingPrefix(Mismatch):
    """No usable upload or first repair set for the requested follow-up."""


def judge(row, step):
    case = row["case"].removeprefix("capacity-")
    if row["role"] not in ROLES or case not in CASES or row["case"] != "capacity-" + case:
        raise ValueError("unknown repair capacity case")
    distinct = row["role"] == "continue-distinct"
    marks = dict(emissions=[], reports=[], terminal=[])
    mids, tokens = set(), set()
    latest = None

    def report(mid, nums):
        # Every NUM in this profile fits in one CBOR byte.
        return wire.coap_message(136, mid, latest, [(12, uint(272))], bytes(nums), non=True)

    def inspect(frame, tick):
        nonlocal latest
        try:
            opts, data = q.envelope(frame)
            n = int.from_bytes(q.single(opts, 19, 3), "big") >> 4
            token = wire.packet_token(frame)
        except (ValueError, IndexError, AssertionError, KeyError) as exc:
            raise Mismatch(f"invalid block at {tick}") from exc
        want = {11: [b"sink"], 19: [uint(16*n + (14 if n < 23 else 6))],
                60: [uint(len(BODY))], 292: [b"A"]}
        if (n >= 24 or frame[:2] != b"\x58\x03" or opts != want
                or data != BODY[1024*n:1024*(n+1)]):
            raise Mismatch(f"wrong request or body at {tick}")
        if frame[2:4] in mids:
            raise Mismatch(f"reused MID at {tick}")
        if (distinct and token in tokens) or (not distinct and token != TOKEN):
            raise Mismatch(f"wrong token policy at {tick}")
        mids.add(frame[2:4])
        tokens.add(token)
        latest = token
        return n

    def poll(tick, expected=(), packet=None, *, terminal=False, settled=False):
        if packet and not terminal:
            marks["reports"].append([tick, list(q.envelope(packet)[1])])
        frames, events = step("poll" if tick else "start", tick, packet)
        if events:
            marks["event"] = [tick, events]
        if "WRONG_PEER" in events or any(e.startswith("BLOCK_ERROR ") for e in events):
            raise Mismatch(f"endpoint event at {tick}: {events}")
        # A poll error can explain absent traffic. It cannot erase an
        # observed malformed request, premature burst or incorrect set.
        numbers = [inspect(frame, tick) for frame in frames]
        if numbers or expected:
            marks["emissions"].append([tick, numbers])
        if events and len(numbers) == len(set(numbers)) and set(numbers) <= set(expected):
            raise Unclassified(f"unclassified event at {tick}: {events}")
        if sorted(numbers) != list(expected):
            raise MissingPrefix(f"expected {list(expected)} at {tick}, got {numbers}")
        if settled:
            return
        frames, marks["terminal"] = step("take", tick)
        if frames or marks["terminal"] != (["STORED"] if terminal else ["PENDING"]):
            raise MissingPrefix(f"caller result at {tick}")

    # Establish the client and its token policy before injecting feedback.
    try:
        for n in range(3):
            tick = n * INTERVAL
            if n:
                poll(tick - 1)
            poll(tick, range(10*n, min(24, 10*n+10)))
        poll(REPORT - 1)
    except (MissingPrefix, Unclassified) as exc:
        marks["blocked"] = f"initial upload: {exc}"
        return "INCOMPLETE", marks
    except Mismatch as exc:
        marks["error"] = str(exc)
        return "FAIL", marks

    try:
        if case == "single":
            poll(REPORT, range(10, 20), report(0x5640, range(10, 20)))
            poll(DUE - 1)
            poll(DUE)
        else:
            # A failure of the first mixed report is measured once in
            # 'prefix'. It cannot establish the setup for a second input.
            try:
                poll(REPORT, [9], report(0x5640, range(9, 19)))
                poll(REPORT + 1999)
                poll(REPORT + 2000)
            except MissingPrefix as exc:
                if case == "prefix":
                    raise
                marks["blocked"] = f"initial repair: {exc}"
                return "INCOMPLETE", marks
            fit = case in ("fill", "overlap", "full", "hold-full")
            if fit:
                poll(DUE - 2, packet=report(0x5641, [18, 19] if case == "overlap" else [19]))
            retry = None
            if case in ("full", "partial", "hold-full", "hold-partial"):
                lost = [4] if case.endswith("full") else [19, 20]
                retry = report(0x5642, lost)
            poll(DUE - 1, packet=retry)
            poll(DUE, range(10, 20 if fit else 19))

        end = DUE
        if case in ("full", "partial", "delayed", "hold-full", "hold-partial"):
            # Check for an unintended queued tail before reusing the
            # refused datagram verbatim, including the original token and MID.
            end += INTERVAL
            poll(end - 1)
            poll(end)
            end += 1
            if case.startswith("hold-"):
                poll(end)
            elif case == "delayed":
                poll(end, [19], report(0x5641, [19]))
            elif case == "full":
                poll(end, [4], retry)
            else:
                poll(end, [19], retry)
            if case in ("partial", "hold-partial"):
                poll(end + 2000)
                poll(end + INTERVAL - 1)
                end += INTERVAL
                poll(end, [20] if case == "partial" else [])
        poll(end + 1, packet=wire.coap_message(68, 0x5643, latest, [], b"stored", non=True),
             terminal=True)
        poll(end + 4001, settled=True)
    except Unclassified as exc:
        marks["blocked"] = str(exc)
        return "INCOMPLETE", marks
    except Mismatch as exc:
        marks["error"] = str(exc)
        return "FAIL", marks
    return "PASS", marks
