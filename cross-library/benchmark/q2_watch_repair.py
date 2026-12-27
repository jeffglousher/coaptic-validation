"""One outstanding Q-Block2 repair across a newer Observe notification."""
from itertools import product
import re

from qblock_verified import run as wire

PROFILE = "unprotected-app-observe-repair/2"
TOKEN = b"q1tokens"
A = bytes(range(48))
B = bytes(range(48, 96))
C = b"next C"


def schedule():
    cases = []

    def add(fmt, times, arrivals):
        for when, first, repair, queued in product(times, (0, 2), arrivals, (False, True)):
            cases.append([0, "watch", ["repair", fmt, when, first, repair, queued]])

    add("short", (4004, 5003), ("during", "omit"))
    for first in (0, 2):
        cases.append([0, "watch", ["repair", "short", 4005, first, "timely", False]])
    for fmt in ("plain", "block", "qblock"):
        add(fmt, (4004, 5003), ("during", "omit"))
    add("continue", (4004, 5002, 5003), ("omit", "during", "after"))
    return cases + cases[::-1]


def original(block, token):
    opts = [(4, b"A")]
    if block != 1:  # A solicited repair carries no Observe option.
        opts.append((6, b"\x01"))
    opts.extend([(12, b"*"), (14, b"\x05"), (28, b"\x30"), (31, bytes([(8, 24, 32)[block]]))])
    return wire.coap_message(69, 810+block, token, opts, A[16*block:16*(block+1)], non=True)


def replacement(fmt):
    opts = [(4, b"B"), (6, b"\x02"), (12, b"*"), (14, b"\x05")]
    if fmt == "short":
        return wire.coap_message(69, 822, TOKEN, opts, b"newer plain B", non=True)
    if fmt in ("block", "continue"):
        opts.append((23, b"\x02" if fmt == "block" else b"\x08"))
    opts.append((28, b"\x20" if fmt == "continue" else b"\x30"))
    if fmt == "qblock":
        opts.append((31, b"\x02"))
    return wire.coap_message(69, 822, TOKEN, opts, B[:16] if fmt == "continue" else B, non=True)


def delivered(sequence, tick, data, body=b"", mid=None):
    return ["CODE Code(69)", "CALL "+TOKEN.hex(), "PEER true Some(NonConfirmable)",
            f"MID Some({mid if mid is not None else 820+sequence})", "META Some(42) Some(5)",
            f"ETAG {64+sequence:02x}", f"PAYLOAD {len(data)} false {str(bool(body)).lower()}",
            f"AT Some({tick})", f"SERIAL Some({sequence})", "DATA "+data.hex(), "BODY "+body.hex()]


def judge(row, step):
    _, fmt, tick, first, repair, queued = row["case"]
    faults = []
    marks = dict(faults=faults, receipts=[])
    mids = set()
    repair_token = None

    def command(action, now, slots, due, packet=None, results=None, request=None):
        frames, lines = step(action, now, packet)
        index = len(marks["receipts"])

        def fail(reason):
            faults.append([index, reason])

        wrong = lines[-1:] == ["WRONG_PEER"]
        if wrong:
            fail("wrong peer")
            lines = lines[:-1]
        match = re.fullmatch(r"SLOT ([01]) NEXT (?:None|Some\((\d+)\))", lines[-1] if lines else "")
        if not match:
            raise ValueError("missing Observe receipt")
        held = int(match[1])
        wake = int(match[2]) if match[2] else None
        marks["receipts"].append([action, now, held, wake, lines[:-1]])
        if slots is not None and held not in slots:
            fail("slot")
        if slots is not None and action != "first" and wake != due:
            fail("wake")
        if lines[:-1] not in (results or [[]]):
            fail("application")
        if request is None:
            if frames:
                fail("unexpected send")
            return None
        if wrong or len(frames) != 1:
            fail("missing or extra request")
            return None
        frame = frames[0]
        mid = int.from_bytes(frame[2:4], "big")
        token = frame[4:4+(frame[0] & 15)]
        ordinary = request == "classic"
        opts = [(11, b"data"), (23 if ordinary else 31, b"\x10")]
        if request == "registration":
            opts = [(6, b""), (11, b"data"), (31, b"\x0e")]
        # The repair is a separate request (RFC 9177 sections 4.5 and 6).
        # A delayed reply must remain distinguishable from the classic follow-up.
        valid_token = (request == "repair" or (request == "registration" and token == TOKEN)
                       or (ordinary and token not in (TOKEN, repair_token)))
        if (mid in mids or not 1 <= len(token) <= 8 or not valid_token
                or frame != wire.coap_message(1, mid, token, opts, non=True)):
            fail("invalid "+request)
            return None
        mids.add(mid)
        return token

    def check(now, wake, values, held=(0,)):
        command("read", now, held, wake, results=values)

    pending = [["PENDING"]]
    command("first", 0, (0,), None, request="registration")
    command("poll", 2, (1,), 4002, original(first, TOKEN))
    command("poll", 3, (1,), 4003, original(2-first, TOKEN))
    repair_token = command("poll", 4003, (1,), 5002, request="repair")
    if faults:
        marks["blocked"] = "replacement requires a partial response and verified missing-block request"
        return "FAIL", marks

    missing = original(1, repair_token)
    if repair == "timely":
        command("poll", 4004, (1,), 5002, missing)
        check(4004, 5002, [delivered(1, 2, A[first*16:first*16+16], A, 810+first)])
        check(4004, 5002, pending)
    multi = fmt == "continue"
    if tick == 5003 and not multi:
        command("poll", 5002, (0,), None)
    due = tick+5000
    if multi:
        complete = tick+2
        token = command("poll", tick, (1,), due, replacement(fmt), request="classic")
        marks["follow_up"] = token is not None
        if token is None:
            # Admission already failed. No completion or storage deadline is
            # attributable to a response we did not send.
            marks["blocked"] = "second response withheld without a valid classic request"
            check(tick, None, pending, None)
            for offset in (1, 2, 3):
                inject = (offset == 1 and repair == "during") or (offset == 3 and repair == "after")
                command("poll", tick+offset, None, None, missing if inject else None)
                check(tick+offset, None, pending, None)
        else:
            check(tick, due, pending, (1,))
            command("poll", tick+1, (1,), due, missing if repair == "during" else None)
            check(tick+1, due, pending, (1,))
            opts = [(4, b"B"), (12, b"*"), (14, b"\x05"), (23, b"\x10"), (28, b"\x20")]
            final = wire.coap_message(69, 824, token, opts, B[16:32], non=True)
            command("poll", tick+2, (1,), due, final)
            expected = [delivered(2, tick, B[:16], B[:32])]
    else:
        data = b"newer plain B" if fmt == "short" else B
        expected = [delivered(2, tick, data)]
        if fmt in ("block", "qblock"):
            expected.append(delivered(2, tick, data, data))
        command("poll", tick, (0, 1) if len(expected) == 2 else (0,), due, replacement(fmt))
        complete = tick
    if not multi or marks["follow_up"]:
        if not queued:
            check(complete, due, expected)
            check(complete, due, pending)
        late = repair == ("after" if multi else "during")
        command("poll", complete+1, (0, 1) if queued and fmt in ("block", "qblock", "continue") else (0,),
                due, missing if late else None)
        if queued:
            check(complete+1, due, expected)
            check(complete+1, due, pending)
        check(complete+2, due, pending)
    now = complete+3
    last = wire.coap_message(69, 823, TOKEN, [(4, b"C"), (6, b"\x03"), (12, b"*"), (14, b"\x05")],
                             C, non=True)
    command("poll", now, (0,), now+5000, last)
    check(now, now+5000, [delivered(3, now, C)])
    check(now+1, now+5000, pending)
    command("cancel", now+2, (0,), None, results=[["CANCEL true"]])
    return ("FAIL" if faults else "PASS"), marks
