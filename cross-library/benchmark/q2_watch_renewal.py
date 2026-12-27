"""Unprotected NON Observe renewal while a Q-Block2 repair is outstanding."""
from itertools import product
import re

from qblock_verified import run as wire

PROFILE = "unprotected-app-observe-renewal/1"
TOKEN = b"q1tokens"
A, B, C = (bytes(range(i, i+48)) for i in (0, 48, 96))


def schedule():
    cases = [[0, "watch", ["renewal", start, action, gap, arrival]]
             for start, gap, action, arrival in product(
                 (0, 589000), (0, 1), ("renew", "replace"),
                 ("absent", "before", "during", "after", "decline"))]
    return cases + cases[::-1]


def uint(number):
    return number.to_bytes((number.bit_length()+7)//8, "big")


def content(mid, token, tag, body, serial, block, age=60):
    opts = [(4, tag)]
    if serial is not None:
        opts.append((6, uint(serial)))
    opts.extend([(12, b"*"), (14, uint(age))])
    if block is not None:
        opts.extend([(28, uint(len(body))), (31, uint(block*16 + (8 if block < 2 else 0)))])
        body = body[16*block:16*(block+1)]
    return wire.coap_message(69, mid, token, opts, body, non=True)


def delivered(mid, token, tag, body, serial, tick, age=60):
    large = len(body) > 16
    sequence = "None" if serial is None else f"Some({serial})"
    return ["CODE Code(69)", "CALL "+token.hex(), "PEER true Some(NonConfirmable)",
            f"MID Some({mid})", f"META Some(42) Some({age})", "ETAG "+tag.hex(),
            f"PAYLOAD {len(body[:16])} false {str(large).lower()}", f"AT Some({tick})",
            "SERIAL "+sequence, "DATA "+body[:16].hex(), "BODY "+(body.hex() if large else "")]


def judge(row, step):
    _, start, action, gap, arrival = row["case"]
    faults = []
    marks = dict(faults=faults, receipts=[])
    mids = set()
    repair = None

    def call(cmd, offset, held, packet=None, expect=None, request=None):
        tick = start+offset
        frames, lines = step(cmd, tick, packet)
        index = len(marks["receipts"])
        wrong = lines[-1:] == ["WRONG_PEER"]
        if wrong:
            faults.append([index, "wrong peer"])
            lines = lines[:-1]
        slot = re.fullmatch(r"SLOT ([01]) NEXT (?:None|Some\(\d+\))", lines[-1] if lines else "")
        if not slot:
            raise ValueError("missing renewal receipt")
        marks["receipts"].append([cmd, tick, lines])
        if int(slot[1]) != held:
            faults.append([index, "slot"])
        if lines[:-1] != (expect or []):
            faults.append([index, "application"])
        if request is None:
            if frames:
                faults.append([index, "unexpected send"])
            return None
        if lines[:-1] and lines[0].startswith("REFUSED "):
            faults.append([index, lines[0]])
            return None
        if wrong or len(frames) != 1:
            faults.append([index, "missing or extra "+request])
            return None
        frame = frames[0]
        token = frame[4:4+(frame[0] & 15)]
        mid = int.from_bytes(frame[2:4], "big")
        if request == "repair":
            opts = [(11, b"data"), (31, uint(gap*16))]
            valid = True
        else:
            opts = [(6, b""), (11, b"data"), (31, b"\x0e")]
            valid = token not in (TOKEN, repair) if request == "replace" else token == TOKEN
        if (mid in mids or not 1 <= len(token) <= 8 or not valid
                or frame != wire.coap_message(1, mid, token, opts, non=True)):
            faults.append([index, "invalid "+request])
            return None
        mids.add(mid)
        return token

    def blocked(reason):
        marks["blocked"] = reason
        return "FAIL", marks

    if call("first", 0, 0, request="registration") is None:
        return blocked("registration required")
    for part in range(3):
        call("poll", 2, 1, content(4000+part, TOKEN, b"A", A, 0, part, 1))
        if part != 2:
            call("read", 2, 1, expect=["PENDING"])
    call("read", 2, 0, expect=delivered(4000, TOKEN, b"A", A, 0, start+2, 1))
    call("read", 2, 0, expect=["PENDING"])
    for part in range(3):
        if part != gap:
            call("poll", 7020, 1, content(4010+part, TOKEN, b"B", B, 1, part))
            call("read", 7020, 1, expect=["PENDING"])
    repair = call("poll", 11020, 1, request="repair")
    if repair is None:
        return blocked("verified missing-block request required")
    call("read", 11020, 1, expect=["PENDING"])
    current = call(action, 11502, 0, request=action)
    if current is None:
        return blocked("verified new request required")

    call("read", 11502, 0, expect=["PENDING"])
    # Without a distinct repair token, an ordinary first block of B can
    # equally answer either request. A fresh server MID cannot resolve it.
    ambiguous = repair == current and arrival in ("before", "decline")
    prior_faults = bool(faults)

    def delayed(tick, held):
        # A solicited repair has no Observe option, even when its token is reused.
        call("poll", tick, held, content(4010+gap, repair, b"B", B, None, gap))
        call("read", tick, held, expect=["PENDING"])

    if arrival == "before":
        delayed(11503, 0)
    decline = arrival == "decline"
    tag, body, serial = (b"B", B, None) if decline else (b"C", C, 2)
    for part, tick in enumerate((11504, 11506, 11507)):
        if part == 1 and arrival == "during":
            delayed(11505, 1)
        call("poll", tick, 1, content(4200+part, current, tag, body, serial, part))
        if part != 2:
            call("read", tick, 1, expect=["PENDING"])
    call("read", 11507, 0, expect=delivered(4200, current, tag, body, serial, start+11504))
    call("read", 11507, 0, expect=["PENDING"])
    if arrival == "after":
        delayed(11508, 0)
    if not decline:
        call("poll", 11510, 0, content(4300, current, b"D", b"next", 3, None))
        call("read", 11510, 0, expect=delivered(4300, current, b"D", b"next", 3, start+11510))
        call("read", 11510, 0, expect=["PENDING"])
    call("poll", 15512, 0)
    call("read", 15512, 0, expect=["PENDING"])
    if ambiguous:
        marks["ambiguity"] = "repair and renewal share a token, first B response cannot be attributed"
        # Ambiguity concerns attribution of the received block. Independent
        # violations of the outbound contract still fail the trial.
        if not prior_faults and all(reason in ("slot", "application") for _, reason in faults):
            return "INCONCLUSIVE", marks
    return ("FAIL" if faults else "PASS"), marks
