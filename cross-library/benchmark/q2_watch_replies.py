"""Ordinary responses during an Observe repair, with positive and terminal controls."""
from itertools import product
import re

from qblock_verified import run as wire
from q2_watch_renewal import B, TOKEN, content, delivered, uint

PROFILE = "unprotected-app-observe-repair-replies/1"


def schedule():
    cases = [[0, "watch", ["repair-reply", gap, kind]] for gap, kind in product(
        (0, 1), ("absent", "repair", "ordinary-content", "ordinary-error", "registration-error"))]
    return cases + cases[::-1]


def judge(row, step):
    _, gap, kind = row["case"]
    faults = []
    marks = dict(faults=faults, receipts=[])
    mids = set()

    def call(cmd, tick, packet=None, expect=None, request=None, reset=None):
        frames, lines = step(cmd, tick, packet)
        index = len(marks["receipts"])
        marks["receipts"].append([cmd, tick, lines])
        wrong = lines[-1:] == ["WRONG_PEER"]
        if wrong:
            faults.append([index, "wrong peer"])
            lines = lines[:-1]
        if not lines or not re.fullmatch(r"SLOT [01] NEXT (?:None|Some\(\d+\))", lines[-1]):
            raise ValueError("missing reply control receipt")
        if lines[:-1] != (expect or []):
            faults.append([index, "application"])
        if request is None:
            if frames and (reset is None or frames != [reset]):
                faults.append([index, "unexpected send"])
            return None
        if wrong or len(frames) != 1 or lines[:-1]:
            faults.append([index, "missing or invalid "+request])
            return None
        frame = frames[0]
        mid = int.from_bytes(frame[2:4], "big")
        token = frame[4:4+(frame[0] & 15)]
        opts = ([(6, b""), (11, b"data"), (31, b"\x0e")] if request == "registration"
                else [(11, b"data"), (31, uint(gap*16))])
        if (not 1 <= len(token) <= 8 or mid in mids or (request == "registration" and token != TOKEN)
                or frame != wire.coap_message(1, mid, token, opts, non=True)):
            faults.append([index, "invalid "+request])
            return None
        mids.add(mid)
        return token

    def read(tick, result=None):
        if result is not None:
            call("read", tick, expect=result)
        call("read", tick, expect=["PENDING"])

    if call("first", 0, request="registration") is None:
        marks["blocked"] = "registration required"
        return "FAIL", marks
    call("poll", 2, content(4000, TOKEN, b"A", b"init", 0, None))
    read(2, delivered(4000, TOKEN, b"A", b"init", 0, 2))
    for part in range(3):
        if part != gap:
            call("poll", 7020, content(4010+part, TOKEN, b"B", B, 1, part))
            read(7020)
    repair = call("poll", 11020, request="repair")
    if repair is None:
        marks["blocked"] = "verified missing-block request required"
        return "FAIL", marks
    read(11020)
    if repair == TOKEN and kind not in ("absent", "repair"):
        # An untagged reply on this token cannot distinguish the two requests.
        marks["blocked"] = "ordinary response requires a distinct repair token"
        return ("FAIL" if faults else "INCONCLUSIVE"), marks

    terminal = kind == "registration-error"
    result = None
    if kind == "repair":
        packet = content(4010+gap, repair, b"B", B, None, gap)
        first = 1-gap
        result = delivered(4010+first, TOKEN, b"B", B, 1, 7020)
        result[-2] = "DATA "+B[first*16:first*16+16].hex()
    elif kind == "absent":
        packet = None
    elif kind == "ordinary-content":
        packet = wire.coap_message(69, 4100, repair, [(12, b"*")], b"plain", non=True)
    else:
        packet = wire.coap_message(132, 4100, TOKEN if terminal else repair, [], b"", non=True)
        if terminal:
            result = ["CODE Code(132)", "CALL "+TOKEN.hex(), "PEER true Some(NonConfirmable)",
                      "MID Some(4100)", "META None None", "ETAG absent", "PAYLOAD 0 false false",
                      "AT Some(11021)", "SERIAL None", "DATA ", "BODY "]
    call("poll", 11021, packet)
    read(11021, result)
    read(11022)
    for seq, tag in ((2, b"C"), (3, b"D")):
        tick, mid = 11021+seq, 4200+seq
        packet = content(mid, TOKEN, tag, tag*4, seq, None)
        reset = b"\x70\x00"+mid.to_bytes(2, "big") if terminal else None
        call("poll", tick, packet, reset=reset)
        read(tick, None if terminal else delivered(mid, TOKEN, tag, tag*4, seq, tick))
        if terminal:
            read(tick)
    call("cancel", 11025, expect=["CANCEL "+str(not terminal).lower()])
    return ("FAIL" if faults else "PASS"), marks
