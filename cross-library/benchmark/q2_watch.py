"""NON Q-Block2 notifications competing for one partial receive body."""
from itertools import permutations
import re

from qblock_verified import run as wire

PROFILE = "unprotected-app-q2-observe-replacement/1"
TOKEN = b"q1tokens"


def schedule():
    orders = [[0, "watch", [arm, old, list(order)]]
              for arm in ("refresh", "wrap", "changed", "short", "retire")
              for old in range(3) for order in permutations(range(3))]
    return orders + orders[::-1]


def body(tag):
    return bytes((i*11+tag) % 251 for i in range(48))


def fragment(start, block, sequence, age, tag):
    data = body(tag)
    serial = sequence.to_bytes(3, "big").lstrip(b"\x00")
    opts = [(4, bytes([tag])), (6, serial), (12, b"*"), (14, bytes([age])),
            (28, b"\x30"), (31, bytes([(8, 24, 32)[block]]))]
    return wire.coap_message(69, start+block, TOKEN, opts, data[16*block:16*(block+1)], non=True)


def judge(row, step):
    arm, old, (a, b, c) = row["case"]
    short = arm in ("short", "retire")
    before, after = (0xffffff, 0) if arm == "wrap" else (1, 2)
    age, previous = (1, 2) if short else (2, 1)
    tag = 8 if arm == "changed" else 7
    limit = 900 + age*1000
    faults = []
    marks = dict(faults=faults, deadline_ms=limit, receipts=[])

    def expect(ok, why):
        if not ok and why not in faults:
            faults.append(why)

    def command(name, tick, held, due, packet=None, lines=()):
        frames, output = step(name, tick, packet)
        if output and output[-1] == "WRONG_PEER":
            expect(False, f"wrong peer at {tick}")
            output = output[:-1]
        if name == "first" and len(frames) == 1:
            mid = int.from_bytes(frames[0][2:4], "big")
            opts = [(6, b""), (11, b"data"), (31, b"\x0e")]
            expect(frames[0] == wire.coap_message(1, mid, TOKEN, opts, non=True), "registration")
        else:
            expect(not frames and name != "first", f"wire at {tick}")
        match = re.fullmatch(r"SLOT ([01]) NEXT (?:None|Some\((\d+)\))", output[-1] if output else "")
        if not match:
            raise ValueError("missing Observe receipt")
        occupied = int(match[1])
        wake = None if match[2] is None else int(match[2])
        marks["receipts"].append([name, tick, occupied, wake, output[:-1]])
        expect(occupied == held, f"slot at {tick}")
        if name != "first":
            expect(wake == due, f"timer at {tick}")
        expect(output[:-1] == list(lines), f"{name} result at {tick}")

    def stale(n):
        return fragment(200, n, before, previous, 7)

    def fresh(n):
        return fragment(220, n, after, age, tag)

    command("first", 0, 0, None)
    command("poll", 2, 1, 2 + previous*1000, stale(old))
    command("poll", 900, 1, limit, fresh(a))
    command("poll", 925, 1, limit, stale((old+1) % 3))
    command("poll", 975, 1, limit, fresh(a))
    # A stale fragment plus a repeated datagram must not produce a response.
    command("read", 976, 1, limit, lines=["PENDING"])
    if not short:
        command("poll", 1002, 1, limit)
    command("poll", 1100, 1, limit, fresh(b))
    command("read", 1101, 1, limit, lines=["PENDING"])
    command("poll", limit-2, 1, limit)
    command("read", limit-2, 1, limit, lines=["PENDING"])
    if arm != "retire":
        command("poll", limit-1, 1, limit, fresh(c))
        data = body(tag)
        result = ["CODE Code(69)", "CALL "+TOKEN.hex(), "PEER true Some(NonConfirmable)",
                  f"MID Some({220+a})", f"META Some(42) Some({age})", f"ETAG {tag:02x}",
                  "PAYLOAD 16 false true", "AT Some(900)", f"SERIAL Some({after})",
                  "DATA "+data[16*a:16*(a+1)].hex(), "BODY "+data.hex()]
        command("read", limit-1, 0, limit, lines=result)
        # Polling at expiry could discard a second, already queued response.
        command("read", limit-1, 0, limit, lines=["PENDING"])
    command("poll", limit, 0, None)
    command("read", limit+1, 0, None, lines=["PENDING"])
    command("cancel", limit+2, 0, None, lines=["CANCEL true"])
    return ("FAIL" if faults else "PASS"), marks
