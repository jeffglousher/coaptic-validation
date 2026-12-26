"""Grade Q-Block2 reply recovery separately from a completed Q-Block1 PUT.

Imported by q1_cancel after the suite has selected its wire helpers. Each
case uses a new server process. The driver emulates loss after recording the
full reply, then requests only the omitted blocks on a controlled clock.
"""
import qblock_verified as q
from qblock_verified import run as wire

PROFILE = "unprotected-app-q1-reply/2"
UPLOAD = bytes(i % 251 for i in range(3000))
REPLY = b"0123456789abcdefABCDEFGHIJKLMNOPqrstuvwxyz!@#$%^"
TOKENS = (b"up-0", b"up-1", b"up-2")
ROUTES = {
    "plain": ([], [b"A"]),
    "query": ([(15, b"n=1"), (15, b"x=2")], [b"A"]),
    "tags": ([], [b"A", b"B"]),
    "combined": ([(15, b"n=1"), (15, b"x=2")], [b"A", b"B"]),
}
GAPS = {"none": [], "first": [0], "middle": [1], "last": [2], "both": [0, 2]}


def schedule():
    cases = [[0, "reply", f"{route}-{gap}-{kind}"]
             for route in ROUTES for gap in GAPS
             for kind in (("same", "fresh") if GAPS[gap] else ("same",))]
    return cases + list(reversed(cases))


def request(route, *, part=None, missing=None, token=None):
    query, tags = ROUTES[route]
    options = [(11, b"sink"), *query]
    if part is not None:
        mid = 0x6100 + part
        token = TOKENS[part]
        data = UPLOAD[1024*part:1024*(part+1)]
        options += [(19, bytes([(14, 30, 38)[part]])), (31, b"\x08"), (60, b"\x0b\xb8")]
    else:
        mid = 0x6110
        data = b""
        options += [(31, bytes([16*n]) if n else b"") for n in missing]
    options += [(292, tag) for tag in tags]
    return wire.coap_message(3, mid, token, options, data, non=True)


def check_train(packets, blocks, tokens, seen, *, repair=False):
    """Check each field, including the final M bit. Accept any arrival order."""
    if len(packets) != len(blocks):
        return "fragment count", None
    owner = None
    remaining = set(blocks)
    for packet in packets:
        try:
            if packet[:2] != b"\x54\x44" or packet[2:4] in seen:
                return "header or repeated MID", None
            seen.add(packet[2:4])
            token = wire.packet_token(packet)
            if token not in tokens or (owner is not None and token != owner):
                return "reply token", None
            owner = token
            opts, data = q.envelope(packet)
            selector = q.single(opts, 31, 3)
            n = int.from_bytes(selector, "big") >> 4
            if n not in remaining or selector != bytes([(8, 24, 32)[n]]):
                return "block number, M or SZX", None
            remaining.remove(n)
            if data != REPLY[16*n:16*(n+1)]:
                return "fragment bytes", None
            age = int.from_bytes(q.single(opts, 14, 4), "big")
            if not (33 if repair else 37) <= age <= 37:
                return "Max-Age", None
            expected = {4: [b"v1"], 12: [b"*"], 14: [bytes([age])],
                        28: [b"0"], 31: [selector]}
            if opts != expected:
                return "reply metadata", None
        except (ValueError, AssertionError, IndexError, KeyError):
            return "malformed reply", None
    return "", owner


def counter(step, tick, number):
    packet = wire.coap_message(1, 0x6200+number, bytes([0x71, number]), [(11, b"sink")])
    packets, events = step("poll", tick, packet, 1)
    if events or len(packets) != 1 or packets[0][:6] != b"\x62\x45"+packet[2:6]:
        return None
    try:
        opts, data = q.envelope(packets[0])
        if not opts and len(data) == 4:
            return int.from_bytes(data, "big")
    except (ValueError, AssertionError, IndexError, KeyError):
        pass
    return None


def judge(row, step):
    route, gap, kind = row["case"].split("-")
    missing = GAPS[gap]
    marks = {"omitted": missing, "selector": kind}
    writes = []
    packets = []
    for i in range(3):
        response, events = step("poll", i, request(route, part=i))
        packets.extend(response)
        writes.extend(events)
        if i < 2 and writes:
            return "FAIL", dict(marks, reason="effect before upload completion", part=i)
        if i < 2 and packets:
            return "INCOMPLETE", dict(marks, blocked="initial upload not accepted silently")
    for tick in (3, 4, 5):
        response, events = step("poll", tick)
        packets.extend(response)
        writes.extend(events)
    marks["exact_upload"] = writes == ["WRITE " + UPLOAD.hex()]
    marks["before"] = counter(step, 6, 0)
    seen = set()
    error, owner = check_train(packets, range(3), TOKENS, seen)
    marks["initial"] = error or "complete"
    if not marks["exact_upload"] or marks["before"] != 1:
        return "FAIL", dict(marks, reason="original write or external count")
    if error:
        return "FAIL", dict(marks, reason="initial reply")
    marks["owner"] = TOKENS.index(owner)
    selector = owner if kind == "same" else b"next"
    packet = request(route, missing=missing, token=selector) if missing else None
    packets, events = step("poll", 4005, packet)
    for tick in (4006, 4007, 4008):
        out, extra = step("poll", tick)
        packets.extend(out)
        events.extend(extra)
    error, _ = check_train(packets, missing, (selector,), seen, repair=True)
    marks["reply"] = error or ("recovered" if missing else "quiet")
    marks["extra_writes"] = [len(bytes.fromhex(e[6:])) for e in events if e.startswith("WRITE ")]
    marks["after"] = counter(step, 4009, 1)
    if events or marks["after"] != 1:
        return "FAIL", dict(marks, reason="handler effect or external count")
    if error:
        return "FAIL", dict(marks, reason="recovery reply")
    return "PASS", marks
