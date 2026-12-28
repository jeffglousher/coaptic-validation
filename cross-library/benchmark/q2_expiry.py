"""Bounded service checks for Reset ownership across NON expiry and MID reuse."""
import re

from q2_notify import Client, STREAM, wire

PROFILE = "app-q2-notify-expiry/1"
LIVE = "144999"
AGES = (LIVE, "145000", "145001", "247000")
CONTROLS = ("silent", "unrelated", "foreign-0", "foreign-1")
MODES = ("expiry-unprotected", "expiry-protected")


def schedule():
    cases = [[0, role, f"{age}-{target}"]
             for age in (*AGES, "reuse") for role in MODES
             if age != "reuse" or role == "expiry-unprotected"
             for target in (*CONTROLS, "own-0", "own-1")]
    return cases + cases[::-1]


def assess(rows):
    """Require same-image, same-mode, same-order controls for each matching Reset."""
    half = len(schedule()) // 2
    passed = {(r["binary"], r["role"], i // half, r["case"])
              for i, r in enumerate(rows) if r["status"] == "PASS"}
    result = []
    for i, row in enumerate(rows):
        age, target = row["case"].split("-", 1)
        if target.startswith("own-") and row["status"] == "PASS":
            needed = [f"{age}-{c}" for c in CONTROLS]
            if age != LIVE:
                # Keeping a relation alive proves little if the same image
                # also ignores every matching Reset while the ID is live.
                needed += [f"{LIVE}-{c}" for c in (*CONTROLS, target)]
            missing = [c for c in needed
                       if (row["binary"], row["role"], i // half, c) not in passed]
            if missing:
                row = dict(row, raw_status="PASS", status="INCOMPLETE", missing_controls=missing)
        result.append(row)
    return result


class DeliveryFault(ValueError):
    """A confirmed response disagrees with the requested representation."""


def blocks(client, binding, frames, version, protected):
    if len(frames) != 2:
        raise DeliveryFault("missing or extra block")
    mids = []
    for n, raw in enumerate(frames):
        try:
            outer, inner = client.decode(raw, binding)
        except Exception as exc:
            raise ValueError("unconfirmed response") from exc
        options = [(int(o.number), o.encode()) for o in inner.opt.option_list()]
        payload = bytes([165]) * 32 if version else bytes(range(n*32, n*32+32))
        if (outer.token != STREAM or int(outer.mtype) != 1 or int(inner.code) != 69
                or inner.payload != payload or outer.mid in mids
                or [k for k, _ in options] != [4, 6, 14, 28, 31]):
            raise DeliveryFault("wrong envelope, payload or options")
        opts = dict(options)
        if (opts[4] != (b"v1" if version else b"v0") or opts[14] != b"\x02\x58"
                or opts[28] != b"\x40" or opts[31] != (b"\x11" if n else b"\x09")
                or (not protected and opts[6] != (b"\x01" if version else b""))):
            raise DeliveryFault("wrong block metadata")
        mids.append(outer.mid)
    return mids


def judge(row, step):
    age, target = row["case"].split("-", 1)
    protected = row["role"] == "expiry-protected"
    client = Client(protected)
    request, binding = client.get(101, STREAM, 0, register=True)

    wrong_peer, unknown = [], []

    def poll(cmd, tick, packet=None, port=0, effects=()):
        frames, events = step(cmd, tick, packet, port)
        if events and events[-1] == "WRONG_PEER":
            wrong_peer.append(tick)
            events = events[:-1]
        deadline = re.fullmatch(r"NEXT (?:None|Some\((0|[1-9][0-9]{0,19})\))", events[-1]) if events else None
        if not deadline or (deadline[1] and int(deadline[1]) >= 2**64):
            unknown.append([tick, "invalid scheduler receipt"])
        if events[:-1] != list(effects):
            unknown.append([tick, "unconfirmed poll or cycle"])
        return frames

    marks = dict(original=[], reused=[], changed=[], unknown=unknown)

    def fail(reason):
        return "FAIL", dict(marks, fault=reason)

    if poll("register", 0, request, effects=["OFFER true"]):
        return fail("unexpected immediate reply")
    initial = poll("complete", 1)
    if wrong_peer:
        return fail("wrong peer")
    try:
        mids = blocks(client, binding, initial, 0, protected)
    except DeliveryFault as exc:
        return fail(str(exc))
    marks["original"] = mids
    if age == "reuse":
        if protected or mids[1] != (mids[0] + 1) % 65536:
            raise ValueError("unexpected allocation profile")
        first = (mids[1] + 1) % 65536
        for start in range(0, 65534, 4096):
            receipt = f"CYCLE {first} {start} {min(start+4096, 65534)}"
            if poll("cycle", 2, effects=[receipt]):
                return fail("traffic during filler exchanges")
        # Same remote address and port. Require both exact new responses
        # before a Reset can count as targeting an actually reused ID.
        for n, mid in enumerate(mids):
            token = b"new" + bytes([n])
            packet = wire.coap_message(1, 102+n, token, [(11, b"temp")], non=True)
            frames = poll("poll", 247002+n, packet)
            if wrong_peer:
                return fail("wrong peer")
            if frames != [b"\x54\x45" + mid.to_bytes(2, "big") + token + b"\xffx"]:
                return "INCOMPLETE", dict(marks, blocked="reuse not observed")
            marks["reused"].append(mid)
        tick = 247004
    else:
        tick = 1 + int(age)

    packet = None
    if target != "silent":
        if target == "unrelated":
            mid = next(i for i in range(3) if i not in mids)
        else:
            mid = mids[int(target[-1])]
        packet = b"\x70\x00" + mid.to_bytes(2, "big")
        marks["reset_mid"] = mid
    silent = age == LIVE and target.startswith("own-")
    marks["expect_changed"] = not silent
    if poll("poll", tick, packet, int(target.startswith("foreign-"))):
        return fail("traffic at Reset step")
    frames = poll("signal", tick+5000)
    if wrong_peer:
        return fail("wrong peer")
    if silent and frames:
        return fail("unexpected delivery")
    if frames:
        try:
            marks["changed"] = blocks(client, binding, frames, 1, protected)
        except DeliveryFault as exc:
            return fail(str(exc))
        if age != "247000" and set(mids) & set(marks["changed"]):
            return fail("premature MID reuse")
    if poll("poll", tick+10000):
        return fail("unexpected later traffic")
    # A bad receipt cannot hide witnessed traffic, or prove silence.
    if unknown:
        return "INCOMPLETE", marks
    if not silent and not frames:
        return fail("missing delivery")
    return "PASS", marks
