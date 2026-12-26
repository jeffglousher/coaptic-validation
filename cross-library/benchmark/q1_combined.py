"""Observe the handoff from a NON Q-Block1 upload to a Q-Block2 reply."""
import qblock_verified as q
from qblock_verified import run as wire

from q1_continue import BODY, TOKEN, feedback, uint

PROFILE = "unprotected-app-q1-combined/1"
REPLY = bytes(17+3*i for i in range(48))
ERRORS = {
    "bad-request": (128, None, None, b""),
    "not-found": (132, None, None, b""),
    "plain-incomplete": (136, None, None, b""),
    "text-incomplete": (136, 0, None, b"denied"),
    "server-error": (160, None, None, b""),
    **{f"binary-{c}": (c, 42, 23, b"\x00\xffpayload"+bytes([c])) for c in (128, 132, 136, 160)},
}


def report(mid):
    return wire.coap_message(136, mid, TOKEN, [(12, uint(272))], b"\x15", non=True)


# Tick, datagram, source socket. Keep simultaneous stimuli one poll apart.
PROBES = {
    "clean": (),
    "duplicate": ((6100, feedback(9, 0x5100), 0),),
    "old-new-mid": ((6100, feedback(9, 0x5301), 0),),
    "last-set": ((6100, feedback(19, 0x5301), 0),),
    "report": (),
    "report-copy": ((6100, report(0x5201), 0),),
    "report-new-mid": ((6100, report(0x5302), 0),),
    "both": ((6100, feedback(19, 0x5301), 0), (6101, report(0x5302), 0)),
    "other-token": ((6100, feedback(19, 0x5301, token=b"unlinked"), 0),),
    "other-port": ((6100, feedback(19, 0x5301), 1),),
    "prefix-continue": ((6004, feedback(19, 0x5101), 0),),
    "prefix-report": ((6004, report(0x5201), 0),),
    "selected-continue": ((10007, feedback(19, 0x5101), 0),),
    "selected-report": ((10007, report(0x5201), 0),),
}
REPAIR_UPLOAD = {"report", "report-copy", "report-new-mid", "both", "prefix-report", "selected-report"}


def schedule():
    first = [[0, "combined", name] for name in (*PROBES, *ERRORS)]
    return first + first[::-1]


def fragment(n):
    opts = [(4, b"v1"), (12, uint(42)), (14, uint(37)), (28, uint(48)), (31, uint((8, 24, 32)[n]))]
    return wire.coap_message(68, 0x5400+n, TOKEN, opts, REPLY[n*16:n*16+16], non=True)


def terminal(case):
    code, fmt, age, data = ERRORS[case]
    opts = [(n, uint(v)) for n, v in ((12, fmt), (14, age)) if v is not None]
    return wire.coap_message(code, 0x5500, TOKEN, opts, data, non=True)


def snapshot(case, events):
    """Test the public caller's observation separately from the incoming wire."""
    success = case in PROBES
    code, fmt, age, data = (68, 42, 37, None) if success else ERRORS[case]
    if len(events) != 9 or events[:3] != [f"CODE Code({code})", "CALL "+TOKEN.hex(),
                                         "PEER true Some(NonConfirmable)"]:
        return False

    def value(n):
        return "None" if n is None else f"Some({n})"

    if events[4] != f"META {value(fmt)} {value(age)}":
        return False
    if success:
        # The snapshot may describe any of the three received datagrams.
        # Require the bytes and MID to come from that same datagram.
        for n in range(3):
            if events[3] == "MID "+value(0x5400+n):
                return events[5:] == ["ETAG 7631", "PAYLOAD 16 false true",
                                      "DATA "+REPLY[n*16:n*16+16].hex(), "BODY "+REPLY.hex()]
        return False
    return (events[3] == "MID "+value(0x5500) and
            events[5:] == ["ETAG absent", f"PAYLOAD {len(data)} false false", "DATA "+data.hex(), "BODY "])


class Stop(Exception):
    """Keep service failures separate from missing prerequisites."""


def judge(row, step):
    marks = dict(stage="upload", feedback=[], observed=[], blocks=[])
    try:
        exercise(row["case"], step, marks)
    except Stop as stop:
        status, reason = stop.args
        marks["blocked" if status == "INCOMPLETE" else "reason"] = reason
        return status, marks
    return "PASS", marks


def exercise(case, step, marks):
    mids = set()

    def require(ok, reason, status="FAIL"):
        if not ok:
            raise Stop(status, reason)

    def check_events(events):
        require("WRONG_PEER" not in events, "wrong destination")
        require(not any(e.startswith("BLOCK_ERROR ") for e in events), "block error")
        require(not events, "unclassified poll", "INCOMPLETE")

    def poll(tick, frame=None, channel=0):
        frames, events = step("poll", tick, frame, channel)
        check_events(events)
        return frames

    def collect(tick, pending=True):
        frames, events = step("take", tick)
        marks["observed"] = events
        require(not frames, "transmit on collection")
        if pending:
            require(events == ["PENDING"], "early completion")
        else:
            require(snapshot(case, events), "caller snapshot")

    def upload(tick, indexes, frames):
        grade = "INCOMPLETE" if not tick else "FAIL"
        require(len(frames) == len(indexes), "upload count", grade)
        for n, packet in zip(indexes, frames):
            want = {11: [b"sink"], 19: [uint(16*n+(14 if n < 23 else 6))],
                    31: [b"\x0e"], 60: [uint(len(BODY))], 292: [b"A"]}
            try:
                valid = (packet[:2] == b"\x58\x03" and packet[2:4] not in mids
                         and wire.packet_token(packet) == TOKEN
                         and q.envelope(packet) == (want, BODY[1024*n:1024*n+1024]))
            except (IndexError, KeyError, ValueError, AssertionError):
                valid = False
            require(valid, "upload fragment", grade)
            mids.add(packet[2:4])
            marks["blocks"].append(n)
        collect(tick)

    def inject(start, end):
        for tick, frame, channel in PROBES.get(case, ()):
            if start <= tick < end:
                marks["feedback"].append(tick)
                frames = poll(tick, frame, channel)
                require(frames in ([], [b"\x70\x00"+frame[2:4]]), "feedback response")
                collect(tick)

    first, events = step("start", 0)
    check_events(events)
    upload(0, range(10), first)
    upload(50, range(10, 20), poll(50, feedback(9, 0x5100)))
    upload(100, range(20, 24), poll(100, feedback(19, 0x5101)))
    if case in REPAIR_UPLOAD:
        marks["stage"] = "upload repair"
        upload(5100, [21], poll(5100, report(0x5201)))

    marks["stage"] = "reply prefix"
    require(not poll(6003, fragment(0)), "first fragment")
    collect(6003)
    inject(6004, 6006)
    require(not poll(6006, fragment(2)), "last fragment")
    collect(6006)
    if case in ERRORS:
        marks["stage"] = "terminal error"
        require(not poll(6100, terminal(case)), "error response")
        collect(6100, pending=False)
        require(not poll(10006), "transmit after error")
        return

    marks["stage"] = "gap"
    inject(6007, 10005)
    require(not poll(10005), "premature repair")
    collect(10005)
    frames = poll(10006)
    require(len(frames) == 1, "repair count")
    packet, = frames
    expected = wire.coap_message(3, int.from_bytes(packet[2:4], "big"), TOKEN,
                                 [(11, b"sink"), (31, b"\x10"), (292, b"A")], non=True)
    require(packet == expected and packet[2:4] not in mids, "repair request")
    collect(10006)
    marks["stage"] = "selected"
    inject(10007, 10008)
    require(not poll(10008, fragment(1)), "middle fragment")
    collect(10008, pending=False)
    require(not poll(14008), "transmit after completion")
