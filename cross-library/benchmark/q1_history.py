"""Full-capacity NON Q-Block1 uploads against a scripted receiving peer."""
import qblock_verified as q
from qblock_verified import run as wire

PROFILE = "unprotected-app-q1-report-history/1"
ID_PROFILE = "unprotected-app-q1-report-ids/1"
MATCH_PROFILE = "unprotected-app-q1-report-match/1"
# Repeat a lost repair request from the same peer. Only the second MID varies.
MATCH_IDS = {"match-exact": 0xffff, "match-upper": 0x00ff,
             "match-lower": 0xff00, "match-both": 0x0000}
# The last two also occur across adjacent byte pairs in the first three IDs.
REPORT_IDS = (0xfffe, 0xffff, 0x0000, 0x0001, 0xfeff, 0xff00)
ID_CASES = {f"ids-{group}-{slot}": (group, slot)
            for group in ("five", "cross") for slot in ("none", *range(len(REPORT_IDS)))}
BODY = bytes(i % 251 for i in range(32768))
FRESH_BODY = bytes([165])*3000
TOKEN = b"q1tokens"
NEXT = b"newtoken"
INTERVAL = 2625
CASES = ("valid", "no-continue", "stale", "stale-new", "future", "stale-future",
         "single", "immediate", "five", "five-repeat", "cross", "cross-repeat",
         "lost-repair", "lost-duplicate", "cancel", "tail-repeat")


def schedule(*, report_ids=False, report_match=False):
    if report_ids and report_match:
        raise ValueError("separate report schedules")
    names = MATCH_IDS if report_match else ID_CASES if report_ids else CASES
    cases = [[0, "continue", "history-"+name] for name in names]
    return cases + cases[::-1]


def uint(n):
    return n.to_bytes((n.bit_length()+7)//8, "big")


def feedback(n):
    return wire.coap_message(95, 0x5100+n, TOKEN, [(19, uint(16*n+14))], non=True)


def report(n, mid):
    cbor = bytes([n]) if n < 24 else bytes([24, n])
    return wire.coap_message(136, mid, TOKEN, [(12, uint(272))], cbor, non=True)


class Stop(Exception):
    """No longer possible to exercise the next scheduled stimulus."""


def judge(row, step):
    case = row["case"].removeprefix("history-")
    report_ids = None
    replay_slot = 0 if case in ("five-repeat", "cross-repeat") else "none"
    if case in MATCH_IDS:
        report_ids = (0xffff, MATCH_IDS[case])
        case = "lost-duplicate" if report_ids[0] == report_ids[1] else "lost-repair"
    elif case in ID_CASES:
        report_ids = REPORT_IDS
        case, replay_slot = ID_CASES[case]
    if case not in CASES:
        raise ValueError("unknown history control")
    errors, tx, writes, probes = [], [], [], []
    marks = dict(errors=errors, transmissions=tx, peer_writes=writes, probes=probes, due=[],
                 terminal="uncollected", fresh="unstarted")
    mids = set()
    received = {}
    cross = case in ("cross", "cross-repeat")
    six = case in ("five", "five-repeat") or cross
    gaps = set()
    if six:
        gaps = {1, 2, 3, 4, 5, 6} if not cross else {1, 11, 12, 13, 14, 15}
    elif case in ("single", "immediate", "cancel"):
        gaps = {1}
    elif case in ("tail-repeat", "lost-repair", "lost-duplicate"):
        gaps = {30}

    def fail(t, reason):
        errors.append([t, reason])
        raise Stop

    def check(action, t, event):
        packets, events = step(action, t)
        if packets or events != [event]:
            fail(t, [action, event, events])

    def poll_events(t, events):
        for event in events:
            if event == "WRONG_PEER":
                fail(t, event)
            elif event.startswith("BLOCK_ERROR "):
                errors.append([t, event])
            else:
                marks["blocked"] = [t, event]

    def quiet(t, packet=None):
        frames, events = step("poll", t, packet)
        poll_events(t, events)
        if frames:
            fail(t, "unexpected traffic during completion or silence check")
        if "blocked" in marks:
            raise Stop

    def observe(t, want, packet=None, *, action="poll", repair=False, discard=False):
        """Check the whole send and retain accepted payloads outside the client."""
        fresh = action == "fresh"
        body = FRESH_BODY if fresh else BODY
        tag = b"B" if fresh else b"A"
        frames, events = step(action, t, packet)
        poll_events(t, events)
        nums = []
        for frame in frames:
            try:
                opts, data = q.envelope(frame)
                n = int.from_bytes(q.single(opts, 19, 3), "big") >> 4
                end = min((n+1)*1024, len(body))
                expected = {11: [b"sink"], 19: [uint(n*16 + (14 if end < len(body) else 6))],
                            60: [uint(len(body))], 292: [tag]}
                if (frame[:2] != b"\x58\x03" or frame[2:4] in mids or opts != expected
                        or wire.packet_token(frame) != (NEXT if fresh else TOKEN)
                        or n*1024 >= end or data != body[n*1024:end]):
                    fail(t, "invalid PUT, repeated MID or changed bytes")
                mids.add(frame[2:4])
                nums.append(n)
                if not discard and (repair or fresh or n not in gaps):
                    received[n] = data
            except (ValueError, KeyError, IndexError, AssertionError):
                fail(t, "malformed PUT")
        if nums:
            tx.append([t, nums])
        if nums != list(want) and (nums or "blocked" not in marks):
            fail(t, ["unexpected blocks", list(want), nums])
        if "blocked" in marks:
            raise Stop
        check("take", t, "PENDING")

    def repeat(t, packet):
        probes.append([t, "duplicate", packet[2:4].hex()])
        observe(t, [], packet)

    def repair(t, n, serial, *, discard=False):
        if n in received:
            raise ValueError("report must name a withheld block")
        p = report(n, report_ids[serial] if report_ids else 0x5300+serial)
        probes.append([t, "report", n, serial])
        observe(t, [n], p, repair=True, discard=discard)
        return p

    def next_set(origin, start):
        for offset in (1999, 2000, INTERVAL-1):
            observe(origin+offset, [])
        t = origin+INTERVAL
        marks["due"].append(t)
        observe(t, range(start, min(start+10, 32)))
        return t

    def store(t, fresh=False):
        # No acknowledgment until the scripted receiver accepted every byte.
        if (sorted(received) != list(range(3 if fresh else 32))
                or b"".join(received[n] for n in sorted(received)) != (FRESH_BODY if fresh else BODY)):
            fail(t, "incomplete body at receiving peer")
        writes.append("B" if fresh else "A")
        packet = wire.coap_message(68, 0x5901 if fresh else 0x5900, NEXT if fresh else TOKEN,
                                   [], b"second" if fresh else b"stored", non=True)
        quiet(t, packet)
        check("take", t, "SECOND" if fresh else "STORED")
        marks["fresh" if fresh else "terminal"] = "stored"

    def exercise():
        observe(0, range(10), action="full")
        t = 0
        if case == "cancel":
            repair(100, 1, 0)
            check("cancel", 125, "CANCEL true")
            check("take", 125, "CANCELLED")
            marks["terminal"] = "cancelled"
            t = 125
        else:
            if six or case in ("single", "immediate"):
                first = repair(100, 1, 0)
                t = 100
                if case == "immediate":
                    repeat(125, first)
                if cross:
                    t = next_set(t, 10)
                if six:
                    reports = [first]
                    for serial in range(1, 6):
                        t += 50
                        reports.append(repair(t, (10 if cross else 1)+serial, serial))
                    if replay_slot != "none":
                        repeat(t+25, reports[replay_slot])
                t = next_set(t, 20 if cross else 10)
                if not cross:
                    observe(t+50, range(20, 30), feedback(19))
                    t += 50
                observe(t+50, (30, 31), feedback(29))
                t += 50
            elif case == "no-continue":
                for n in (10, 20, 30):
                    t = next_set(t, n)
            else:
                observe(50, range(10, 20), feedback(9))
                if case in ("stale", "stale-future"):
                    repeat(60, feedback(9))
                if case == "stale-new":
                    probes.append([60, "stale", 9])
                    observe(60, [], wire.coap_message(95, 0x5201, TOKEN, [(19, uint(9*16+14))], non=True))
                if case in ("future", "stale-future"):
                    probes.append([75, "future", 29])
                    observe(75, [], wire.coap_message(95, 0x5200, TOKEN, [(19, uint(29*16+14))], non=True))
                observe(100, range(20, 30), feedback(19))
                observe(150, [30, 31], feedback(29))
                t = 150
                if case in ("lost-repair", "lost-duplicate"):
                    p = repair(t+4000, 30, 0, discard=True)
                    t += 12000
                    if case == "lost-repair":
                        repair(t, 30, 1)
                    else:
                        repeat(t, p)
                if case == "tail-repeat":
                    p = repair(t+4000, 30, 0)
                    repeat(t+4025, p)
                    t += 4025
            t += 1
            if case == "lost-duplicate":
                check("cancel", t, "CANCEL true")
                check("take", t, "CANCELLED")
                marks["terminal"] = "cancelled"
            else:
                store(t)
        quiet(t+4000)
        received.clear()
        marks["fresh"] = "attempted"
        observe(t+4001, range(3), action="fresh")
        store(t+4002, fresh=True)
        quiet(t+8002)

    try:
        exercise()
    except Stop:
        pass
    if errors:
        return "FAIL", marks
    if "blocked" in marks:
        return "INCOMPLETE", marks
    return "PASS", marks
