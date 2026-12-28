"""Q-Block2 notification service checks with an externally driven App clock."""
from importlib.metadata import version
import re

from qblock_verified import run as wire

PROFILE = "app-q2-notify/1"
CONTINUE_PROFILE = "app-q2-notify-continue/2"
REPAIR_PROFILE = "app-q2-notify-repair/1"
AGE_PROFILE = "app-q2-notify-age/1"
BODIES = (bytes(i % 251 for i in range(704)), bytes([165]) * 704)
STREAM = b"orig"
REPAIR = b"fix1"


def versions():
    return {k: version(k) for k in ("aiocoap", "cbor2", "cryptography", "filelock")}


def schedule():
    order = []
    for kind in ("plain", "registration", "change"):
        cases = ["both", "second", "explicit"]
        if kind != "plain":
            cases.extend(["repair", "silent", "unrelated", "foreign", *map(str, range(10, 20))])
        for case in cases:
            for role in ("unprotected", "protected"):
                order.append([0, role, f"{kind}-{case}"])
    return order + order[::-1]


def continue_schedule():
    """Exercise a completed registration without requiring automatic progress."""
    cases = []
    for n in range(22):
        cases.extend([f"registration-{n}", f"registration-foreign-{n}"])
    cases.extend(["registration-silent", "registration-unrelated",
                  "registration-repair", "change-repair"])
    order = [[0, role, "continue-" + case] for case in cases
             for role in ("unprotected", "protected")]
    return order + order[::-1]


def repair_schedule():
    """Reject a fresh repair response or a block from the observed representation."""
    cases = ("silent", "unrelated", "foreign-0", "0", "foreign-21", "21", "response", "other")
    order = [[0, role, "continue-repaired-" + case] for case in cases
             for role in ("unprotected", "protected")]
    return order + order[::-1]


def age_schedule():
    """Reject each block 250 App ms after its send poll, after all sets arrive."""
    order = []
    for first, sent in ((0, 0), (10, 100), (20, 200)):
        targets = []
        for n in range(first, min(22, first+10)):
            targets.extend([str(n), f"foreign-{n}"])
        targets.extend(["silent", "unrelated"])
        for target in targets:
            for role in ("unprotected", "protected"):
                order.append([0, role, f"continue-{sent+250}-registration-{target}"])
    return order + order[::-1]


def assess_resets(rows):
    """Resolve silence only after replay of the complete ordered schedule."""
    half = len(rows) // 2
    passed = {(r["binary"], r["role"], i // half, r["case"])
              for i, r in enumerate(rows) if r["status"] == "PASS"}
    assessed = []
    for i, row in enumerate(rows):
        stream, target = row["case"].rsplit("-", 1)
        if stream == "continue-repaired" and target == "response":
            # Keep the raw grade. Missing live controls prevent attributing silence
            # to the repair Reset, even when the service deadline itself was missed.
            if "reset_mid" in row.get("marks", {}):
                missing = [c for c in ("silent", "unrelated", "other", "foreign-0", "foreign-21")
                           if (row["binary"], row["role"], i // half, stream+"-"+c) not in passed]
                if missing:
                    row = dict(row, raw_status=row["status"], status="INCOMPLETE", missing_controls=missing)
        elif not stream.endswith("-foreign") and target.isdigit() and row["status"] == "PASS":
            foreign = "foreign-"+target if stream.startswith("continue-") else "foreign"
            missing = [control for control in ("silent", "unrelated", foreign)
                       if (row["binary"], row["role"], i // half, stream+"-"+control) not in passed]
            if missing:
                row = dict(row, raw_status=row["status"], status="INCOMPLETE", missing_controls=missing)
        assessed.append(row)
    return assessed


def repair_diagnostics(rows):
    """Keep the observed service result visible when controls block interpretation."""
    for row in rows:
        if row["status"] == "PASS":
            continue
        marks = row.get("marks", {})
        yield dict(trial=f"trial-{row['index']:03}.json", mode=row["role"], case=row["case"],
                   raw=row.get("raw_status", row["status"]), assessed=row["status"],
                   blocked=marks.get("blocked"), missing_controls=row.get("missing_controls", []),
                   interrupted="error" in row, faults=marks.get("faults", []),
                   unknown=marks.get("unknown", []))


class Client:
    """Keep the registration binding for every stream block, including after Continue."""

    def __init__(self, protected):
        self.context = None
        if protected:
            from oscore_qblock1 import FixtureContext
            self.context = FixtureContext(server=False)

    def get(self, mid, token, num, *, register=False, repair=False):
        value = num * 16 + (1 if repair else 9)
        options = [(6, b"")] if register else []
        options.extend([(11, b"series"), (31, value.to_bytes(1 if value < 256 else 2, "big"))])
        packet = wire.coap_message(1, mid, token, options, non=True)
        if not self.context:
            return packet, None

        from aiocoap import Message
        from aiocoap.message import Direction
        plain = Message.decode(packet)
        plain.direction = Direction.OUTGOING
        outer, binding = self.context.protect(plain)
        outer.mtype, outer.mid, outer.token = plain.mtype, mid, token
        return outer.encode(), binding

    def decode(self, raw, binding):
        if not self.context:
            from aiocoap import Message
            msg = Message.decode(raw)
            return msg, msg
        from oscore_qblock1 import incoming
        outer = incoming(raw)
        return outer, self.context.unprotect(outer, binding)[0]


def judge(row, step):
    prompted = row["case"].startswith("continue-")
    kind, case = row["case"].removeprefix("continue-").split("-", 1)
    reset_at = 250
    if prompted and kind.isdigit():
        reset_at = int(kind)
        kind, case = case.split("-", 1)
    missing = 21 if prompted else 11
    repaired = kind == "repaired"
    observed = kind != "plain"
    protected = row["role"] == "protected"
    client = Client(protected)
    initial, original = client.get(101, STREAM, 0, register=observed)
    seen, delivered, kept = set(), {}, [{}, {}]
    faults, unknown = [], []
    marks = dict(faults=faults, unknown=unknown, polls=[], complete=[])

    def verdict():
        return ("FAIL" if faults else "INCOMPLETE" if unknown else "PASS"), marks

    def poll(t, v, expected=(), packet=None, *, signal=False, wake=None, repair=False,
             binding=original, channel=0):
        frames, events = step("signal" if signal else "poll", t, packet, channel)
        before = len(unknown)
        if "WRONG_PEER" in events:
            faults.append([t, "wrong peer"])
        if any(e.startswith("ERROR ") for e in events):
            unknown.append([t, "poll error"])
        logged = [e for e in events if not e.startswith("ERROR ") and e != "WRONG_PEER"]
        actual = logged.pop() if logged and logged[-1].startswith("NEXT") else ""
        deadline = re.fullmatch(r"NEXT (?:None|Some\((0|[1-9][0-9]{0,19})\))", actual)
        if not deadline or (deadline[1] and int(deadline[1]) >= 2**64):
            unknown.append([t, "missing scheduler observation"])
        elif wake is not None and actual != f"NEXT Some({wake})":
            faults.append([t, "wake", wake, actual])
        calls = ["READ 1"] if t == 0 else []
        # A fresh repair may be answered directly or by a second handler call.
        if repair and logged == ["READ 2"]:
            calls = ["READ 2"]
        if logged != calls and (logged or len(unknown) == before):
            faults.append([t, "handler", events])
        nums = []
        for position, raw in enumerate(frames):
            try:
                outer, inner = client.decode(raw, binding)
            except Exception as exc:
                # An undecodable response cannot support a positive or missing-block claim.
                unknown.append([t, "decode", type(exc).__name__])
                continue
            if (int(outer.mtype) != 1 or outer.mid in seen or int(inner.code) != 69 or
                    outer.token != (REPAIR if repair else STREAM)):
                faults.append([t, "envelope"])
            seen.add(outer.mid)
            observe = observed and not repair
            options = [(int(o.number), o.encode()) for o in inner.opt.option_list()]
            if [n for n, _ in options] != ([4, 6, 28, 31] if observe else [4, 28, 31]):
                faults.append([t, "options", [n for n, _ in options]])
                continue
            opts = dict(options)
            # aiocoap reconstructs the protected Observe value from the Partial IV.
            if observe and not protected and opts[6] != (b"\x01" if v else b""):
                faults.append([t, "serial"])
            value = int.from_bytes(opts[31], "big")
            n = value >> 4
            if position >= len(expected) or expected[position] != n:
                faults.append([t, "unexpected block", position, n])
            nums.append(n)
            if (n >= 22 or not 1 <= len(opts[31]) <= 3 or value != 16*n + (9 if n < 21 else 1)
                    or opts[28] != len(BODIES[v]).to_bytes(2, "big") or opts[4] != (b"v0", b"v1")[v]
                    or inner.payload != BODIES[v][32*n:32*n+32]):
                faults.append([t, "metadata or bytes", n])
            if not repair:
                delivered[v, n] = outer.mid
            elif repaired:
                marks["repair_mid"] = outer.mid
            if (case == "repair" or repaired) and v == int(kind == "change") and n == missing and not repair:
                marks["discarded"] = [t, v, n]
            elif n in kept[v]:
                faults.append([t, "duplicate", n])
            else:
                kept[v][n] = inner.payload
        marks["polls"].append([t, events, nums])
        # A failed poll may hide missing blocks. It cannot erase a witnessed extra
        # datagram or reorder the blocks actually decoded on this or later polls.
        if len(frames) > len(expected) or (len(unknown) == before and nums != list(expected)):
            faults.append([t, "blocks", list(expected), nums])

    def assembled(v):
        if sorted(kept[v]) == list(range(22)) and b"".join(kept[v][n] for n in range(22)) == BODIES[v]:
            marks["complete"].append(v)
        elif not unknown:
            faults.append([v, "incomplete representation"])

    def prompt(t, v, n, wake=None):
        packet, _ = client.get(101+t, bytes([118, 48+v, n]), n)
        poll(t, v, range(n, min(22, n+10)), packet, wake=wake)

    def reset_input(v):
        target = None
        if case.isdigit():
            target = delivered[v, int(case)]
        elif repaired and case in ("response", "other"):
            target = marks["repair_mid"]
        elif case == "foreign":
            target = delivered[v, 19]
        elif case.startswith("foreign-"):
            target = delivered[v, int(case.removeprefix("foreign-"))]
        elif case == "unrelated":
            target = next(mid for mid in range(55555, 65536) if mid not in seen)
        marks["reset_mid"] = target
        return None if target is None else b"\x70\x00" + target.to_bytes(2, "big")

    def recover(start, v, delay):
        if faults or unknown or "discarded" not in marks:
            marks["blocked"] = "missing-block prerequisite"
            if "discarded" not in marks:
                unknown.append([start, "no discarded block"])
            return verdict()
        packet, binding = client.get(600, REPAIR, missing, repair=True)
        poll(start+delay, v, [missing], packet, repair=True, binding=binding)
        assembled(v)
        poll(start+delay+2000, v)
        return verdict()

    def after_repair():
        if faults or unknown or "discarded" not in marks:
            marks["blocked"] = "registration prerequisite"
            if "discarded" not in marks:
                unknown.append([200, "no discarded block"])
            return verdict()
        poll(4399, 0)
        packet, binding = client.get(600, REPAIR, missing, repair=True)
        poll(4400, 0, [missing], packet, repair=True, binding=binding)
        assembled(0)
        if faults or unknown:
            marks["blocked"] = "repair prerequisite"
            return verdict()
        other = case.startswith("foreign-") or case == "other"
        poll(4450, 0, packet=reset_input(0), channel=int(other))
        poll(11999, 0)
        # No further GET can supply bytes mistaken for a new notification.
        cancel = case.isdigit()
        for start in (0, 10, 20):
            expected = () if cancel else range(start, min(22, start+10))
            poll(12000 + 200*start, 1, expected, signal=start == 0)
        if not cancel:
            assembled(1)
        for tick in (20000, 25000, 35000, 45000, 55000, 59999):
            poll(tick, 1)
        return verdict()

    v = int(kind == "change")
    t = 5000 if v else 0
    if v:
        poll(0, 0, range(10), initial)
        prompt(100, 0, 10)
        prompt(200, 0, 20)
        poll(4000, 0)
        assembled(0)
        if faults or unknown:
            marks["blocked"] = "registration prerequisite"
            return verdict()

    if prompted:
        poll(t, v, range(10), None if v else initial, signal=bool(v))
        prompt(t+100, v, 10)
        prompt(t+200, v, 20)
        if repaired:
            return after_repair()
        if case == "repair":
            # Lose the final block, so no Continue acknowledges an incomplete set.
            poll(t+4299, v)
            return recover(t, v, 4300)
        assembled(0)
        if faults or unknown:
            marks["blocked"] = "complete registration"
            return verdict()
        cancel = case.isdigit()
        poll(reset_at, 0, packet=reset_input(0), channel=int(case.startswith("foreign-")))
        poll(4999, 0)
        poll(5000, 1, [] if cancel else range(10), signal=True)
        if not cancel:
            prompt(5100, 1, 10)
            prompt(5200, 1, 20)
            assembled(1)
        poll(9000, 1)
        poll(15000, 1)
        return verdict()

    timed = case not in ("explicit", "second")
    poll(t, v, range(10), None if v else initial, signal=bool(v), wake=t+2000 if timed else None)
    if timed:
        poll(t+1999, v, wake=t+2000)
        poll(t+2000, v, range(10, 20), wake=t+4000)
    else:
        prompt(t+100, v, 10, wake=t+2100 if case == "second" else None)

    if case in ("both", "second", "explicit"):
        if case == "both":
            poll(t+3000, v, wake=t+4000)
            poll(t+3999, v, wake=t+4000)
            poll(t+4000, v, range(20, 22))
        else:
            if case == "explicit":
                prompt(t+200, v, 20)
            else:
                poll(t+2099, v, wake=t+2100)
                poll(t+2100, v, range(20, 22))
            poll(t+4000, v)
        # Keep the missed deadline even if fresh Continue requests recover all bytes.
        marks["before_recovery"] = len(kept[v])
        if not unknown and sorted(kept[v]) == list(range(10)):
            prompt(t+4100, v, 10)
        if not unknown and sorted(kept[v]) == list(range(20)):
            prompt(t+4200, v, 20)
        poll(t+4300, v)
        assembled(v)
        return verdict()

    if faults or unknown:
        marks["blocked"] = "timer-driven second set"
        return verdict()
    if case == "repair":
        poll(t+3999, v, wake=t+4000)
        poll(t+4000, v, range(20, 22))
        poll(t+8099, v)
        return recover(t, v, 8100)

    cancel = case.isdigit()
    packet = reset_input(v)
    pending = None if cancel else t+4000
    poll(t+2050, v, packet=packet, channel=int(case == "foreign"), wake=pending)
    poll(t+3999, v, wake=pending)
    poll(t+4000, v, [] if cancel else [20, 21])
    if not cancel:
        assembled(v)
    poll(t+4500, v)
    if not v:
        # Allow a full inter-set interval after NUM 21 before signalling again.
        poll(8100, 1, [] if cancel else range(10), signal=True)
        poll(10100, 1, [] if cancel else range(10, 20))
        poll(12100, 1, [] if cancel else [20, 21])
        if not cancel:
            assembled(1)
    poll(15000, v)
    return verdict()
