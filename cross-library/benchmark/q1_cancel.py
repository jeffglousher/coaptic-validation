"""Controlled-clock Q-Block checks on IPv4 loopback.

The driver supplies prior Q-Block support knowledge. No discovery, timing,
or full protocol qualification is inferred. Keep every
raw run in a new private directory. Verify against its externally held digest.
"""
from contextlib import ExitStack, contextmanager
from hashlib import sha256
from pathlib import Path
import argparse
import json
import queue
import select
import socket
import subprocess
import sys
import threading
import time

import psutil

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "tools/interop"))
import qblock_verified as q
from qblock_verified import run as wire

PROFILE = "unprotected-app-q1-cancel/2"
HOST = "127.0.0.1"
FIXTURE = HERE.parent / "peers/coaptic-udp/examples/q1-cancel.rs"
CLIENT = [f"{kind}-{i}" for kind in ("live", "cancel", "reuse") for i in range(3)]
SERVER = ["keep", "current", "foreign", "other-mid", "overdue", "replaced", "latest"]
BODY = bytes(i % 251 for i in range(3000))
BODIES = [bytes((i + 19 * lane) % 251 for i in range(1024)) for lane in range(4)]


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def source_digest(path):
    # Git checkouts can convert text line endings. Images and evidence stay byte-exact.
    return sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def encode(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def read_record(path, pin, reason):
    require(not path.is_symlink(), reason)
    raw = path.read_bytes()
    require(sha256(raw).hexdigest() == pin, reason)
    data = json.loads(raw)
    # Match save() byte for byte. A digest alone can bind conflicting JSON
    # fields that different readers resolve to different verdicts.
    require(type(data) is dict and encode(data) + b"\n" == raw, "noncanonical " + path.name)
    return data


def mid(number):
    return number.to_bytes(2, "big")


def fragment(lane, num, repair=False):
    number = 10 * lane + num + (5 if repair else 0)
    options = [(11, b"sink"), (12, b"*"), (19, bytes([16*num + (4 if num == 3 else 12)])),
               (60, mid(1024)), (292, bytes([65 + lane]))]
    return wire.coap_message(3, 0x4000+number, mid(0x8000+number), options,
                             BODIES[lane][num*256:(num+1)*256], non=True)


def report(packet, missing, number):
    return wire.coap_message(136, number, wire.packet_token(packet), [(12, mid(272))],
                             bytes([missing]), non=True)


def stored(packet, number):
    return wire.coap_message(68, number, wire.packet_token(packet), [], b"stored", non=True)


def reset(packet):
    return b"\x70\x00" + packet[2:4]


def read_block(packet, tag, num, formats=None):
    require(0x50 < packet[0] <= 0x58 and packet[1] == 3, "expected NON PUT")
    opts, body = q.envelope(packet)
    if formats is not None:
        values = opts.get(12, [])
        require(len(values) <= 1 and all(len(v) <= 2 for v in values), "invalid Content-Format")
        formats.add(int.from_bytes(values[0], "big") if values else None)
        require(len(formats) == 1, "inconsistent body Content-Format")
    expected = (num << 4) + (6 if num == 2 else 14)
    require(opts.get(11) == [b"sink"] and opts.get(292) == [tag] and
            opts.get(19) == [bytes([expected])] and opts.get(60) == [mid(len(BODY))]
            and set(opts) <= {11, 12, 19, 60, 292}
            and body == BODY[num*1024:(num+1)*1024], "wrong upload fragment")
    return wire.packet_token(packet)


def client_train(observation, tag, used_mids, used_tokens):
    packets, events = observation
    require(len(packets) == 3 and not events, "initial upload train")
    tokens, formats = set(), set()
    for i, packet in enumerate(packets):
        token = read_block(packet, tag, i, formats)
        require(packet[2:4] not in used_mids and token not in used_tokens, "reused operation identity")
        used_mids.add(packet[2:4])
        tokens.add(token)
    return packets, tokens


def exercise_client(step, case, marks):
    shared = case.startswith("shared-")
    kind, which = case.removeprefix("shared-").split("-")
    which = int(which)
    gap = (which+1) % 3
    used_mids, used_tokens = set(), set()

    def train(action, tick, tag):
        packets, tokens = client_train(step(action, tick), tag, used_mids, used_tokens)
        require(len(tokens) == (1 if shared else 3), "wrong token profile")
        used_tokens.update(tokens)
        return packets

    old = train("start", 0, b"A")
    if kind != "live":
        require(step("cancel", 5) == ([], ["CANCEL true"])
                and step("take", 5) == ([], ["CANCELLED"]), "cancellation not established")
    if kind == "reuse":
        fresh = train("fresh", 10, b"B")
    # Use a token from an actually received block, distinct from the omitted block.
    msg = report(old[which], gap, 0x3100)
    packets, events = step("poll", 5000, msg)
    if kind == "live":
        require(not events and len(packets) == 1, "live repair not reached")
        repaired = packets[0]
        read_block(repaired, b"A", gap)
        require(repaired[2:4] not in used_mids and
                q.envelope(repaired) == q.envelope(old[gap]), "repair changed fragment or reused MID")
        used_mids.add(repaired[2:4])
        used_tokens.add(wire.packet_token(repaired))
        marks["repair"] = True
        require(step("poll", 5010, stored(repaired, 0x3101)) == ([], [])
                and step("take", 5010) == ([], ["STORED"]), "live completion")
    else:
        marks["reset"] = packets == [reset(msg)] and not events
    if kind != "reuse":
        fresh = train("fresh", 5020, b"B")
    require(step("poll", 5030, stored(fresh[-1], 0x3102)) == ([], [])
            and step("take", 5030) == ([], ["STORED"]), "fresh completion")
    marks["fresh"] = True
    return marks.get("reset", True)


def response_cases():
    """Enumerate valid received positions and two unrelated-token controls."""
    cases = {f"direct-final-{n}": ("direct", None, None, n) for n in range(3)}
    for kind in STRAY:
        cases[kind] = (kind, None, None, 1)
    for gap in range(3):
        received = [n for n in range(3) if n != gap]
        for via in received:
            name = f"gap-{gap}-via-{via}"
            for final in [*received, "repair"]:
                cases[f"live-{name}-final-{final}"] = ("live", gap, via, final)
            for kind in ("cancel", "reuse"):
                cases[f"{kind}-{name}"] = (kind, gap, via, None)
    return cases


STRAY = ("stray-report", "stray-final")
RESPONSE_CASES = response_cases()


def unused_token(packets):
    issued = {wire.packet_token(packet) for packet in packets}
    base = wire.packet_token(packets[0])
    # Three nonempty tokens cannot cover all eight one-bit changes.
    return next(candidate for bit in range(8)
                if (candidate := base[:-1] + bytes([base[-1] ^ (1 << bit)])) not in issued)


def exercise_response(step, case, marks):
    kind, gap, via, final = RESPONSE_CASES[case]
    mids, tokens = set(), set()

    def train(action, tick, tag):
        observation = step(action, tick)
        try:
            packets, identities = client_train(observation, tag, mids, tokens)
        except (AssertionError, IndexError, ValueError):
            marks["invalid_train"] = action
            return None
        tokens.update(identities)
        label = "initial" if action == "start" else "fresh"
        marks[label+"_tokens"] = len(identities)
        # Rejection of an unissued token is observable even with a body token.
        if len(identities) != 3 and not (kind in STRAY and len(identities) == 1):
            marks["blocked"] = label + " tokens indistinguishable"
            return None
        return packets

    def unavailable():
        # A later prerequisite miss cannot erase a confirmed Reset failure.
        if marks.get("reset") is False or "invalid_train" in marks:
            return False
        return None

    def pending(tick):
        return step("take", tick) == ([], ["PENDING"])

    def complete(packet, tick, number):
        return (pending(tick) and
                step("poll", tick, stored(packet, number)) == ([], []) and
                step("take", tick) == ([], ["STORED"]))

    old = train("start", 0, b"A")
    if not old:
        return unavailable()
    if not pending(1):
        return False
    if kind in STRAY:
        original = report(old[0], 1, 0x3100) if kind == "stray-report" else stored(old[0], 0x3100)
        token = unused_token(old)
        msg = original[:4] + token + original[4+len(token):]
        packets, events = step("poll", 2, msg)
        if events or packets not in ([], [reset(msg)]):
            return False
        marks["stray_reset"] = bool(packets)
        # complete() requires the Call still to be pending after the stray response.
        return complete(old[final], 3, 0x3101)
    if kind == "direct":
        return complete(old[final], 2, 0x3101)

    if kind != "live":
        if (step("cancel", 5) != ([], ["CANCEL true"]) or
                step("take", 5) != ([], ["CANCELLED"])):
            return False
        if kind == "reuse":
            new = train("fresh", 10, b"B")
            if not new:
                return unavailable()
            if not pending(11):
                return False

    msg = report(old[via], gap, 0x3100)
    packets, events = step("poll", 5000, msg)
    if kind == "live":
        if events or len(packets) != 1:
            return False
        repair = packets[0]
        if (len(repair) < 4 or repair[2:4] in mids or
                not 0x50 < repair[0] <= 0x58 or repair[1] != 3):
            return False
        # Compare with the validated original. A malformed observed repair
        # is a failed response, even if an option decoder would raise.
        repair_token = wire.packet_token(repair)
        expected = old[gap][4+len(wire.packet_token(old[gap])):]
        if not repair_token or repair[4+len(repair_token):] != expected:
            return False
        if repair_token in {wire.packet_token(p) for i, p in enumerate(old) if i != gap}:
            marks["blocked"] = "repair and received tokens indistinguishable"
            return None
        mids.add(repair[2:4])
        tokens.add(repair_token)
        receipt = repair if final == "repair" else old[final]
        marks["stored"] = complete(receipt, 5010, 0x3101)
        if not marks["stored"]:
            return False
    else:
        marks["reset"] = not events and packets == [reset(msg)]
    if kind != "reuse":
        new = train("fresh", 5020, b"B")
        if not new:
            return unavailable()
    marks["fresh"] = complete(new[-1], 5030, 0x3102)
    return marks["fresh"] and marks.get("reset", True)


def missing_reports(packets):
    reports = {}
    for packet in packets:
        options, data = q.envelope(packet)
        token = wire.packet_token(packet)
        lane, = [k for k in (0, 1) if token in
                 [wire.packet_token(fragment(k, i)) for i in range(4) if i != 1+k]]
        require(packet[0] >> 4 == 5 and packet[1] == 136 and options == {12: [mid(272)]}
                and data == bytes([1+lane]) and lane not in reports, "wrong gap report")
        reports[lane] = packet
    require(len({v[2:4] for v in reports.values()}) == len(reports), "aliased reports")
    return reports


def exercise_server(step, case, marks):
    pressure = case.startswith("pressure-")
    case = case.removeprefix("pressure-")
    writes = []

    def count(i, tick):
        token = mid(0x9900+i)
        request = wire.coap_message(1, 0x6600+i, token, [(11, b"sink")])
        packets, events = step("poll", tick, request, 1)
        require(len(packets) == 1 and not events, "effect probe incomplete")
        p = packets[0]
        require(p[:6] == b"\x62\x45" + request[2:6] and
                q.envelope(p)[1] == len(writes).to_bytes(4, "big"), "effect probe mismatch")

    def reports(tick, stimulus=None, source=0):
        packets, events = step("poll", tick, stimulus, source)
        rest, more = step("poll", tick)
        require(not events and not more, "write before repair")
        return missing_reports(packets + rest)

    def finish(lane, tick, can_be_absent=False):
        request = fragment(lane, 1+lane, True) if lane < 2 else fragment(lane, 3)
        packets, events = step("poll", tick, request)
        if can_be_absent and not events and not packets:
            return False
        require(events == ["WRITE " + BODIES[lane].hex()], "incomplete or duplicate application effect")
        writes.append(lane)
        require(len(packets) == 1 and packets[0][0] >> 4 == 5 and packets[0][1] == 68 and
                wire.packet_token(packets[0]) in {wire.packet_token(request), *(
                    wire.packet_token(fragment(lane, n)) for n in range(4) if lane >= 2 or n != 1+lane)} and
                q.envelope(packets[0])[1] == b"stored", "missing stored receipt")
        return True

    count(0, 0)
    for t, (lane, num) in enumerate(((0, 0), (1, 0), (1, 1), (0, 2), (0, 3), (1, 3)), 1):
        require(step("poll", t, fragment(lane, num)) == ([], []), "incomplete body response")
    first = reports(5000)
    require(set(first) == {0, 1}, "missing initial report")
    cancelled = case in ("current", "overdue", "latest")
    marks["first"] = [p[2:4].hex() for p in (first[0], first[1])]
    stimulus = reset(first[0])
    if case in ("replaced", "latest"):
        second = reports(14000)
        require(set(second) == {0, 1}, "report replacement not reached")
        if case == "latest":
            stimulus = reset(second[0])
        require(step("poll", 14001, stimulus) == ([], []), "response to Reset")
    else:
        if case == "other-mid":
            number = next(n for n in range(3) if mid(n).hex() not in marks["first"])
            stimulus = b"\x70\x00" + mid(number)
        if case not in ("keep", "overdue"):
            require(step("poll", 5010, stimulus, int(case == "foreign")) == ([], []), "response to Reset")
        second = reports(14000, stimulus if case == "overdue" else None)
        require(1 in second, "sibling retry absent")
    require(len({p[2:4] for p in (*first.values(), *second.values())}) == 2 + len(second),
            "report Message ID reused")
    marks["retry"] = sorted(second)
    count(1, 14002)
    if pressure:
        # Neither original operation has been repaired. A later successful
        # upload after repairing a sibling cannot establish early slot reuse.
        prefix = fragment(2, 0)
        packets, events = step("poll", 14002, prefix)
        require(not events, "write on a prefix")
        if packets:
            reply, = packets
            require(reply[0] >> 4 == 5 and reply[1] in (141, 157, 163)
                    and wire.packet_token(reply) == wire.packet_token(prefix),
                    "third body received no matching capacity refusal")
            q.envelope(reply)
            marks["refusal"] = reply[1]
            marks["early"] = False
        else:
            for num in (1, 2):
                require(step("poll", 14002, fragment(2, num)) == ([], []), "early prefix refused")
            marks["early"] = finish(2, 14002)
        count(5, 14002)
    # Exercise the retained sibling before probing for residual state.
    marks["sibling"] = finish(1, 14003)
    count(2, 14004)
    marks["original_committed"] = finish(0, 14005, True)
    count(3, 14006)
    lane = 3 if pressure else 2
    for num in range(3):
        require(step("poll", 14007+num, fragment(lane, num)) == ([], []), "fresh prefix refused")
    marks["fresh"] = finish(lane, 14010)
    count(4, 14011)
    return ((not pressure or marks["early"] == cancelled) and
            marks["original_committed"] != cancelled and
            (case in ("replaced", "latest") or (0 in second) != cancelled))


def bind():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((HOST, 0))
    return s


def owner(pid, exe, port):
    process = psutil.Process(pid)
    require(Path(process.exe()).samefile(exe), "wrong fixture")
    rows = process.net_connections(kind="udp4")
    require(len(rows) == 1 and tuple(rows[0].laddr) == (HOST, port), "wrong worker socket")
    return [pid, round(process.create_time()*1_000_000), port]


def check_owner(worker, after, ports):
    # Python equality alone treats True and 1.0 as the integer 1.
    require(isinstance(worker, list) and len(worker) == 3 and encode(worker) == encode(after)
            and all(type(n) is int and n > 0 for n in worker[:2])
            and isinstance(ports, list) and len(ports) == 2
            and all(type(p) is int and 0 < p <= 65535 for p in ports+[worker[2]])
            and len(set(ports+[worker[2]])) == 3, "ownership")


def line_limit(role):
    # The long GET control must be able to observe a broken server
    # sending all 24 blocks together, plus RX, READ and DONE.
    return 32 if role in ("q2spacing", "q2defer", "protected", "unprotected") else 20


def read_step(lines, role, entry):
    action, tick = entry["cmd"]
    marker = f"DONE {action} {tick}"
    for _ in range(line_limit(role)):
        line = lines.get(timeout=3)
        if line == marker:
            return
        entry["lines"].append(line)
    raise ValueError("unfinished step")


def parse(row, entry, action, tick, packet=None, channel=0):
    require(type(entry["lines"]) is list and len(entry["lines"]) < line_limit(row.get("role")),
            "unrecordable step")
    ports = row["ports"]
    delivery = [channel, packet.hex()] if packet else None
    require(encode(entry["in"]) == encode(delivery) and encode(entry["cmd"]) == encode([action, tick]),
            "changed stimulus")
    # The fixture logs a receive synchronously before handing the packet to
    # the App. Earlier events cannot be attributed to processing this input.
    if delivery:
        require(entry["lines"] and entry["lines"][0] == f"RX {ports[channel]} {packet.hex()}",
                "delivery must precede response or handler effect")
    received, sent, effects = [], [], []
    for i, line in enumerate(entry["lines"]):
        if row.get("role") in ("protected", "unprotected", "expiry-protected", "expiry-unprotected"):
            # The notification fixture prints these after app.poll() returns.
            # Check the raw order before separating packets from effects.
            last = len(entry["lines"]) - 1
            if line.startswith("NEXT"):
                require(i == last, "scheduler receipt must end the poll")
            if line.startswith("ERROR "):
                require(i == last or (i == last - 1 and entry["lines"][-1].startswith("NEXT")),
                        "misplaced poll error")
        if line.startswith(("RX ", "TX ")):
            if row.get("role") in ("retention", "watch"):
                require(not effects, "wire events must precede storage receipt")
            direction, port, data = line.split()
            peer = ports.index(int(port))
            observed = bytes.fromhex(data)
            require(4 <= len(observed) <= 1472, "packet length")
            require(line == f"{direction} {ports[peer]} {observed.hex()}", "invalid socket receipt")
            frame = [peer, data]
            (received if direction == "RX" else sent).append(frame)
        else:
            if row.get("role") in ("pair-static", "pair-borrowed"):
                require(not sent, "paired handler must precede its response")
            if row.get("role") in ("reply-static", "reply-borrowed"):
                # Bind the actual handler path to the scheduled backing. Both
                # constructors produce identical bytes on a working server.
                backing, _, line = line.partition(" ")
                require("reply-" + backing == row["role"] and line.startswith("WRITE ")
                        and not sent, "unexpected reply handler or event order")
            if row.get("role") in ("reply", "isolation") and line.startswith("WRITE "):
                require(not sent, "write handler must precede response")
            if row.get("role") == "q2single" and line.startswith("READ "):
                # An empty ACK or the due block of another token can come
                # first. Only the current request depends on this handler.
                require(packet and all(wire.packet_token(bytes.fromhex(data)) != wire.packet_token(packet)
                                       for _, data in sent), "handler must precede its response")
            if ((row.get("role") in ("q2spacing", "protected", "unprotected") and line.startswith("READ ")) or
                    (row.get("role") == "q2defer" and line.startswith("OFFER "))):
                require(not sent, "handler observation must precede response")
            effects.append(line)
    require(received == ([delivery] if packet else []), "delivery not confirmed at App")
    require(encode(entry["out"]) == encode(sent), "endpoint and external UDP observations disagree")
    if any(k != channel for k, _ in sent):
        # Both observers agree on the destination. Keep that client
        # behavior distinct from an unconfirmed packet or delivery.
        require(row.get("role") in ("continue", "continue-distinct", "combined", "combined-full", "q2spacing", "q2defer", "q2single", "retention", "watch",
                                     "protected", "unprotected", "expiry-protected", "expiry-unprotected"),
                "reply sent to wrong peer")
        effects.append("WRONG_PEER")
    return [bytes.fromhex(data) for _, data in sent], effects


def reader(stream, lines):
    try:
        for line in stream:
            if len(line) > 10000:
                return
            lines.put_nowait(line.rstrip("\r\n"))
    finally:
        stream.close()


def missing_output(row, returncode):
    # Keep the failing command and exit status without recording process stderr.
    action = row["steps"][-1]["cmd"][0] if row["steps"] else "startup"
    reason = "output timeout" if returncode is None else f"early exit 0x{returncode & 0xffffffff:08x}"
    return f"fixture {reason} during {action}"


@contextmanager
def worker(exe, row):
    """Keep one verified endpoint alive across all scheduled relay steps."""
    require(digest(exe) == row["binary"], "wrong fixture digest")
    with ExitStack() as stack:
        socks = [stack.enter_context(bind()) for _ in range(2)]
        ports = [s.getsockname()[1] for s in socks]
        row["ports"] = ports
        proc = stack.enter_context(subprocess.Popen(
            [str(exe), row["role"], str(ports[0])], stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="ascii"))
        lines = queue.Queue(maxsize=128)
        thread = threading.Thread(target=reader, args=(proc.stdout, lines), daemon=True)
        thread.start()
        try:
            ready, number = lines.get(timeout=5).split()
            require(ready == "READY" and 0 < int(number) <= 65535, "missing ready")
            address = (HOST, int(number))
            row["worker"] = owner(proc.pid, exe, address[1])

            def step(action, tick, packet=None, channel=0):
                entry = dict(cmd=[action, tick], lines=[], out=[], start=time.monotonic_ns())
                entry["in"] = [channel, packet.hex()] if packet else None
                row["steps"].append(entry)
                if packet:
                    require(socks[channel].sendto(packet, address) == len(packet), "send")
                proc.stdin.write(f"{action} {tick}\n")
                proc.stdin.flush()
                read_step(lines, row["role"], entry)
                expected = sum(line.startswith("TX ") for line in entry["lines"])
                while len(entry["out"]) < expected:
                    readable = select.select(socks, [], [], 1)[0]
                    require(readable, "external observation missing")
                    for s in readable:
                        data, source = s.recvfrom(1473)
                        require(source == address and len(data) <= 1472, "UDP source or size")
                        entry["out"].append([socks.index(s), data.hex()])
                require(not select.select(socks, [], [], 0)[0], "extra datagram")
                entry["end"] = time.monotonic_ns()
                return parse(row, entry, action, tick, packet, channel)

            yield step
            row["after"] = owner(proc.pid, exe, address[1])
            require(digest(exe) == row["binary"], "fixture digest changed")
            proc.stdin.write("quit\n")
            proc.stdin.flush()
            proc.wait(timeout=3)
            thread.join(timeout=1)
            require(not thread.is_alive() and lines.empty() and not proc.stderr.read()
                    and not select.select(socks, [], [], .02)[0] and proc.returncode == 0,
                    "unclean terminal state")
            row["exit"] = proc.returncode
        except queue.Empty as exc:
            raise ValueError(missing_output(row, proc.poll())) from exc
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=3)
            thread.join(timeout=1)


def acquire(exe, row):
    with worker(exe, row) as step:
        status, marks = judge(row, step)
        row.update(status=status, marks=marks)


def judge(row, step):
    if row["role"] in ("expiry-protected", "expiry-unprotected"):
        import q2_expiry
        return q2_expiry.judge(row, step)
    if row["role"] in ("protected", "unprotected"):
        import q2_notify
        return q2_notify.judge(row, step)
    if row["role"] == "watch":
        if row["case"][0] == "repair-reply":
            import q2_watch_replies
            return q2_watch_replies.judge(row, step)
        if row["case"][0] == "renewal":
            import q2_watch_renewal
            return q2_watch_renewal.judge(row, step)
        if row["case"][0] == "repair":
            import q2_watch_repair
            return q2_watch_repair.judge(row, step)
        import q2_watch
        return q2_watch.judge(row, step)
    if row["role"] == "retention":
        import q2_retention
        return q2_retention.judge(row, step)
    if row["role"] == "q2single":
        import q2_single
        return q2_single.judge(row, step)
    if row["role"] == "q2defer":
        import q2_deferred
        return q2_deferred.judge(row, step)
    if row["role"] == "q2spacing":
        import q2_spacing
        return q2_spacing.judge(row, step)
    if row["role"] in ("combined", "combined-full"):
        import q1_combined
        return q1_combined.judge(row, step)
    if row["role"] in ("continue", "continue-distinct") and row["case"].startswith("capacity-"):
        import q1_capacity
        return q1_capacity.judge(row, step)
    if row["role"] == "continue":
        if row["case"].startswith("history-"):
            import q1_history
            return q1_history.judge(row, step)
        import q1_continue
        return q1_continue.judge(row, step)
    if row["role"] == "isolation":
        import q1_reply
        return q1_reply.judge_isolation(row, step)
    if row["role"] in ("reply", "reply-static", "reply-borrowed"):
        import q1_reply
        return q1_reply.judge(row, step)
    if row["case"] in RESPONSE_CASES:
        require(row["role"] == "client", "response-token role")
        test = exercise_response
    else:
        test = exercise_client if row["role"] == "client" else exercise_server
    marks = {}
    passed = test(step, row["case"], marks)
    if passed is None:
        return "INCOMPLETE", marks
    return ("PASS" if passed else "FAIL"), marks


def replay(row):
    check_owner(row["worker"], row["after"], row["ports"])
    require(type(row["exit"]) is int and row["exit"] == 0, "worker exit")
    require(type(row["start"]) is int and type(row["end"]) is int
            and 0 <= row["start"] < row["end"], "invalid trial interval")
    index = 0
    last = row["start"]

    def step(*args):
        nonlocal index, last
        require(index < len(row["steps"]), "missing command receipt")
        entry = row["steps"][index]
        index += 1
        require(type(entry["start"]) is int and type(entry["end"]) is int
                and last <= entry["start"] <= entry["end"] <= row["end"], "invalid chronology")
        last = entry["end"]
        return parse(row, entry, *args)

    status, marks = judge(row, step)
    require(index == len(row["steps"]) and status == row["status"] and
            encode(marks) == encode(row["marks"]), "unmatched step or grade")
    return status


def step_history(steps):
    """Normalize a replayed transcript for comparison within one capture."""
    # parse() already matched RX and TX lines to the channel-indexed
    # packets. Ignore the assigned ports and the absolute clock origin.
    require(steps, "empty step history")
    origin = steps[0]["start"]
    history = sha256()
    for entry in steps:
        effects = [line for line in entry["lines"] if not line.startswith(("RX ", "TX "))]
        history.update(encode([entry["cmd"], entry["start"] - origin, entry["end"] - origin,
                               entry["in"], entry["out"], effects]))
    return history.digest()


def order(body_token=False, pressure=False, *, response_tokens=False):
    require(sum((body_token, pressure, response_tokens)) <= 1, "separate control schedules")
    cases = [("client", case) for case in CLIENT] + [("server", case) for case in SERVER]
    if response_tokens:
        cases = [("client", case) for case in RESPONSE_CASES]
    if body_token:
        cases = [("client", "shared-"+case) for case in CLIENT]
    if pressure:
        cases = [("server", "pressure-"+case) for case in SERVER]
    return [[side, role, case] for repeat in range(2) for role, case in
            (reversed(cases) if repeat else cases) for side in ([1, 0] if repeat else [0, 1])]


def plan(files, body_token=False, pressure=False, *, response_tokens=False,
         reply_recovery=False, reply_large=False, continue_recovery=False, reply_isolation=False, combined=False,
         combined_delivery=False, combined_full=False, repair_spacing=False, repair_boundary=False, repair_feedback=False, repair_capacity=False, reply_spacing=False, reply_progress=False,
         reply_late_poll=False, upload_history=False, deferred_reply=False, deferred_progress=False,
         immediate_reply=False, notify=False, notify_continue=False, notify_age=False, notify_repair=False, notify_expiry=False,
         report_ids=False, report_match=False,
         retention=False, retention_boundary=False, observe_replacement=False, observe_repair=False, observe_renewal=False,
         observe_replies=False):
    scope = "/body-token" if body_token else "/slot-pressure" if pressure else ""
    if response_tokens:
        scope = "/response-tokens/1"
    binaries = [digest(p) for p in files]
    modes = (body_token, pressure, response_tokens, reply_recovery, reply_large, continue_recovery,
             reply_isolation, combined, combined_delivery, combined_full, repair_spacing, repair_boundary, repair_feedback, repair_capacity, reply_spacing,
             reply_progress, reply_late_poll, upload_history, deferred_reply, deferred_progress, immediate_reply, notify,
             notify_continue, notify_age, notify_repair, notify_expiry, report_ids, report_match, retention, retention_boundary, observe_replacement, observe_repair,
             observe_renewal, observe_replies)
    single = any(modes[3:])
    require(sum(modes) <= 1, "separate control schedules")
    require(len(binaries) == len(set(binaries)) == (1 if single else 2),
            "one image for recovery controls, two different images otherwise")
    references = ["9177/4.3", "9177/5", "9177/6", "9177/7.2", "7252/4.4", "9175/3.3"]
    if response_tokens:
        references.extend(["9177/4.1", "7252/4.3", "7252/5.3.2", "7252/5.10.3"])
    helpers = [wire, q]
    if observe_replies:
        import q2_watch_renewal
        import q2_watch_replies
        profile, schedule = q2_watch_replies.PROFILE, q2_watch_replies.schedule()
        helpers.extend([q2_watch_renewal, q2_watch_replies])
        references = ["7641/3.1", "7641/3.2", "7641/3.4", "9177/4.4", "9177/4.5",
                      "9177/6", "9177/7.2", "7252/4.4", "7252/5.3.2"]
    elif observe_renewal:
        import q2_watch_renewal
        profile, schedule = q2_watch_renewal.PROFILE, q2_watch_renewal.schedule()
        helpers.append(q2_watch_renewal)
        references = ["7641/3.1", "7641/3.2", "7641/3.3.1", "7641/3.4", "9177/4.4", "9177/4.5",
                      "9177/6", "9177/7.2", "7252/4.4", "7252/5.3.2", "7252/5.10.5"]
    elif observe_repair:
        import q2_watch_repair
        profile, schedule = q2_watch_repair.PROFILE, q2_watch_repair.schedule()
        helpers.append(q2_watch_repair)
        references = ["7641/3.4", "7959/2.6", "7959/3.4", "9177/4.4", "9177/4.5",
                      "9177/4.6", "9177/6", "9177/7.2", "7252/5.3.2", "7252/5.10.5"]
    elif observe_replacement:
        import q2_watch
        profile, schedule = q2_watch.PROFILE, q2_watch.schedule()
        helpers.append(q2_watch)
        references = ["7641/3.3", "7641/3.4", "9177/4.4", "9177/4.5", "9177/4.6",
                      "9177/7.2", "7252/5.10.5"]
    elif retention or retention_boundary:
        import q2_retention
        if retention_boundary:
            profile, schedule = q2_retention.BOUNDARY, q2_retention.boundaries()
        else:
            profile, schedule = q2_retention.PROFILE, q2_retention.schedule()
        helpers.append(q2_retention)
        references = ["9177/4.4", "9177/4.6", "9177/7.2", "7252/4.4", "7252/5.10.5"]
    elif notify or notify_continue or notify_age or notify_repair or notify_expiry:
        import q2_notify
        import oscore_qblock1
        if notify_expiry:
            import q2_expiry
            profile, schedule = q2_expiry.PROFILE, q2_expiry.schedule()
            helpers.append(q2_expiry)
        elif notify_repair:
            profile, schedule = q2_notify.REPAIR_PROFILE, q2_notify.repair_schedule()
        elif notify_age:
            profile, schedule = q2_notify.AGE_PROFILE, q2_notify.age_schedule()
        elif notify_continue:
            profile, schedule = q2_notify.CONTINUE_PROFILE, q2_notify.continue_schedule()
        else:
            profile, schedule = q2_notify.PROFILE, q2_notify.schedule()
        return dict(profile=profile, order=schedule, binaries=binaries,
                    fixture=source_digest(FIXTURE.with_name("q2-notify.rs")),
                    driver=source_digest(Path(__file__)), versions=q2_notify.versions(),
                    helpers=[source_digest(Path(mod.__file__)) for mod in
                             (*helpers, q2_notify, oscore_qblock1)],
                    references=["9177/4.4", "9177/4.5", "9177/4.6", "9177/7.2",
                                "7641/4.5", "7252/4.4", "8613/4.1.3.5", "8613/C.1"]
                               + (["7252/4.8.2"] if notify_expiry else []),
                    topology="IPv4 loopback, separate processes, deterministic App clock",
                    limits="Service profile. No wall timing, protected serial or release credit.")
    elif immediate_reply:
        import q2_single
        profile, schedule = q2_single.PROFILE, q2_single.schedule()
        helpers.append(q2_single)
        references = ["9177/4.4", "9177/7.2", "7252/4.4", "7252/4.5", "7252/5.2.2",
                      "7252/5.9.3.4", "7252/5.10.6", "7959/2.4"]
    elif deferred_reply or deferred_progress:
        import q2_deferred
        if deferred_progress:
            profile, schedule = q2_deferred.PROGRESS, q2_deferred.progress_schedule()
        else:
            profile, schedule = q2_deferred.PROFILE, q2_deferred.schedule()
        helpers.append(q2_deferred)
        references = ["9177/4.4", "9177/6", "9177/7.2", "7252/4.4", "7252/4.5",
                      "7252/5.2.2", "7252/5.3.2", "7252/5.10.6"]
    elif upload_history or report_ids or report_match:
        import q1_history
        profile = q1_history.ID_PROFILE if report_ids else q1_history.PROFILE
        if report_match:
            profile = q1_history.MATCH_PROFILE
        schedule = q1_history.schedule(report_ids=report_ids, report_match=report_match)
        helpers.append(q1_history)
        references.extend(["7252/4.5", "7252/5.3.2"])
    elif reply_spacing or reply_progress or reply_late_poll:
        import q2_spacing
        if reply_late_poll:
            profile, schedule = q2_spacing.LATE_PROFILE, q2_spacing.late_schedule()
        elif reply_progress:
            profile, schedule = q2_spacing.PROGRESS_PROFILE, q2_spacing.progress_schedule()
        else:
            profile, schedule = q2_spacing.PROFILE, q2_spacing.schedule()
        helpers.append(q2_spacing)
        references = ["9177/4.4", "9177/4.6", "9177/6", "9177/7.1", "9177/7.2",
                      "7252/4.4", "7252/5.3.2", "7252/5.10.5", "7252/5.10.6"]
        if reply_progress or reply_late_poll:
            references.append("9177/10.3.2")
    elif combined or combined_delivery or combined_full:
        import q1_combined
        import q1_continue
        if combined_full:
            profile, schedule = q1_combined.FULL, q1_combined.full_schedule()
        elif combined_delivery:
            profile, schedule = q1_combined.DELIVERY, q1_combined.delivery_schedule()
            references.extend(["9177/4.6", "7252/4.5"])
        else:
            profile, schedule = q1_combined.PROFILE, q1_combined.schedule()
        helpers.extend((q1_combined, q1_continue))
        references.extend(["9177/4.4", "9177/4.7", "9177/7.1", "7252/5.3.2", "7252/5.10.5",
                           "7252/5.10.6"])
    elif repair_capacity:
        import q1_capacity
        import q1_continue
        profile, schedule = q1_capacity.PROFILE, q1_capacity.schedule()
        helpers.extend((q1_continue, q1_capacity))
        references.extend(["9177/2", "9177/7.1", "7252/5.3.2"])
    elif continue_recovery or repair_spacing or repair_boundary or repair_feedback:
        import q1_continue
        if repair_feedback:
            profile, schedule = q1_continue.QUEUED_PROFILE, q1_continue.queued_schedule()
        elif repair_boundary:
            profile, schedule = q1_continue.BOUNDARY_PROFILE, q1_continue.boundary_schedule()
        elif repair_spacing:
            profile, schedule = q1_continue.SPACING_PROFILE, q1_continue.spacing_schedule()
        else:
            profile, schedule = q1_continue.PROFILE, q1_continue.schedule()
        helpers.append(q1_continue)
        references = ["9177/4.3", "9177/7.1", "9177/7.2", "7252/4.4", "7252/5.3.2", "9175/3.3"]
        if repair_spacing or repair_boundary or repair_feedback:
            references.append("9177/5")
        if repair_boundary:
            references.extend(["9177/2", "9177/6"])
        if repair_feedback:
            references.extend(["9177/6", "7252/4.5"])
    elif reply_recovery or reply_isolation or reply_large:
        import q1_reply
        if reply_isolation:
            profile = q1_reply.ISOLATION
            schedule = q1_reply.isolation_schedule()
            references.append("7252/5.10.1")
        elif reply_large:
            profile = q1_reply.LARGE_PROFILE
            schedule = q1_reply.schedule(large=True)
        else:
            profile = q1_reply.PROFILE
            schedule = q1_reply.schedule()
        helpers.append(q1_reply)
        references.extend(["9177/4.4", "9177/4.6", "9177/4.7", "7252/5.10.5", "7252/5.10.6"])
    else:
        profile = PROFILE + scope
        schedule = order(body_token, pressure, response_tokens=response_tokens)
    return dict(profile=profile, order=schedule,
                binaries=binaries,
                fixture=source_digest(FIXTURE), driver=source_digest(Path(__file__)),
                helpers=[source_digest(Path(mod.__file__)) for mod in helpers],
                references=references,
                topology="IPv4 loopback, separate processes, unprotected, deterministic App clock",
                limits="Role controls only. No discovery, protected traffic, wall timing or release credit.")


def verify(folder, files, seal, body_token=False, pressure=False, *, response_tokens=False,
           reply_recovery=False, reply_large=False, continue_recovery=False, reply_isolation=False, combined=False,
           combined_delivery=False, combined_full=False, repair_spacing=False, repair_boundary=False, repair_feedback=False, repair_capacity=False, reply_spacing=False, reply_progress=False,
           reply_late_poll=False, upload_history=False, deferred_reply=False, deferred_progress=False,
           immediate_reply=False, notify=False, notify_continue=False, notify_age=False, notify_repair=False, notify_expiry=False,
           report_ids=False, report_match=False,
           retention=False, retention_boundary=False, observe_replacement=False, observe_repair=False, observe_renewal=False,
           observe_replies=False):
    finish = read_record(folder/"finish.json", seal, "finish receipt mismatch")
    require(finish.keys() == {"plan", "hashes"} and type(finish["hashes"]) is list
            and all(type(pin) is str for pin in finish["hashes"]), "invalid finish receipt")
    frozen = plan(files, body_token, pressure, response_tokens=response_tokens,
                  reply_recovery=reply_recovery, reply_large=reply_large, continue_recovery=continue_recovery,
                  reply_isolation=reply_isolation, combined=combined, combined_delivery=combined_delivery,
                  combined_full=combined_full,
                  repair_spacing=repair_spacing, repair_boundary=repair_boundary, repair_feedback=repair_feedback,
                  repair_capacity=repair_capacity, reply_spacing=reply_spacing,
                  reply_progress=reply_progress, reply_late_poll=reply_late_poll,
                  upload_history=upload_history, report_ids=report_ids, report_match=report_match,
                  deferred_reply=deferred_reply,
                  deferred_progress=deferred_progress, immediate_reply=immediate_reply,
                  notify=notify, notify_continue=notify_continue, notify_age=notify_age, notify_repair=notify_repair, notify_expiry=notify_expiry,
                  retention=retention,
                  retention_boundary=retention_boundary, observe_replacement=observe_replacement,
                  observe_repair=observe_repair, observe_renewal=observe_renewal,
                  observe_replies=observe_replies)
    recorded = read_record(folder/"plan.json", finish["plan"], "changed plan")
    require(encode(recorded) == encode(frozen), "changed plan")
    schedule = frozen["order"]
    names = [f"trial-{i:03}.json" for i in range(len(schedule))]
    require({p.name for p in folder.iterdir()} == {*names, "finish.json", "plan.json"}, "file set")
    require(len(finish["hashes"]) == len(set(finish["hashes"])) == len(schedule), "missing or copied trial")
    workers = set()
    histories = set()
    last = 0
    results = []
    for i, (name, expected, pin) in enumerate(zip(names, schedule, finish["hashes"], strict=True)):
        path = folder/name
        row = read_record(path, pin, "trial digest")
        require(type(row["index"]) is int and row["index"] == i
                and encode([row["side"], row["role"], row["case"]]) == encode(expected)
                and type(row["start"]) is int and type(row["end"]) is int
                and last <= row["start"] < row["end"] and row["binary"] == digest(files[row["side"]]),
                "wrong trial")
        last = row["end"]
        if "worker" in row:
            process = tuple(row["worker"][:2])
            require(process not in workers, "process already counted")
            workers.add(process)
        if "error" in row:
            require("exit" not in row and row["status"] == "INCOMPLETE", "interrupted trial")
        else:
            replay(row)
            history = step_history(row["steps"])
            require(history not in histories, "repeated step history")
            histories.add(history)
        results.append(row)
    if notify_expiry:
        import q2_expiry
        return q2_expiry.assess(results)
    if notify or notify_continue or notify_age or notify_repair:
        import q2_notify
        return q2_notify.assess_resets(results)
    return results


def save(path, obj):
    with path.open("xb") as f:
        f.write(encode(obj)+b"\n")
    return digest(path)


def capture(folder, files, body_token=False, pressure=False, *, response_tokens=False,
            reply_recovery=False, reply_large=False, continue_recovery=False, reply_isolation=False, combined=False,
            combined_delivery=False, combined_full=False, repair_spacing=False, repair_boundary=False, repair_feedback=False, repair_capacity=False, reply_spacing=False, reply_progress=False,
            reply_late_poll=False, upload_history=False, deferred_reply=False, deferred_progress=False,
            immediate_reply=False, notify=False, notify_continue=False, notify_age=False, notify_repair=False, notify_expiry=False,
            report_ids=False, report_match=False,
            retention=False, retention_boundary=False, observe_replacement=False, observe_repair=False, observe_renewal=False,
            observe_replies=False):
    require(not folder.is_relative_to(ROOT) and not folder.exists(), "new private destination required")
    frozen = plan(files, body_token, pressure, response_tokens=response_tokens,
                  reply_recovery=reply_recovery, reply_large=reply_large, continue_recovery=continue_recovery,
                  reply_isolation=reply_isolation, combined=combined, combined_delivery=combined_delivery,
                  combined_full=combined_full,
                  repair_spacing=repair_spacing, repair_boundary=repair_boundary, repair_feedback=repair_feedback,
                  repair_capacity=repair_capacity, reply_spacing=reply_spacing,
                  reply_progress=reply_progress, reply_late_poll=reply_late_poll,
                  upload_history=upload_history, report_ids=report_ids, report_match=report_match,
                  deferred_reply=deferred_reply,
                  deferred_progress=deferred_progress, immediate_reply=immediate_reply,
                  notify=notify, notify_continue=notify_continue, notify_age=notify_age, notify_repair=notify_repair, notify_expiry=notify_expiry,
                  retention=retention,
                  retention_boundary=retention_boundary, observe_replacement=observe_replacement,
                  observe_repair=observe_repair, observe_renewal=observe_renewal,
                  observe_replies=observe_replies)
    folder.mkdir()
    record = dict(plan=save(folder/"plan.json", frozen), hashes=[])
    for i, (side, role, case) in enumerate(frozen["order"]):
        row = dict(index=i, side=side, role=role, case=case, binary=frozen["binaries"][side],
                   steps=[], start=time.monotonic_ns())
        try:
            acquire(files[side], row)
        except (AssertionError, IndexError, KeyError, ValueError, OSError, psutil.Error,
                queue.Empty, subprocess.TimeoutExpired) as exc:
            row.update(status="INCOMPLETE", error=f"{type(exc).__name__} {str(exc)[:120]}")
        row["end"] = time.monotonic_ns()
        record["hashes"].append(save(folder/f"trial-{i:03}.json", row))
        marks = row.get("marks", {})
        reason = row.get("error") or marks.get("error") or marks.get("blocked", "")
        status = row["status"]
        if ((notify or notify_continue or notify_age or notify_repair) and status == "PASS" and "-foreign-" not in case
                and case.rsplit("-", 1)[-1].isdigit()):
            status = "SILENT (pending controls)"
        if notify_expiry and "-own-" in case and status == "PASS":
            status += " (pending controls)"
        if notify_repair and case.endswith("-response") and "blocked" not in marks:
            status += " (pending controls)"
        print(i, side, role, case, status, reason, flush=True)
        require(sum(p.stat().st_size for p in folder.iterdir()) <= 8*1024**2, "evidence budget")
    require(plan(files, body_token, pressure, response_tokens=response_tokens,
                 reply_recovery=reply_recovery, reply_large=reply_large, continue_recovery=continue_recovery,
                 reply_isolation=reply_isolation, combined=combined, combined_delivery=combined_delivery,
                 combined_full=combined_full,
                 repair_spacing=repair_spacing, repair_boundary=repair_boundary, repair_feedback=repair_feedback,
                 repair_capacity=repair_capacity, reply_spacing=reply_spacing,
                 reply_progress=reply_progress, reply_late_poll=reply_late_poll,
                 upload_history=upload_history, report_ids=report_ids, report_match=report_match,
                 deferred_reply=deferred_reply,
                 deferred_progress=deferred_progress, immediate_reply=immediate_reply,
                 notify=notify, notify_continue=notify_continue, notify_age=notify_age, notify_repair=notify_repair, notify_expiry=notify_expiry,
                 retention=retention,
                 retention_boundary=retention_boundary, observe_replacement=observe_replacement,
                 observe_repair=observe_repair, observe_renewal=observe_renewal,
                 observe_replies=observe_replies) == frozen, "inputs changed")
    return save(folder/"finish.json", record)


if __name__ == "__main__":
    from collections import Counter

    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("folder", type=Path)
    cli.add_argument("images", nargs="+", type=Path)
    cli.add_argument("--verify", metavar="FINISH_SHA256")
    mode = cli.add_mutually_exclusive_group()
    mode.add_argument("--slot-pressure", action="store_true", help="offer a third upload before repair")
    mode.add_argument("--body-token", action="store_true", help="separate client run with one token per body")
    mode.add_argument("--response-tokens", action="store_true",
                      help="vary the missing block, report token and final receipt independently")
    mode.add_argument("--reply-recovery", action="store_true",
                      help="check missing Q-Block2 reply fragments on one server image")
    mode.add_argument("--reply-large", action="store_true",
                      help="check full-size blocks and a partial tail with static and borrowed replies")
    mode.add_argument("--reply-isolation", action="store_true",
                      help="select two retained replies by query or Request-Tag on one server image")
    mode.add_argument("--reply-late-poll", action="store_true",
                      help="resume after a long poll gap during Q-Block2 delivery and repair")
    mode.add_argument("--reply-progress", action="store_true",
                      help="withhold Q-Block2 Continue and check delayed recovery")
    mode.add_argument("--reply-spacing", action="store_true",
                      help="check Q-Block2 repair sets on live and completed GET responses")
    mode.add_argument("--repair-spacing", action="store_true",
                      help="check NON Q-Block1 timing across requested repair sets")
    mode.add_argument("--repair-boundary", action="store_true",
                      help="check repairs during and after the last Q-Block1 upload window")
    mode.add_argument("--repair-capacity", action="store_true",
                      help="check queued Q-Block1 repair admission and retry with both token policies")
    mode.add_argument("--repair-feedback", action="store_true",
                      help="deliver a second Q-Block1 missing report during queued repairs")
    mode.add_argument("--combined-full", action="store_true",
                      help="check full reply copy, callback and buffer retry after delayed feedback")
    mode.add_argument("--combined-delivery", action="store_true",
                      help="check a complete multi-set reply after delayed upload feedback")
    mode.add_argument("--combined", action="store_true",
                      help="check client reply recovery, delayed upload feedback and caller metadata")
    mode.add_argument("--deferred-progress", action="store_true",
                      help="withhold Continue during ordinary deferred Q-Block2, then check recovery")
    mode.add_argument("--notify", action="store_true",
                      help="check Q-Block2 Observe progress, repair and Reset with the notify image")
    mode.add_argument("--notify-expiry", action="store_true",
                      help="check deferred Observe Reset lifetime and actual MID reuse with the notify image")
    mode.add_argument("--notify-repair", action="store_true",
                      help="distinguish a Reset for a repair response from one for a notification")
    mode.add_argument("--notify-age", action="store_true",
                      help="reject each registration block at the same elapsed App time after send")
    mode.add_argument("--notify-continue", action="store_true",
                      help="check Observe cancellation after explicit Continue and final-block repair")
    mode.add_argument("--immediate-reply", action="store_true",
                      help="check immediate ACK, Q-Block2 selection, one-slot refusal and recovery")
    mode.add_argument("--deferred-reply", action="store_true",
                      help="check deferred Q-Block2 dispatch, repair spacing and expiry")
    mode.add_argument("--report-match", action="store_true",
                      help="change only the second report MID after losing the same Q-Block1 repair")
    mode.add_argument("--report-ids", action="store_true",
                      help="check Q-Block1 report MID boundaries and each duplicate position")
    mode.add_argument("--upload-history", action="store_true",
                      help="check 32 KiB NON Q-Block1 feedback, report history and a new write")
    mode.add_argument("--continue-recovery", action="store_true",
                      help="check NON Q-Block1 client pacing across two set boundaries")
    mode.add_argument("--observe-replies", action="store_true",
                      help="distinguish repair replies from terminal Observe notifications")
    mode.add_argument("--observe-renewal", action="store_true",
                      help="renew or replace an observation with an outstanding Q-Block2 repair")
    mode.add_argument("--observe-repair", action="store_true",
                      help="supersede an incomplete notification during a Q-Block2 repair")
    mode.add_argument("--observe-replacement", action="store_true",
                      help="replace a partial NON Q-Block2 notification in one receive slot")
    mode.add_argument("--retention", action="store_true",
                      help="check ordinary Q-Block2 GET expiry with one receive body")
    mode.add_argument("--retention-boundary", action="store_true",
                      help="check ordinary GET response arrival one tick before, at and after expiry")
    args = cli.parse_args()
    target = args.folder.resolve()
    images = [p.resolve(strict=True) for p in args.images]
    selected = dict(response_tokens=args.response_tokens, reply_recovery=args.reply_recovery,
                    reply_large=args.reply_large, continue_recovery=args.continue_recovery, reply_isolation=args.reply_isolation,
                    combined=args.combined, combined_delivery=args.combined_delivery,
                    combined_full=args.combined_full,
                    repair_spacing=args.repair_spacing, repair_boundary=args.repair_boundary,
                    repair_feedback=args.repair_feedback, repair_capacity=args.repair_capacity,
                    reply_spacing=args.reply_spacing,
                    reply_progress=args.reply_progress, reply_late_poll=args.reply_late_poll,
                    upload_history=args.upload_history, report_ids=args.report_ids, report_match=args.report_match,
                    deferred_reply=args.deferred_reply,
                    deferred_progress=args.deferred_progress, immediate_reply=args.immediate_reply,
                    notify=args.notify, notify_continue=args.notify_continue, notify_age=args.notify_age,
                    notify_repair=args.notify_repair, notify_expiry=args.notify_expiry,
                    retention=args.retention, retention_boundary=args.retention_boundary,
                    observe_replacement=args.observe_replacement, observe_repair=args.observe_repair,
                    observe_renewal=args.observe_renewal, observe_replies=args.observe_replies)
    seal = args.verify
    if seal is None:
        seal = capture(target, images, args.body_token, args.slot_pressure, **selected)
    print("finish", seal, flush=True)
    trials = verify(target, images, seal, args.body_token, args.slot_pressure, **selected)
    if args.notify_expiry:
        for row in trials:
            if row["status"] != "PASS":
                print(row["index"], row["role"], row["case"], row["status"],
                      row.get("error") or row.get("missing_controls") or row.get("marks"))
    if args.notify_repair:
        import q2_notify
        for detail in q2_notify.repair_diagnostics(trials):
            print(json.dumps(detail, sort_keys=True))
    print(Counter((row["side"], row["role"], row["status"]) for row in trials))
    if any(row["status"] in ("INCOMPLETE", "INCONCLUSIVE") for row in trials):
        sys.exit(3)
    if any(row["status"] == "FAIL" for row in trials):
        sys.exit(1)
