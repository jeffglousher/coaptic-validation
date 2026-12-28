"""Synthetic counter transactions. No endpoint or acquisition credit."""
from copy import deepcopy
from hashlib import sha256
import unittest

import native_observe as server
import observe_cancellation as cancel
import wire


def counter(*, log=b"", separate=None, confirmable=True, challenge="010203040506", arm=None):
    events = []
    ports = {"watch": [5010, 5011], "write": [5012, 5011]}
    prefix = bytes.fromhex(challenge)
    token = prefix + b"\xb1"
    other = prefix + b"\xb2"

    def emit(channel, action, data, gap=0, duration=1000):
        previous = events[-1]["end"] if events else 0
        now = previous + gap
        guard = [previous, now] if action == "send" and data[0] == 0x47 else None
        port, peer = ports[channel]
        events.append(dict(who=channel, action=action, packet=data.hex(), guard=guard, port=port,
                           server=peer, at=now, end=now + duration))

    def change(mid):
        emit("write", "send", b"\x47\x02\x00" + bytes([mid]) + prefix + b"\xb0\xb7counter", server.GAP)
        emit("write", "receive", b"\x67\x44\x00" + bytes([mid]) + prefix + b"\xb0")

    def notify(mid, tag, value, serial, reset=False):
        data = bytes([0x47 if confirmable else 0x57, 69, 0, mid]) + tag + b"\x61" + bytes([serial]) + b"\xff" + value
        emit("watch", "receive", data)
        if reset or confirmable:
            emit("watch", "send", bytes([0x70 if reset else 0x60, 0, 0, mid]))

    emit("watch", "send", b"\x47\x01\x00\x40" + token + b"\x60\x57counter")
    empty = b"\x60\x00\x00\x40"
    if separate == "early":
        emit("watch", "receive", empty)
    header = b"\x57\x45\x00\x34" if separate else b"\x67\x45\x00\x40"
    emit("watch", "receive", header + token + b"\x60\xff0")
    if separate == "late":
        emit("watch", "ack_wait", empty)
    if separate == "missing":
        emit("watch", "ack_wait", b"", duration=2 * server.NS)
    change(65)
    if arm is not None:
        notify(1, token, b"1", 1, reset=arm == "reset")
        if arm == "explicit":
            emit("watch", "send", b"\x47\x01\x00\x42" + token + b"\x61\x01\x57counter", server.GAP)
            emit("watch", "receive", b"\x67\x45\x00\x42" + token + b"\xff1")
        change(67)
        emit("watch", "quiet", b"", duration=5 * server.NS)
        emit("write", "send", b"\x47\x01\x00\x44" + prefix + b"\xb3\xb7counter")
        emit("write", "receive", b"\x67\x45\x00\x44" + prefix + b"\xb3\xff2")
        missing = separate == "missing"
        expected = dict(missing=[64] if missing else [],
                        registrations=["NON without ACK" if missing else "NON with ACK" if separate else "ACK"],
                        serials=[0, 1], mid="0001", reset="0001" if arm == "reset" else None,
                        sizes=[], final="2", notification="CON" if confirmable else "NON")
        stream = log.decode().strip()
        owner = dict(worker=11, launcher=11, start=2, worker_image="f"*64, port=5011,
                     bindings=[["127.0.0.1", 5011]], stderr=log.hex(), bytes=len(log))
        grade = "FAIL" if missing else "PARTIAL" if log else "PASS"
        return dict(arm=arm, nonce=challenge, ns=events[-1]["end"], events=events, begin=server.NS,
                    end=20*server.NS, owner=owner, observation=expected, stream=stream,
                    result=dict(grade=grade, diagnostic="unresolved" if log else "empty"),
                    window=dict(ports=ports, extra=[], ns=120_000_000),
                    diagnostics=sha256(stream.encode()).hexdigest())
    notify(1, token, b"1", 1)
    change(66)
    notify(2, token, b"2", 2)
    emit("watch", "send", b"\x47\x01\x00\x43" + token + b"\x61\x01\x57counter", server.GAP)
    emit("watch", "receive", b"\x67\x45\x00\x43" + token + b"\xff2")
    change(68)
    emit("watch", "quiet", b"", duration=5 * server.NS)
    emit("watch", "send", b"\x47\x01\x00\x45" + other + b"\x60\x57counter")
    emit("watch", "receive", b"\x67\x45\x00\x45" + other + b"\x60\xff3")
    change(70)
    notify(3, other, b"4", 1, reset=True)
    change(71)
    emit("watch", "quiet", b"", duration=5 * server.NS)
    emit("write", "send", b"\x47\x01\x00\x48" + prefix + b"\xb3\xb7counter")
    emit("write", "receive", b"\x67\x45\x00\x48" + prefix + b"\xb3\xff5")

    missing = separate == "missing"
    expected = dict(explicit=True, reset=True, final="5", late=[], quiet_ns=[5 * server.NS] * 2,
                    missing_ack_mids=[64] if missing else [], notifications=["CON" if confirmable else "NON"] * 3,
                    registrations=["NON without ACK" if missing else "NON with ACK" if separate else "ACK", "ACK"],
                    serials=[[0, 1, 2], [0, 1]], status="FAIL" if missing else "PASS",
                    reason="No ACK for CON registration within budget" if missing else "Counter lifecycle completed")
    result = dict(expected, size2_without_block2=[])
    if log and not missing:
        result.update(status="PARTIAL", reason="Closing traffic or process diagnostics need review")
    stream = log.decode().strip()
    row = dict(actor="fixture", nonce=challenge, ns=events[-1]["end"], events=events,
               window=dict(ports=ports, extra=[], ns=120_000_000), observation=expected, result=result,
               stream=stream, diagnostics=sha256(stream.encode()).hexdigest())
    owner = dict(actor="fixture", port=5011, stderr=log.hex(), bytes=len(log))
    return row, owner


LINE = b"Jan 02 08:04:55.123 ALRT got RST for mid=0x0003\n"


class Cancellation(unittest.TestCase):
    def test_both_arms_both_notification_types(self):
        for arm in cancel.ARMS:
            for con in (True, False):
                row = counter(arm=arm, confirmable=con)
                result = cancel.check_trial(row, "f"*64, set())
                self.assertEqual(result["grade"], "PASS")
                self.assertEqual(result["notification"], "CON" if con else "NON")

    def test_missing_registration_ack_precedes_cancellation(self):
        for arm in cancel.ARMS:
            for separate in ("early", "late", "missing"):
                row = counter(arm=arm, separate=separate, log=b"warning\n")
                result = cancel.check_trial(row, "f"*64, set())
                self.assertEqual(result["grade"], "FAIL" if separate == "missing" else "PARTIAL")

    def test_alert_stays_partial_even_on_match(self):
        row = counter(arm="reset", log=LINE.replace(b"0003", b"0001"))
        row["result"]["diagnostic"] = "single matching Reset diagnostic"
        self.assertEqual(cancel.check_trial(row, "f"*64, set())["grade"], "PARTIAL")
        row["result"]["grade"] = "PASS"
        with self.assertRaises(ValueError):
            cancel.check_trial(row, "f"*64, set())

    def test_shifted_clocks_and_changed_owner(self):
        row = counter(arm="reset")
        seen = set()
        cancel.check_trial(row, "f"*64, seen)
        row["owner"]["worker"] += 1
        for event in row["events"]:
            event["at"] += 10
            event["end"] += 10
            if event["guard"]:
                event["guard"] = [v+10 for v in event["guard"]]
        row["ns"] += 10
        with self.assertRaisesRegex(ValueError, "reused"):
            cancel.check_trial(row, "f"*64, seen)
        for key, value in [("worker_image", "0"*64), ("bindings", [["127.0.0.1", 5010]]), ("start", 22)]:
            bad = dict(row, owner=dict(row["owner"], **{key: value}))
            with self.assertRaises(ValueError):
                cancel.check_trial(bad, "f"*64, set())

    def test_every_packet_and_silence(self):
        for arm in cancel.ARMS:
            original = counter(arm=arm)
            for i in range(len(original["events"])):
                row = deepcopy(original)
                event = row["events"][i]
                packet = bytearray.fromhex(event["packet"])
                if packet:
                    packet[min(4, len(packet)-1)] ^= 1
                    event["packet"] = packet.hex()
                else:
                    event["end"] = event["at"] + server.NS
                with self.assertRaises((ValueError, wire.Mismatch)):
                    cancel.check_trial(row, "f"*64, set())

    def test_cancellation_arm_and_readback(self):
        row = counter(arm="explicit")
        for field, value in [("arm", "reset"), ("events", row["events"][:-1]), ("extra_stdout", "ff"),
                             ("observation", dict(row["observation"], final="3"))]:
            with self.assertRaises(ValueError):
                cancel.check_trial(dict(row, **{field: value}), "f"*64, set())

    def test_setup_error_cannot_hide_traffic(self):
        row = dict(slot=0, actor="fixture", arm="explicit", nonce="010203040506", image="f"*64,
                   begin=1, end=2, error="AssertionError", events=[], owner=dict(stderr="", bytes=0),
                   stream="", diagnostics=sha256(b"").hexdigest())
        self.assertEqual(cancel.setup_error(row)["grade"], "SETUP ERROR")
        for key, value in [("events", [{}]), ("early", True), ("extra_stdout", "ff"), ("error", "timeout"),
                           ("window", {"extra": ["ff"]}), ("owner", dict(stderr="00", bytes=1)),
                           ("result", {}), ("stream", "alert")]:
            with self.assertRaises(ValueError):
                cancel.setup_error(dict(row, **{key: value}))

    def test_worker_start_tolerance_does_not_shorten_capture(self):
        row = counter(arm="reset")
        row["begin"] = 2 * server.NS
        row["end"] = row["begin"] + row["ns"] + row["window"]["ns"] - 10_000_000
        with self.assertRaisesRegex(ValueError, "short process"):
            cancel.check_trial(row, "f"*64, set())

    def test_distinguish_worker_and_launcher(self):
        row = counter(arm="explicit")
        with self.assertRaisesRegex(ValueError, "launcher"):
            cancel.check_trial(row, "f"*64, set(), "a"*64)
        self.assertEqual(cancel.check_trial(row, "f"*64, set(), "f"*64)["launcher_evidence"], "same process")
        row["owner"]["launcher"] = 12
        self.assertEqual(cancel.check_trial(row, "f"*64, set(), "a"*64)["launcher_evidence"], "plan only")

    def test_rotation_balances_order(self):
        positions = list(cancel.positions())
        self.assertEqual(positions[:10], positions[10:][::-1])
        for actor in server.ORDER:
            self.assertEqual(positions.count((actor, "explicit")), 2)
            self.assertEqual(positions.count((actor, "reset")), 2)


class ServerReplay(unittest.TestCase):
    def test_diagnostic_is_separate_from_strict_grade(self):
        for actor in server.ORDER:
            row, receipt = counter(log=LINE)
            row["actor"] = receipt["actor"] = actor
            out = server.replay(row, receipt)
            self.assertEqual((out["grade"], out["wire"]), ("PARTIAL", "verified"))
            row["result"]["status"] = "PASS"
            with self.assertRaises(ValueError):
                server.replay(row, receipt)

    def test_ambiguous_or_wrong_reset_stays_open(self):
        for log in (LINE * 2, LINE[:-1], LINE.replace(b"0003", b"0002"), LINE + b" ", b"other"):
            self.assertEqual(server.replay(*counter(log=log))["wire"], "unresolved")
        self.assertEqual(server.replay(*counter(log=LINE, confirmable=False))["wire"], "unresolved")
        row, owner = counter(log=LINE)
        for change in (dict(bytes=1), dict(stderr=""), dict(port=5010), dict(actor="another")):
            with self.assertRaises(ValueError):
                server.replay(row, dict(owner, **change))

    def test_empty_ack_order_and_absence(self):
        for order in (None, "early", "late"):
            self.assertEqual(server.replay(*counter(separate=order))["grade"], "PASS")
        for log in (b"", LINE):
            row, receipt = counter(separate="missing", log=log)
            self.assertEqual(server.replay(row, receipt)["grade"], "FAIL")
            row["events"][2]["end"] -= 1
            with self.assertRaises(ValueError):
                server.replay(row, receipt)

    def test_worker_cannot_start_after_exchange(self):
        row, owner = counter()
        start = server.datetime.fromisoformat("2000-01-01T00:00:00+00:00")
        row["span"] = [server.NS, row["ns"] + 2 * server.NS]
        for offset in (0, 2, 30):
            with self.assertRaises(ValueError):
                server.bind_trial(row, dict(owner, worker=1, start=start.timestamp() + offset), start, set())

    def test_shifted_copy_is_not_independent(self):
        seen = set()
        start = server.datetime.fromisoformat("2000-01-01T00:00:00+00:00")
        row, owner = counter()
        row["span"] = [0, row["ns"] + server.NS]
        server.bind_trial(row, dict(owner, worker=1, start=start.timestamp()), start, seen)
        copy, receipt = counter(challenge="070809101112")
        for event in copy["events"]:
            for field in ("at", "end"):
                event[field] += 50
            if event["guard"]:
                event["guard"] = [t + 50 for t in event["guard"]]
        copy["ns"] += 50
        copy["span"] = [0, copy["ns"] + server.NS]
        self.assertEqual(server.replay(copy, receipt)["grade"], "PASS")
        with self.assertRaisesRegex(ValueError, "reused"):
            server.bind_trial(copy, dict(receipt, worker=2, start=start.timestamp()), start, seen)

    def test_service_grade_does_not_clear_size_finding(self):
        row, owner = counter()
        event = row["events"][1]
        event["packet"] = event["packet"].replace("60ff30", "60d10901ff30")
        row["result"]["size2_without_block2"] = [1]
        result = server.replay(row, owner)
        self.assertEqual((result["grade"], result["wire"]), ("PASS", "unresolved"))
        self.assertIn("Size2", result["note"])

    def test_misassigned_reference(self):
        cell = dict(actor="fixture", id=1, grade="PASS")
        first = dict(slot=3, grade="PARTIAL", proof="a"*64, wire="verified", diagnostic="single matching Reset diagnostic")
        item = dict(source="Reset log review", pointer="rows", slot=3, sidecar=first["proof"],
                    outcome="PARTIAL", revisions=["c"*40])
        review = dict(observe_diagnostics={"fixture": first}, rows=[dict(cell=1, supplements=[item])], clean_core="c"*40)
        server.check_reference(review, cell, first)
        for change in (dict(slot=2), dict(sidecar="b"*64), dict(outcome="PASS"), dict(revisions=[])):
            bad = deepcopy(review)
            bad["rows"][0]["supplements"][0].update(change)
            with self.assertRaises(ValueError):
                server.check_reference(bad, cell, first)

    def test_controls_and_option_coherence(self):
        row, owner = counter()
        for i, before, after in [(4, "6101ff31", "61ff"), (8, "6102ff32", "6101ff32"),
                                  (8, "6102ff32", "610260ff32"), (19, "b261", "b161"),
                                  (20, "70000003", "70000001"), (25, "ff35", "ff34")]:
            changed = deepcopy(row)
            event = changed["events"][i]
            self.assertIn(before, event["packet"])
            event["packet"] = event["packet"].replace(before, after)
            with self.assertRaises((ValueError, wire.Mismatch)):
                server.replay(changed, owner)

    def test_clock_channel_and_quiet_guards(self):
        row, owner = counter()
        for i, change in [(1, dict(who="write")), (2, dict(guard=[0, 1])),
                          (5, dict(port=5012)), (14, dict(packet="60000001")),
                          (23, dict(end=row["events"][23]["end"] - 1))]:
            changed = deepcopy(row)
            changed["events"][i].update(change)
            with self.assertRaises(ValueError):
                server.replay(changed, owner)
        with self.assertRaises(ValueError):
            server.replay(dict(row, events=row["events"][:-1]), owner)
        row["window"]["extra"] = [1]
        with self.assertRaises(ValueError):
            server.replay(row, owner)
