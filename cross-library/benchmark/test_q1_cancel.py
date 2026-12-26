"""Negative controls for the Q-Block1 driver. No live endpoint required."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import q1_cancel as probe


def train(tag, shared=True):
    base = 1 if tag == b"A" else 11
    return [probe.wire.coap_message(
        3, base+i, bytes([base if shared else base+i]),
        [(11, b"sink"), (19, bytes([value])), (60, probe.mid(3000)), (292, tag)],
        probe.BODY[1024*i:1024*(i+1)], non=True)
        for i, value in enumerate((14, 30, 38))]


def cancelled(reply, shared=True):
    def step(action, tick, packet=None):
        if action in ("start", "fresh"):
            return train(b"A" if action == "start" else b"B", shared), []
        if action == "cancel":
            return [], ["CANCEL true"]
        if action == "take":
            return [], ["CANCELLED" if tick == 5 else "STORED"]
        if tick == 5000:
            return reply(packet), []
        return [], []
    return step


def pressure(release, *, late=False, bad_count=False, wrong_refusal=False):
    """Model either retention or deletion, independent of the supplied Reset."""
    writes = 0
    reported = set()

    def step(action, tick, packet=None, channel=0):
        nonlocal writes
        if channel == 1:
            if packet[0] == 0x70:
                return [], []
            n = writes + int(bad_count and tick == 14004)
            return [b"\x62\x45" + packet[2:6] + b"\xff" + n.to_bytes(4, "big")], []
        if tick in (5000, 14000) and tick not in reported:
            reported.add(tick)
            lanes = (1,) if release and not late and tick == 14000 else (0, 1)
            return [probe.report(probe.fragment(k, 0), k+1, tick+k) for k in lanes], []
        if packet == probe.fragment(2, 0) and not release:
            token = b"wrong" if wrong_refusal else probe.wire.packet_token(packet)
            return [probe.wire.coap_message(141, 6, token, [], non=True)], []
        for lane in (0, 1, 2, 3):
            final = (probe.fragment(lane, lane+1, True) if lane < 2
                     else probe.fragment(lane, 3))
            if packet == final and (lane or not release):
                writes += 1
                return [probe.stored(packet, 10+writes)], ["WRITE " + probe.BODIES[lane].hex()]
        return [], []
    return step


class Q1Cancellation(unittest.TestCase):
    def test_reverse_order_and_separate_profiles(self):
        schedules = [probe.order(), probe.order(True), probe.order(pressure=True)]
        self.assertEqual([len(s) for s in schedules], [64, 36, 28])
        seen = set()
        for s in schedules:
            half = len(s)//2
            self.assertEqual(s[:half], s[::-1][:half])
            seen.update(map(tuple, s))
        self.assertEqual(len(seen), 64)
        with self.assertRaises(ValueError):
            probe.order(True, True)

    def test_distinct_and_shared_tokens_cannot_substitute(self):
        exact = lambda packet: [probe.reset(packet)]
        for shared in (False, True):
            for requested in (False, True):
                case = ("shared-" if requested else "") + "reuse-1"
                step = cancelled(exact, shared)
                if shared == requested:
                    self.assertTrue(probe.exercise_client(step, case, {}))
                else:
                    with self.assertRaisesRegex(ValueError, "token profile"):
                        probe.exercise_client(step, case, {})

    def test_fresh_upload_does_not_hide_wrong_reset(self):
        for result in ([], [b"\x70\x00\x31\x01"], [b"\x70\x00\x31\x00\xff"],
                       [b"\x70\x00\x31\x00"]*2):
            marks = {}
            step = cancelled(lambda _: result)
            self.assertFalse(probe.exercise_client(step, "shared-cancel-2", marks))
            self.assertTrue(marks["fresh"])

    def test_only_matching_reset_releases_capacity(self):
        for case in ("keep", "current", "latest", "replaced", "overdue", "other-mid", "foreign"):
            for release in (True, False):
                marks = {}
                step = pressure(release, late=case in ("latest", "replaced"))
                ok = probe.exercise_server(step, "pressure-"+case, marks)
                self.assertEqual(ok, release == (case in ("current", "latest", "overdue")))
                self.assertEqual(marks["early"], release)
                self.assertTrue(marks["sibling"] and marks["fresh"])

    def test_counter_must_match_exact_writes(self):
        with self.assertRaisesRegex(ValueError, "effect probe mismatch"):
            probe.exercise_server(pressure(True, bad_count=True), "pressure-current", {})

    def test_capacity_refusal_must_match_prefix(self):
        with self.assertRaisesRegex(ValueError, "matching capacity refusal"):
            probe.exercise_server(pressure(False, wrong_refusal=True), "pressure-keep", {})

    def test_gap_reports_must_be_distinct_and_correlated(self):
        a = probe.report(probe.fragment(0, 0), 1, 91)
        b = probe.report(probe.fragment(1, 0), 2, 92)
        self.assertEqual(probe.missing_reports([b, a]), {0: a, 1: b})
        for packets in ([a, a], [a, b[:2]+a[2:4]+b[4:]], [a[:-1]+b"\x02"], [a+b"\0"]):
            with self.assertRaises(ValueError):
                probe.missing_reports(packets)

    def test_match_both_wire_views_and_event_order(self):
        row = dict(ports=[4000, 4001])
        rst = b"\x70\x00\x00\x05"
        request = probe.report(probe.fragment(0, 0), 1, 5)
        rx, tx = "RX 4000 "+request.hex(), "TX 4000 "+rst.hex()
        entry = {"cmd": ["poll", 5000], "in": [0, request.hex()],
                 "lines": [rx, tx], "out": [[0, rst.hex()]]}

        def parse(**changes):
            return probe.parse(row, {**entry, **changes}, "poll", 5000, request)

        self.assertEqual(parse(), ([rst], []))
        for lines in ([tx, rx], [rx, rx, tx], [tx], [rx], ["WRITE 00", rx, tx]):
            with self.assertRaises(ValueError):
                parse(lines=lines)
        with self.assertRaises(ValueError):
            parse(out=[])
        with self.assertRaises(ValueError):
            parse(lines=[rx, tx.replace("4000", "4001")], out=[[1, rst.hex()]])

    def test_text_checkout_conversion_does_not_relax_binary_identity(self):
        with TemporaryDirectory() as tmp:
            first, second = Path(tmp)/"a", Path(tmp)/"b"
            first.write_bytes(b"line\n")
            second.write_bytes(b"line\r\n")
            self.assertEqual(probe.source_digest(first), probe.source_digest(second))
            self.assertEqual(len(set(probe.plan([first, second])["binaries"])), 2)
            with self.assertRaisesRegex(ValueError, "different images"):
                probe.plan([first, first])

    def test_no_credit_for_copied_or_missing_evidence(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            images = [root/"a", root/"b"]
            for p in images:
                p.write_bytes(p.name.encode())
            run = root/"capture"
            run.mkdir()
            plan = probe.save(run/"plan.json", probe.plan(images, pressure=True))
            hashes = []
            for i, (side, role, case) in enumerate(probe.order(pressure=True)):
                row = dict(index=i, side=side, role=role, case=case,
                           binary=probe.digest(images[side]), start=2*i, end=2*i+1,
                           status="INCOMPLETE", error="interrupted")
                hashes.append(probe.save(run/f"trial-{i:03}.json", row))
            finish = run/"finish.json"
            seal = probe.save(finish, dict(plan=plan, hashes=hashes))
            self.assertEqual(len(probe.verify(run, images, seal, pressure=True)), 28)
            with self.assertRaisesRegex(ValueError, "receipt"):
                probe.verify(run, images, "0"*64, pressure=True)
            with self.assertRaisesRegex(ValueError, "changed plan"):
                probe.verify(run, images[::-1], seal, pressure=True)
            first, second = run/"trial-000.json", run/"trial-001.json"
            second.write_bytes(first.read_bytes())
            with self.assertRaisesRegex(ValueError, "trial digest"):
                probe.verify(run, images, seal, pressure=True)
            hashes[1] = hashes[0]
            finish.unlink()
            duplicate = probe.save(finish, dict(plan=plan, hashes=hashes))
            with self.assertRaisesRegex(ValueError, "copied trial"):
                probe.verify(run, images, duplicate, pressure=True)
            second.unlink()
            with self.assertRaisesRegex(ValueError, "file set"):
                probe.verify(run, images, duplicate, pressure=True)
