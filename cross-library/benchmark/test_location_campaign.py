"""Offline tests for the Location correction and its independent controls."""
from copy import deepcopy
from hashlib import sha256
import unittest

import location_campaign as live
import location_replay as replay


def example(case):
    raw = bytes.fromhex("420212343192b6637265617465")
    body = (case["slot"]+1).to_bytes(16, "big")
    ack, reply = live.exchange(case, live.request(raw), body)
    accept = case["group"] == "accept"
    disposition = (b"\x60\x00" if accept else b"\x70\x00")+reply[2:4]
    return dict(**case, request=raw.hex(), response=reply.hex(), empty=ack.hex(), challenge=body.hex(),
                elapsed_ns=3_060_000_000 if not accept and case["actor"] == "libcoap" else 90_000_000, rx=[disposition.hex()], exit=0, client_port=32400, reference_port=32401,
                stdout="RESULT 65 "+body.hex() if accept else "NO_RESULT", stderr=sha256(b"").hexdigest())


class Location(unittest.TestCase):
    def setUp(self):
        self.rows = [example(row) for row in live.schedule()]
        self.probe = next(r for r in self.rows if r["group"] == "EID 4949")

    def test_all_shapes(self):
        self.assertEqual(len(replay.grades(self.rows)), 110)
        self.assertTrue(all(r["status"] == "PASS" for r in replay.grades(self.rows)))
        self.assertEqual(live.options(dict(location="both", option=128)).hex(), "8178c3763d31d05f")

    def test_no_credit_for_ambiguous_outcomes(self):
        self.probe["rx"] = []
        self.assertEqual(replay.grades(self.rows)[self.probe["slot"]]["status"], "PARTIAL")
        self.probe["stdout"] = "RESULT 65 "+self.probe["challenge"]
        self.assertEqual(replay.grades(self.rows)[self.probe["slot"]]["status"], "FAIL")
        control = next(r for r in self.rows if r["actor"] == self.probe["actor"]
                       and r["location"] == self.probe["location"] and r["option"] == 0)
        control["exit"] = 1
        self.assertEqual(replay.grades(self.rows)[self.probe["slot"]]["status"], "BLOCKED")

    def test_reject_extra_query_and_impossible_delay(self):
        for change in (dict(request=self.rows[25]["request"]+"43613d31"), dict(elapsed_ns=1),
                       dict(elapsed_ns=35_000_000), dict(elapsed_ns=74_999_999)):
            altered = deepcopy(self.rows)
            altered[25].update(change)
            with self.assertRaises(ValueError):
                replay.grades(altered)

    def test_ack_cannot_be_hidden_by_reset(self):
        for packets in (["60009b19", "70009b19"], ["70009b19", "60009b19"]):
            self.rows[25]["rx"] = packets
            row = replay.grades(self.rows)[25]
            self.assertEqual(row["status"], "FAIL")
            self.assertIn("additional traffic", row["wire"])
        self.rows[25]["rx"] = ["70009b19", "70009b19"]
        self.assertEqual(replay.grades(self.rows)[25]["status"], "PARTIAL")

    def test_clean_timeout_and_nonempty_ack(self):
        with self.assertRaisesRegex(ValueError, "libcoap"):
            replay.verify_wire(dict(self.rows[26], elapsed_ns=100_000_000))
        self.rows[25]["rx"] = ["60449b19"]
        self.assertEqual(replay.grades(self.rows)[25]["status"], "FAIL")

    def test_invalid_replies_and_contradictions_are_failures(self):
        for i in (0, 25):
            row = self.rows[i]
            mid = row["response"][4:8]
            ack, rst = "6000"+mid, "7000"+mid
            for bad in ("6044"+mid, ack+"ff00", rst+"01", "7100"+mid+"ff"):
                for stream in ([bad], [bad, ack], [ack, bad], [rst, bad], [bad, rst]):
                    changed = dict(row, rx=stream)
                    controls = {(row["actor"], row["location"]): "PASS"}
                    self.assertEqual(replay.adjudicate(changed, controls)["status"], "FAIL")
            for stream in ([ack, rst], [rst, ack]):
                controls = {(row["actor"], row["location"]): "PASS"}
                self.assertEqual(replay.adjudicate(dict(row, rx=stream), controls)["status"], "FAIL")

    def test_edited_evidence(self):
        for key in ("actor", "slot", "response", "challenge", "option", "location", "empty"):
            changed = deepcopy(self.rows)
            changed[1][key] = "00"
            with self.assertRaises((ValueError, TypeError)):
                replay.grades(changed)
        with self.assertRaises(ValueError):
            replay.grades(self.rows[:-1])
        self.rows[-1] = self.rows[-2]
        with self.assertRaises(ValueError):
            replay.grades(self.rows)
