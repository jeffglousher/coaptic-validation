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
                elapsed_ns=1_000_000, rx=[disposition.hex()], exit=0, client_port=32400, reference_port=32401,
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
