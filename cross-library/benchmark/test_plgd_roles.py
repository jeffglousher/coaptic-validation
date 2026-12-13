from copy import deepcopy
import json
import unittest

import plgd_roles as probe
import plgd_role_report as report


ROOT = probe.HERE/"evidence/windows-20261211/extended"


class PublicRoles(unittest.TestCase):
    def setUp(self):
        self.doc = json.loads((ROOT/report.FILE).read_bytes())

    def test_dated_roles(self):
        group = report.load(ROOT)
        self.assertEqual(len(group["rows"]), 6)
        for i, row in enumerate(group["rows"]):
            self.assertEqual(row["role"], ("client", "server")[i % 2])
            self.assertEqual(row["rfc"], f"8613#appendix-C.{i//2+1}.{i%2+1}")
            self.assertEqual(row["status"], "PASS")
            self.assertEqual(row["evidence"], report.FILE+f"#/observations/{i}")

    def test_all_individual_bytes_and_controls(self):
        fields = ("sender", "recipient", "iv", "sender_nonce", "recipient_nonce",
                  "sealed", "opened", "partial", "sid", "rid")
        for i in range(6):
            for key in fields:
                doc = deepcopy(self.doc)
                obs = doc["observations"][i]
                obs[key] = "00"+obs[key][2:] if obs[key][:2] != "00" else "01"+obs[key][2:]
                with self.subTest(i=i, field=key):
                    with self.assertRaisesRegex(ValueError, "verdict"):
                        report.verify(doc)
                    doc["results"] = probe.grade(doc["observations"])
                    states = report.verify(doc)["rows"]
                    self.assertEqual([n for n, r in enumerate(states) if r["status"] == "FAIL"], [i])
                    self.assertIn(key, states[i]["actual"])

    def test_reject_wrong_case_or_incomplete_role_set(self):
        rows = self.doc["observations"]
        for bad in (rows[1:], rows+[rows[0]], rows[::-1], [rows[0]]*6,
                    [dict(rows[0], salt="-"), *rows[1:]], [dict(rows[0], sid=None), *rows[1:]]):
            with self.assertRaises(ValueError):
                probe.grade(bad)

    def test_reject_cross_build_and_process_errors(self):
        for key, value in (("suite", "a"*40), ("binary", "0"*64), ("sources", {}),
                           ("policy", {}), ("package_files", {}), ("exit", False),
                           ("exit", 1), ("run_ns", 0), ("run_ns", 12_000_000_001)):
            with self.subTest(field=key), self.assertRaises(ValueError):
                report.verify(dict(self.doc, **{key: value}))

    def test_receiver_uses_fixed_input_even_when_peer_fails(self):
        for sender in range(6):
            rows = deepcopy(self.doc["observations"])
            receiver = sender ^ 1
            self.assertEqual(rows[receiver]["open_input"], rows[sender]["sealed"])
            rows[sender]["sealed"] = "refused"
            results = probe.grade(rows)
            self.assertEqual(results[sender]["status"], "FAIL")
            self.assertEqual(results[receiver]["status"], "PASS")
            # Feeding the failed peer's output into Open invalidates the run.
            rows[receiver].update(open_input=rows[sender]["sealed"], opened="refused")
            with self.assertRaisesRegex(ValueError, "inputs"):
                probe.grade(rows)
