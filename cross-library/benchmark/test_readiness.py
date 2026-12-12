"""Exercise the pre-digest checks and the derived December scope boundaries."""
from collections import Counter
from copy import deepcopy
import csv
from io import StringIO
import unittest

import check_current
import readiness


class Coverage(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.record = readiness.load_archive()
        cls.views = readiness.views(cls.record)
        cls.rows = list(csv.DictReader(StringIO(cls.views["release-cells.csv"])))

    def reject(self, predicate, patch, error):
        common = deepcopy(self.record["candidate_common"])
        row = next(r for r in common["results"] if predicate(r))
        patch(row)
        with self.assertRaisesRegex(ValueError, error):
            check_current.verify(dict(self.record, candidate_common=common))

    def test_cannot_hide_measured_outcome(self):
        def hide(row):
            del row["observed"]
            row.update(status="NOT TESTED", reason="missing adapter")
        for status in ("FAIL", "PASS"):
            with self.subTest(status=status):
                self.reject(lambda r: r["case"] == "I-BLOCK2-LOSS" and r["status"] == status,
                            hide, "missing measured outcome")

    def test_cannot_invent_prerequisite(self):
        for patch in (dict(reason="  "), dict(reason="all peers unsupported"),
                      dict(status="NOT IMPLEMENTED"), dict(status="BLOCKED")):
            with self.subTest(patch=patch):
                self.reject(lambda r: r["case"] == "S-EDHOC" and r["client"] == "libcoap"
                            and r["server"] == "coaptic", lambda r: r.update(patch),
                            "unsupported disposition")

    def test_cannot_invent_injection(self):
        for role in ("client", "pair"):
            with self.subTest(role=role):
                self.reject(lambda r: r["status"] == "FAIL" and r["role"] == role
                            and r["case"].endswith("-LOSS"),
                            lambda r: r["observed"].update(dropped_request=2, fault="dropped"),
                            "unexpected observations")

    def test_pointer_and_scope(self):
        self.assertEqual(Counter(r["scope"] for r in self.rows),
                         {"five endpoints": 370, "codec": 134, "additional stack": 522})
        self.assertEqual(len({r["result_pointer"] for r in self.rows}), 1026)
        for row in self.rows:
            def follow(field):
                value = self.record
                for key in row[field].split("/")[1:]:
                    value = value[int(key)] if isinstance(value, list) else value[key]
                return value
            src = follow("result_pointer")
            self.assertEqual(row["case"], follow("requirement_pointer")["id"])
            self.assertEqual(row["actor"], src.get("client", src.get("implementation")))
            self.assertEqual(row["server_if_pair"], src.get("server", ""))
            for key in ("role", "case", "status", "reason"):
                self.assertEqual(row[key], src[key])

    def test_recovery_is_not_a_second_verdict(self):
        release = [r for r in self.rows if r["scope"] == "five endpoints"]
        self.assertEqual(Counter(r["status"] for r in release),
                         {"PASS": 184, "FAIL": 10, "NOT TESTED": 176})
        self.assertEqual(Counter((r["status"], r["loss_injected"]) for r in release
                                 if r["case"].endswith("-LOSS")),
                         {("FAIL", "no"): 5, ("PASS", "yes"): 45})

    def test_summary_follows_rows(self):
        text = readiness.coverage_summary(self.rows)
        self.assertIn("176 NOT TESTED across 14 cases", text)
        self.assertIn("10 FAIL, including 5 before loss injection", text)
        self.assertIn("6 of 30 case IDs", text)
        clients = [r for r in self.rows if r["role"] == "client"]
        self.assertIn("48 NOT TESTED", readiness.coverage_summary(clients))
        self.assertIn("0 of 17 case IDs", readiness.coverage_summary(clients))

    def test_performance_overlap(self):
        timed = [r for r in self.rows if r["older_five_server_scenarios"]]
        self.assertEqual(len(timed), 30)
        self.assertEqual({(r["scope"], r["role"]) for r in timed}, {("five endpoints", "server")})
        self.assertEqual({r["case"] for r in timed},
                         {"P-GET", "P-PATH", "P-MISSING", "P-DISCOVERY", "R-DUPLICATE", "P-BLOCK2"})
        self.assertEqual(sum(len(r["older_five_server_scenarios"].split()) for r in timed), 40)


if __name__ == "__main__":
    unittest.main()
