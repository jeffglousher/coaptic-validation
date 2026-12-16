"""Regression checks for the private record projections. No live endpoint required."""
from collections import Counter
from copy import deepcopy
import csv
import io
import json
import unittest

import current_report as report
import current_explorer as view
import current_ledger as ledger


class TrialIndex(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.history = report.historical()

    def test_all_historical_trials_remain_disjoint(self):
        rows = list(ledger.historical_rows(self.history))
        self.assertEqual(len(rows), 733)
        self.assertEqual(len({r["pointer"] for r in rows}), len(rows))
        for row in rows:
            _, _, _, i, _, j = row["pointer"].split("/")
            item = self.history["rows"][int(i)]
            trial = item["trials"][int(j)]
            self.assertEqual(row["verdict"], trial["status"])
            self.assertEqual(row["evidence"], trial["evidence"])
            if trial.get("coaptic_core"):
                self.assertEqual(row["coaptic_core"], trial["coaptic_core"])
        self.assertEqual(Counter(r["stimulus"] for r in rows),
                         {"injected": 60, "not reached": 5, "": 668})

    def test_local_vectors_do_not_imply_endpoint_traffic(self):
        rows = [r for r in ledger.historical_rows(self.history) if r["case"] == "S-OSCORE-KAT"]
        self.assertEqual(len(rows),16)
        self.assertEqual(Counter(r["sample"] for r in rows),
                         {"client derivation inputs":8,"server derivation inputs":8})
        self.assertTrue(all(r["role"]=="derivation" and r["subject"] and not r["client"]
                            and not r["server"] for r in rows))
        self.assertIn("server derivation inputs",report.history_table(self.history))
        with self.assertRaises(ValueError):
            ledger.entry("KAT",ledger.KAT,"pair","a","b","x","PASS","unexpected pair","x")

    def test_csv_window_census_and_units(self):
        header = self.history["servers"]
        events = list(ledger.measurements(header))
        self.assertEqual(len(events), 40)
        self.assertTrue(all(r["verdict"] == "UNRANKED" and "20 ticks" in r["actual"]
                            and "unresolved" in r["actual"] for r in events))
        data = list(csv.DictReader(io.StringIO(ledger.csv_text(ledger.windows(header)))))
        self.assertEqual([int(w["index"]) for w in data], list(range(200)))
        for r in header["rows"]:
            for w in r["windows"]:
                saved = data[w["index"]]
                self.assertEqual([saved["actor"], saved["profile"]], [r["actor"], r["profile"]])
                for k, v in w.items():
                    self.assertEqual(saved[k], str(v))
        bad = deepcopy(header)
        bad["rows"][0]["windows"][0].update(bad["rows"][1]["windows"][0])
        with self.assertRaisesRegex(ValueError, "window coverage"):
            ledger.windows(bad)

    def test_exact_direction_and_safe_rendering(self):
        r = ledger.entry("Five stacks", "I-BLOCK2", "pair", "go-coap", "aiocoap",
                         "Common", "FAIL", '<tag>&"', "#/common/example", core="other",
                         limits="Server ungraded")
        output = view.observation(r)
        self.assertIn('data-client="go-coap"', output)
        self.assertIn('data-server="aiocoap"', output)
        self.assertNotIn("coaptic", output)
        self.assertNotIn("<tag>", output)
        self.assertIn("Server ungraded", output)
        self.assertEqual(r["coaptic_core"], "")
        self.assertIn("'=1", ledger.csv_text([dict(field="=1")]))

    def test_expected_receipts_by_role(self):
        from hashlib import sha256
        example=report.upload.original()
        for item in example["uploads"]:
            expected=report.roles_view.required_receipt(item)
            if item["client"]=="reference":
                self.assertFalse(expected)
            elif item["server"]=="reference":
                suffix=sha256(bytes.fromhex(item["blocks"][-1]["tx"])).digest()[:8].hex()
                self.assertIn("exit 0 and exact output RESULT 68 "+suffix,expected)
            else:
                self.assertEqual(expected,report.roles_view.PAIR_RECEIPT)

    def test_atomic_direction_is_not_a_reference_pair(self):
        a = report.upload.original()
        rows = list(ledger.atomic_rows(a))
        self.assertEqual(Counter(r["role"] for r in rows), {"pair": 20, "client": 5, "server": 15})
        self.assertEqual(sum(r["case"] == "P-REQUEST-TAG" for r in rows), 10)
        for r in rows:
            self.assertNotIn("reference", [r["client"], r["server"]])
            self.assertNotEqual(r["client"], r["server"])
            target = a
            for part in r["pointer"].split("/")[2:]:
                target = target[int(part)] if isinstance(target, list) else target[part]
            self.assertEqual(json.loads(r["actual"]), target["result"])
            self.assertEqual(r["verdict"], target["result"]["status"])

    def test_scrollable_tables_keep_accessible_headers(self):
        html = report.table(["Left", "Right"], [["case", 2]], "Trials")
        for token in ('aria-label="Trials"', 'tabindex="0"', '<caption>Trials</caption>',
                      '<th scope="row">case</th>', '<th scope="col">Right</th>'):
            self.assertIn(token, html)
