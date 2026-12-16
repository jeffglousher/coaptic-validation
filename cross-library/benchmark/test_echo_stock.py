"""No private evidence is needed for a synthetic reproduction or counterexample."""
from copy import deepcopy
import unittest
from pathlib import Path

import echo_stock as stock
from test_echo import trial
from test_echo_projection import duplicate


def make_rows():
    rows = []
    for case in stock.modes.schedule():
        if case["mode"] == "managed" and case["case"] == "twice":
            item = {**duplicate(),**case}
        else:
            item = trial(case)
            if case["mode"] == "default" and len(item["events"]) > 1:
                item["events"] = item["events"][:1]
                item["stdout"] = f'RESULT 129 {item["receipts"][0].encode().hex()}\n'.encode().hex()
            if case["mode"] == "managed":
                for i,e in enumerate(item["events"]):
                    e["rx"] += ("d41b" if i else "e4000c")+"31323334"
        rows.append(item)
    return rows


class Reproduction(unittest.TestCase):
    def test_exact_pattern_in_both_rotations(self):
        report = stock.analyze(make_rows())
        self.assertEqual(report["summary"],dict(disposition="FAILURE REPRODUCED",duplicate_slots=[14,31],
                         controls=12,managed_single=8,default_returned=10,
                         counts={"PASS":20,"PARTIAL":10,"FAIL":2}))
        self.assertTrue(all(r["packets"][-1]["repeat"] == 2 for r in report["results"] if r["status"] == "FAIL"))

    def test_provenance_cannot_disappear(self):
        t = "2026-12-16T00:00:00+00:00"
        for info in (dict(plan={}),dict(plan={},finished=t),
                     dict(plan={"cmake":stock.CMAKE}),dict(plan={"cmake":stock.CMAKE},finished=t[:-6])):
            with self.assertRaises(ValueError):
                stock.verify_receipt(info)
        with self.assertRaises(ValueError):
            stock.verify_outputs(b"",b"")
        with self.assertRaises(ValueError):
            stock.check_log("",['set(CMAKE_C_COMPILER_ID "MSVC")'],Path.cwd())
        with self.assertRaises(ValueError):
            stock.check_log("",['set(CMAKE_C_COMPILER_ID "MSVC")','set(CMAKE_C_COMPILER_VERSION "19.44.35228.0")'],Path.cwd())

    def test_missing_control_cannot_confirm(self):
        rows = make_rows()
        rows[0]["stdout"] = ""
        self.assertEqual(stock.analyze(rows)["summary"]["disposition"],"INCONCLUSIVE")

    def test_reordering_missing_and_substitution(self):
        rows = make_rows()
        for changed in (rows[:-1], rows[1:]+rows[:1], rows[:-1]+[deepcopy(rows[14])]):
            with self.assertRaises(ValueError):
                stock.analyze(changed)

    def test_one_success_does_not_reproduce_a_repeated_failure(self):
        rows = make_rows()
        rows[14] = trial(stock.modes.schedule()[14])
        summary = stock.analyze(rows)["summary"]
        self.assertEqual(summary["duplicate_slots"],[31])
        self.assertEqual(summary["disposition"],"PATTERN NOT REPRODUCED")

    def test_drain_traffic_or_missing_stimulus_is_inconclusive(self):
        for kind in ("drain","none","malformed"):
            rows = make_rows()
            for i in (14,31):
                item = rows[i]
                if kind == "drain":
                    for j,e in enumerate(item["events"][2:]):
                        e["rx_ns"] = item["ended_ns"]+j+1
                elif kind == "none":
                    item["events"] = []
                else:
                    item["events"][2]["rx"] = "00"
            report = stock.analyze(rows)["summary"]
            self.assertEqual(report["disposition"],"INCONCLUSIVE")
            self.assertEqual(report["duplicate_slots"],[])

    def test_changed_packet_and_wrong_port_cannot_match_repeat(self):
        for field in ("port","rx"):
            rows = make_rows()
            event = rows[14]["events"][3]
            event[field] = 31337 if field == "port" else event["rx"][:-2]+"05"
            self.assertEqual(stock.analyze(rows)["summary"]["duplicate_slots"],[31])
