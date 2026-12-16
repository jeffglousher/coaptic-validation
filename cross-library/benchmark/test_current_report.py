"""Cross-profile reporting controls using the pinned ledger and synthetic current rows."""
from collections import Counter
from copy import deepcopy
import unittest

import current_report as r


class Combined(unittest.TestCase):
    def test_historical_directions_and_all_five_stacks(self):
        data = r.historical()
        table = r.history_table(data)
        self.assertEqual(sum(row["scheduled"] for row in data["rows"]), 370)
        self.assertEqual(len(data["rows"]), 483)
        for name, version in data["versions"].items():
            self.assertIn(name+" "+version, table)
        for status, count in Counter(row["status"] for row in data["rows"]).items():
            self.assertEqual(table.count('data-grade="'+status+'"'), count)
        self.assertIn("→ aiocoap", table)
        self.assertIn("7959#section-2.4", table)

    def test_earlier_costs_have_their_own_inputs(self):
        data = r.historical()
        costs = r.performance(data)
        self.assertEqual(len(data["servers"]["rows"]), 40)
        self.assertEqual(costs.count("<tr>"), 1+8*16)
        for metric in ("server_cpu", "zeros", "rss", "scheduled", "misses"):
            self.assertIn(data["servers"]["metrics"][metric], costs)
        self.assertGreaterEqual(costs.count("Unresolved"), 80)
        self.assertIn("0/5 at floor", costs)
        self.assertIn("groups/s", costs)
        broken = deepcopy(data)
        broken["servers"]["rows"].pop()
        with self.assertRaises((KeyError, ValueError)):
            r.performance(broken)

    def test_render_only_text_from_trials(self):
        view = r.verdict("FAIL", "<img src='external'>&")
        self.assertIn("&lt;img", view)
        self.assertNotIn("<img", view)

    def test_local_coverage_never_upgrades_open_directions(self):
        import current_common as c
        rules = {k: {"pending": "needs independent evidence"} for k in c.LOCAL}
        trial = dict(rules=rules, rows=[dict(case=k, actor="coaptic", server="", status="NOT TESTED") for k in rules])
        results = dict(owners={}, units={})
        for _, owner, tests in c.LOCAL.values():
            if owner:
                results["owners"][owner] = owner
                results["units"].setdefault(owner, dict(passed=[], failed=[]))["passed"].extend(tests)
        unit = results["units"]["block_sweep"]
        failed = unit["passed"].pop()
        unit["failed"].append(failed)
        html = r.related_tests(c.local_checks(results, trial))
        self.assertEqual(html.count('data-grade="NOT TESTED"'), 13)
        self.assertEqual(html.count('data-grade="NOT IMPLEMENTED"'), 1)
        self.assertEqual(html.count('data-grade="FAIL"'), 1)
        unit["failed"].clear()
        with self.assertRaises(ValueError):
            c.local_checks(results, trial)

    def test_plain_controls_render_without_an_rfc_and_keep_source_index(self):
        trial = dict(images={"coaptic": {"version": "0.0.10"}},
                     rules={"R-SOAK": dict(expect="Sustain", level="Workload", rfc=None)},
                     rows=[dict(case="R-SOAK", actor="coaptic", role="server", server="", index=369,
                                status="NOT TESTED", reason="<no trial>", datagrams=0, loss=None)])
        view = r.common_table(trial)
        self.assertIn("results.json#/results/369", view)
        self.assertIn("Fixture control", view)
        self.assertIn("&lt;no trial&gt;", view)

    def test_missing_failures_and_replaced_attempts_stop_combined_replay(self):
        suite, core = next(iter(r.common.REVIEWED))
        plan = dict(suite=suite, core=core)
        links = {k: dict(sha256=v) for k, v in r.REVIEWED_FILES.items()}
        r.check_roster(plan, links)
        for key in links:
            partial = links.copy()
            del partial[key]
            with self.assertRaisesRegex(ValueError, "missing or changed"):
                r.check_roster(plan, partial)
            partial[key] = dict(sha256="0"*64)
            with self.assertRaisesRegex(ValueError, "missing or changed"):
                r.check_roster(plan, partial)
