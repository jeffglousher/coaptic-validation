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
        self.assertEqual(costs.count("<tr>"), 1+8*11)
        for metric in ("server_cpu", "zeros", "rss", "scheduled", "misses"):
            self.assertIn(data["servers"]["metrics"][metric], costs)
        broken = deepcopy(data)
        broken["servers"]["rows"].pop()
        with self.assertRaises((KeyError, ValueError)):
            r.performance(broken)

    def test_render_only_text_from_trials(self):
        view = r.verdict("FAIL", "<img src='external'>&")
        self.assertIn("&lt;img", view)
        self.assertNotIn("<img", view)
