import unittest

import host_control as control


class HostControlTests(unittest.TestCase):
    def test_balanced_rotations_cover_all_cells(self):
        plan = control.plan()
        self.assertEqual(len(plan), 32)
        self.assertEqual(len({row["case"] for row in plan}), 4)
        for case in {row["case"] for row in plan}:
            self.assertEqual([row["server"] for row in plan if row["case"] == case],
                             [control.SERVERS[key] for key in "ABBABAAB"])

    def test_missing_or_reordered_trial_cannot_support_comparison(self):
        rows = [dict(row, status="FAIL") for row in control.plan()]
        self.assertEqual({entry["status"] for entry in control.compare(rows).values()}, {"BLOCKED"})
        for invalid in (rows[:-1], rows[::-1], rows + rows[:1]):
            with self.assertRaises(ValueError):
                control.compare(invalid)

    def test_summary_alone_cannot_support_comparison(self):
        rows = [dict(row, status="PASS", summary={}, raw={"report": {}}) for row in control.plan()]
        with self.assertRaises(ValueError):
            control.compare(rows)
