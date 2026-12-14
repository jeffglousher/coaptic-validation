"""Guard against false overlap, contradictory releases and incorrectly timed work."""
import unittest

import two_peer as pair


class DualWindows(unittest.TestCase):
    def test_disjoint_despite_simultaneous_signals(self):
        row = dict(sent=dict(left=0,right=1),received=dict(left=100,right=202),
                   report={k:dict(elapsed_ns=100) for k in pair.CLIENTS})
        self.assertEqual(pair.overlap(row),0)
        row["received"]["right"]=101
        self.assertEqual(pair.overlap(row),99)
        row["received"]["right"]=100
        with self.assertRaisesRegex(ValueError,"duration"):
            pair.overlap(row)

    def test_gates_account_for_launch_uncertainty(self):
        row = dict(sent=dict(left=40,right=41),received=dict(left=160,right=157),
                   report=dict(left=dict(elapsed_ns=110),right=dict(elapsed_ns=100)))
        self.assertEqual(pair.overlap(row),84)

    def test_rotation_includes_both_orders_per_server_size(self):
        plan = pair.plan()
        self.assertEqual(len(plan),36)
        for size in (64,4096):
            for server in (pair.base.RUST,pair.base.C):
                rows = [r for r in plan if r["size"]==size and r["server"]==server]
                self.assertEqual(len(rows),9)
                for turn in range(4):
                    self.assertEqual(len([r for r in rows if r.get("turn")==turn]),2)
                self.assertEqual(sum(r["slot"]%2 for r in rows if "turn" in r),4)
