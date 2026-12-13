"""Offline scheduling checks, including both ends of the operation budget."""
from collections import Counter
import unittest

import secure_campaign as sec


class Schedule(unittest.TestCase):
    def test_both_repeats_and_all_transitions(self):
        plan=sec.schedule(False)
        self.assertEqual([row["slot"] for row in plan],list(range(32)))
        for size in (64,4096):
            ordered=["".join(r["arm"] for r in plan if r["turn"]==i and r["size"]==size)
                     for i in range(4)]
            for turn in ordered:
                self.assertEqual(sorted(turn),list("ABCD"))
            for position in zip(*ordered):
                self.assertEqual(sorted(position),list("ABCD"))
            adjacencies=Counter((a,b) for turn in ordered for a,b in zip(turn,turn[1:]))
            self.assertEqual(adjacencies,{(a,b):1 for a in "ABCD" for b in "ABCD" if a!=b})
        self.assertEqual(len(sec.schedule(True)),4)
        self.assertEqual([r["size"] for r in plan[::8]],[64,4096,64,4096])
        self.assertEqual(sec.KINDS,dict(A="coaptic-async",B="libcoap",C="coaptic-async",D="libcoap"))

    def test_timer_rejects_impossible_releases(self):
        e=sec.grade.PERIOD
        ticks=[i*e for i in range(6400)]
        end=6400*e
        self.assertEqual(sec.check_timer(ticks,end),dict(missed=0,p50_ns=0,p99_ns=0,max_ns=0))
        ticks[1]+=e
        self.assertEqual(sec.check_timer(ticks,end)["missed"],1)
        for values in (ticks[:-1],ticks+[end],[False]+ticks[1:],ticks[:-1]+[end+1],
                       [0,e-1]+ticks[2:],ticks[:100]+[104*e]+ticks[101:]):
            with self.assertRaises(ValueError):
                sec.check_timer(values,end)

    def test_timer_source_matches_compiled_input(self):
        self.assertEqual(sec.source()["cross-library/benchmark/paced_clock.rs"],sec.CLOCK_SOURCE)
