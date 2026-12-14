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

    def test_distinct_builds_reuse_only_the_stock_server(self):
        old,new=sec.ORIGINAL,sec.CANDIDATE
        self.assertNotEqual(old.core,new.core)
        self.assertNotEqual(old.public_digest,new.public_digest)
        self.assertEqual(old.binaries[sec.C],new.binaries[sec.C])
        for role in (sec.RUST,"client"):
            self.assertNotEqual(old.binaries[role],new.binaries[role])
        def shared(pins):
            return {k:v for k,v in pins.inputs.items() if not k.startswith(pins.directory+"/")}
        self.assertEqual(shared(old),shared(new))

    def test_resolution_keeps_balanced_orders_and_original_budgets(self):
        plan=sec.schedule(False,True)
        self.assertEqual(plan,[dict(r,slot=i) for i,r in enumerate(
            r for r in sec.schedule(False) if r["size"]==64)])
        self.assertEqual([r["slot"] for r in plan],list(range(16)))
        self.assertEqual(sec.RESOLUTION_POLICY["ops"],16000)
        self.assertEqual(sec.POLICY["ops"],6400)
        for key in ("decision","min_ticks","rate","timer","warmup","phase_timeout_seconds"):
            self.assertEqual(sec.RESOLUTION_POLICY[key],sec.POLICY[key])
        with self.assertRaises(ValueError):
            sec.schedule(True,True)

    def test_no_timing_after_failed_wire_control(self):
        import tempfile
        from unittest.mock import patch
        from pathlib import Path
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)/"trial"
            with patch.object(sec,"identity",return_value=({},{})), \
                 patch.object(sec,"control_wire",side_effect=ValueError("wire failure")), \
                 patch.object(sec,"measure") as measure:
                with self.assertRaisesRegex(ValueError,"wire failure"):
                    sec.capture(Path(tmp),out,False,sec.CANDIDATE)
                measure.assert_not_called()
                self.assertFalse(out.exists())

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

    def test_witness_required_before_timing_each_new_build(self):
        for pins in (sec.CANDIDATE,sec.METADATA):
            self.assertTrue(sec.needs_control(pins,False,False))
            with self.assertRaises(ValueError):
                sec.needs_control(pins,True,False)
        for pins in (sec.ORIGINAL,sec.METADATA):
            with self.assertRaises(ValueError):
                sec.needs_control(pins,False,True)
        with self.assertRaises(ValueError):
            sec.needs_control(None,False,False)
        self.assertEqual(set(sec.LAYOUT),set(sec.METADATA_LAYOUT))
        self.assertTrue(all(sec.LAYOUT[k]!=v for k,v in sec.METADATA_LAYOUT.items()))

    def test_timer_source_matches_compiled_input(self):
        self.assertEqual(sec.source()["cross-library/benchmark/paced_clock.rs"],sec.CLOCK_SOURCE)
