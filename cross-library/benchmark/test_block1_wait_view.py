"""Predeclared timing decision with identical polling controls."""
from copy import deepcopy
from pathlib import Path
import unittest

import block1_wait_view as wait


class Wait(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result=wait.load(Path(__file__).resolve().parent/"evidence/windows-20261211/extended")

    def test_same_work_and_modes(self):
        self.assertEqual(len(self.result["rows"]),64)
        self.assertEqual(self.result["contrast"]["outcome"],"lower")
        for row in self.result["summary"]:
            self.assertEqual((row["planned"],row["confirmed"],row["missed"]),(144,144,0))
            self.assertEqual(row["atomic"],0 if row["actor"]=="coap-rs" else 144)

    def test_candidate_and_original_are_distinct(self):
        root=Path(__file__).resolve().parent/"evidence/windows-20261211/extended"
        latest=wait.latest(root)
        self.assertEqual(len(latest["rows"]),64)
        self.assertEqual(latest["contrast"]["outcome"],"lower")
        self.assertEqual(len(latest["summary"]),8)
        for row in latest["summary"]:
            self.assertEqual((row["planned"],row["confirmed"],row["missed"]),(144,144,0))
            self.assertEqual(row["atomic"],0 if row["actor"]=="coap-rs" else 144)
        self.assertNotEqual(latest["core"],self.result["core"])
        self.assertEqual([k for k,v in latest["servers"].items() if self.result["servers"][k]!=v],["coaptic"])

    def test_repaired_candidate_uses_the_recovery_image_and_keeps_the_outlier(self):
        import block1_return_view as recovery
        root=Path(__file__).resolve().parent/"evidence/windows-20261211/extended"
        timed=wait.recovered(root)
        recovered=recovery.latest(root)
        self.assertEqual(timed["core"],recovered["cores"]["new"])
        self.assertEqual(timed["servers"],dict(recovered["servers"],coaptic=recovered["images"]["new"]))
        self.assertEqual(len(timed["rows"]),64)
        self.assertEqual(timed["contrast"]["outcome"],"lower")
        pairs=timed["contrast"]["pairs"]
        self.assertEqual(len(pairs),8)
        self.assertEqual(timed["contrast"]["control_ns"],pairs[2]["control_ns"])
        self.assertGreater(pairs[2]["control_ns"],31_000_000)
        for row in timed["summary"]:
            self.assertEqual((row["planned"],row["confirmed"],row["missed"]),(144,144,0))
            self.assertEqual(row["atomic"],0 if row["actor"]=="coap-rs" else 144)

    def test_mislabelled_pilot_fails_even_on_right_image(self):
        root=Path(__file__).resolve().parent/"evidence/windows-20261211/extended"
        plan=wait.read(root/wait.NEW_ARCHIVE,wait.NEW_SHA)["plan"]
        wait.validate_active(plan)
        plan["active"]["core"]=plan["reference"]["inputs"]["core"]
        with self.assertRaises(ValueError):
            wait.validate_active(plan)

    def test_one_bad_repeat_blocks_direction(self):
        for change in (dict(m_clear=1),dict(status="FAIL"),dict(requests=308),
                       dict(missed=1),dict(atomic=17),dict(confirmed=17),dict(refusals=[[0,0,"4.08"]]),
                       dict(delays=[110_000_000]*10),dict(delays=[125_000_000]*10)):
            rows=deepcopy(self.result["rows"])
            next(r for r in rows if r["actor"]=="sleep-repeat").update(change)
            self.assertEqual(wait.direction(rows)["outcome"],"unresolved")

    def test_strict_margin_and_sign(self):
        samples=[dict(actor=key,round=i,status="PASS",m_clear=0,requests=309,missed=0,atomic=18,confirmed=18,refusals=[],
                      delays=[v]*10) for i in range(8) for key,v in
                 zip(wait.LABELS,[100,200,105,190],strict=True)]
        self.assertEqual(wait.direction(samples)["outcome"],"lower")
        samples[-1]["delays"]=[300]*10
        self.assertEqual(wait.direction(samples)["outcome"],"unresolved")
        samples[-1]["delays"]=[299]*10
        self.assertEqual(wait.direction(samples)["outcome"],"lower")
        samples[0]["delays"]=[300]*10
        samples[2]["delays"]=[300]*10
        self.assertEqual(wait.direction(samples)["outcome"],"unresolved")

    def test_wrong_worker_and_configuration(self):
        row=dict(actor="coaptic",mode="ready",binding=dict(worker=42),observed_worker=42)
        wait.validate_mode(row)
        for change in (dict(actor="sleep"),dict(mode="two"),dict(actor="libcoap"),dict(observed_worker=41)):
            with self.assertRaises(ValueError):
                wait.validate_mode(dict(row,**change))
