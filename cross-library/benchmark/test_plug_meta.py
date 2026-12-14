from copy import deepcopy
import unittest

import plug_meta_view as view
from plgd_report import ROOT


class MetadataPlugtest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = view.read(ROOT/view.FILE,view.PACKED)
        cls.baseline = view.read(ROOT/view.prior.FILE,view.prior.PACKED)

    def test_roster(self):
        result = view.load(ROOT)
        self.assertEqual(result["differences"],{})
        self.assertEqual(result["previous"],view.prior.study.CORE)
        self.assertEqual(result["counts"],dict(enginePassed=52,appPass=138,appSkip=39,appFail=0))
        self.assertEqual(result["guard"],"PASS")
        self.assertEqual([result["tests"][k]["passed"] for k in ("engine","app")],[21,94])
        self.assertEqual(sum(sum(t["counts"].values()) for t in result["breakdown"]),236)
        self.assertIn("metadata",view.markdown(result)[0])

    def test_mismatched_inputs(self):
        for change in ("plan","builder","old","fabricated","job","guard","units","receipt"):
            with self.subTest(change=change):
                doc,control = deepcopy((self.doc,self.baseline))
                run = doc["run"]
                if change=="plan":
                    doc["plan"]["flags"].pop()
                if change=="builder":
                    doc["plan"]["metadata"] = "0"*64
                if change=="old":
                    control["run"]["core"] = view.study.CORE
                if change=="fabricated":
                    job = control["run"]["jobs"]["app"]
                    job["pairs"][0][3:] = ["FAIL","counterexample"]
                    job["passed"].remove("td_coap_block")
                    job["failed"].append("td_coap_block")
                if change=="job":
                    doc["run"] = control["run"]
                if change=="guard":
                    run["jobs"]["engine"]["passed"].remove(view.check.GUARD)
                if change=="units":
                    run["rebuild"]["app"][0]["fresh"] = True
                if change=="receipt":
                    run["other"] = "new receipt"
                with self.assertRaises((ValueError,RuntimeError)) as err:
                    view.verify(doc,control)
                if change!="receipt":
                    self.assertNotEqual(str(err.exception),"wrong candidate receipt")
