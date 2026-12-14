from copy import deepcopy
import unittest

from plgd_report import ROOT
import block1_rest_view as v


class AfterIdle(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = v.control.current.phase.read(ROOT/v.FILE,v.SHA)
        cls.meta = v.control.metadata(ROOT)

    def test_sealed_worker(self):
        data = v.load(ROOT)
        self.assertEqual(len(data["series"]),10)
        self.assertEqual(data["reuse"],"PASS")
        self.assertEqual((data["misses"],data["groups"]),(510,512))
        self.assertEqual(data["final_effects"]-data["initial_effects"],2)
        row = self.doc["trial"]
        before,after = (row[k]["server"][2] for k in ("before","after"))
        quiet = row["samples"][6]["values"][2]
        self.assertEqual(data["remaining_pct"],100*(quiet-before)/(after-before))
        self.assertIn(v.SUITE,v.markdown(data))

    def test_measurement_must_finish_on_time(self):
        for i,label in enumerate(v.study.SECONDS):
            with self.subTest(label=label):
                doc = deepcopy(self.doc)
                row = doc["trial"]
                row["samples"][i]["finish"] = (row["observe"]+label*v.NS+
                                              v.study.POLICY["tolerance_ns"]+1)
                with self.assertRaisesRegex(ValueError,"wrong sample time"):
                    v.verify(doc,self.meta)

    def test_direct_mutations(self):
        for name in ("omitted","early","exchange","counter","socket","time","transcript",
                     "worker","source","unsealed","no-reuse","reroute","label"):
            doc = deepcopy(self.doc)
            row = doc["trial"]
            samples = row["samples"]
            with self.subTest(name=name):
                if name=="omitted":
                    del samples[0]
                if name=="early":
                    samples[6]["start"] -= 5*10**9
                if name=="exchange":
                    row["probe"][0]["request"] = row["probe"][1]["request"]
                if name=="counter":
                    row["probe"][-1]["reply"] = row["probe"][-1]["reply"][:-2]+"35"
                if name=="socket":
                    samples[4]["ports"] = [1]
                if name=="time":
                    row["probe"][1]["start"] = row["probe"][0]["finish"]
                if name=="transcript":
                    row["transcript"] = "0"*64
                if name=="worker":
                    row["binding"]["image"] = self.meta["images"]["aiocoap"]
                if name=="source":
                    doc["source"] = "0"*64
                if name=="unsealed":
                    samples[3]["values"][2] += 4096
                    with self.assertRaisesRegex(ValueError,"unsealed observation"):
                        v.verify(doc,self.meta)
                    continue
                if name=="no-reuse":
                    row["probe"] = []
                if name=="reroute":
                    row["probe"][-1]["local"] += 1
                if name=="label":
                    samples[5]["label"] = 249
                with self.assertRaises(ValueError) as exc:
                    v.verify(doc,self.meta)
                self.assertNotEqual(str(exc.exception),"unsealed observation")
