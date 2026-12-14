from copy import deepcopy
import unittest

import plgd_meta_view as v
from plgd_report import ROOT


class MetadataWire(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = v.read(ROOT/v.FILE,v.PACKED)
        cls.previous = v.read(ROOT/v.prior.FILE,v.prior.PACKED)

    def test_current(self):
        d = v.load(ROOT)
        self.assertEqual([r["status"] for r in d["rows"]],["PASS"]*12)
        self.assertEqual(sum(r["datagrams"] for r in d["rows"]),84)
        self.assertEqual(sum("coaptic" in r["id"] for r in d["rows"]),6)
        self.assertEqual(sum(r["id"].endswith("/oscore") for r in d["rows"]),4)
        self.assertIn(v.study.CORE,v.markdown(d)[2])
        self.assertNotIn(v.prior.study.CORE,v.markdown(d)[2])

    def test_wrong_run(self):
        for key in ("baseline","image","source","fresh","order","missing","status","packets"):
            with self.subTest(key=key):
                data,old = deepcopy((self.doc,self.previous))
                inputs = data["inputs"]
                if key=="baseline":
                    old["summary"][0]["status"] = "FAIL"
                if key=="image":
                    inputs["images"]["coaptic"] = old["inputs"]["images"]["coaptic"]
                if key=="source":
                    inputs["rust"]["sources"] = old["inputs"]["rust"]["sources"]
                if key=="fresh":
                    inputs["rust"]["units"]["coaptic"]["fresh"] = True
                if key=="order":
                    data["summary"].reverse()
                if key=="missing":
                    data["runs"].pop(data["summary"][0]["id"])
                if key=="status":
                    data["summary"][2]["status"] = "FAIL"
                if key=="packets":
                    data["summary"][3]["datagrams"] += 1
                with self.assertRaises(ValueError) as err:
                    v.verify(data,old)
                self.assertNotIn("unsealed campaign",str(err.exception))
