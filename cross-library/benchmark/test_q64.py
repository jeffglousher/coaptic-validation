from copy import deepcopy
import unittest

import q64_view as view
from q64_view import plan
from plgd_report import ROOT


def alter(event, index, change=1):
    raw = bytearray.fromhex(event["hex"])
    raw[index] ^= change
    event["hex"] = event["forwarded_hex"] = raw.hex()


class NativeBoundary(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = view.read(ROOT/view.FILE,view.PACKED)

    def test_archived_arms(self):
        result = view.load(ROOT)
        self.assertEqual([(r["blocks"],r["datagrams"],r["status"]) for r in result["rows"]],
                         [(32,68,"PASS")]*3)

    def trial(self):
        doc = deepcopy(self.doc)
        steps = doc["runs"][plan.current.CORE]["steps"]
        return doc,steps[1]["trace"],steps

    def test_boundaries_body_and_flags(self):
        for n in (0,9,10,15,16,19,20,29,30,31):
            for offset,mask in [(22+int(n>=16),16),(22+int(n>=16),8),(-1,1)]:
                doc,t,_ = self.trial()
                with self.subTest(num=n,offset=offset,mask=mask):
                    alter(t[2*n],offset,mask)
                    with self.assertRaisesRegex(ValueError,"Q-Block1 options|body fragment"):
                        view.outcomes(doc)

    def test_identity_and_ack(self):
        for case in ("tag","token","mid","ack","omit","size","direction","time","body"):
            doc,t,steps = self.trial()
            with self.subTest(case=case):
                if case=="tag":
                    alter(t[20],-66)
                if case=="size":
                    alter(t[20],28)
                if case in ("mid","token"):
                    a,b = (2,4) if case=="mid" else (4,12)
                    wire = bytearray.fromhex(t[20]["hex"])
                    wire[a:b] = bytes.fromhex(t[18]["hex"])[a:b]
                    t[20]["hex"] = t[20]["forwarded_hex"] = wire.hex()
                if case=="ack":
                    alter(t[39],3)
                if case=="omit":
                    del t[59]
                if case=="direction":
                    t[1]["source"][1] += 1
                if case=="time":
                    t[2]["time_ns"] = t[1]["time_ns"]
                if case=="body":
                    # Alter both the wire and the receipt to claim two calls.
                    alter(steps[2]["trace"][1],-1,3)
                    steps[2]["result"]["line"] = "RESULT 69 313a32"
                with self.assertRaises(ValueError):
                    view.outcomes(doc)

    def test_provenance(self):
        a,b,_ = plan.ORDER
        for case in ("swap","go","pin","module","flags"):
            doc,_,_ = self.trial()
            with self.subTest(case=case):
                if case=="swap":
                    doc["rust"][a],doc["rust"][b] = doc["rust"][b],doc["rust"][a]
                if case=="go":
                    doc["go"] = plan.p.IMAGES["qmatch"]
                if case=="pin":
                    doc["inputs"]["suite"] = a
                if case=="module":
                    doc["files"]["go.sum"] = "0"*64
                if case=="flags":
                    doc["metadata"].pop()
                with self.assertRaises(ValueError):
                    view.build(doc)

    def test_order_and_population(self):
        a,b,c = plan.ORDER
        for case in ("omit","same","swap","time","exit"):
            doc,_,_ = self.trial()
            runs = doc["runs"]
            with self.subTest(case=case):
                if case=="omit":
                    del runs[c]
                if case=="same":
                    runs[b] = runs[a]
                if case=="swap":
                    runs[b],runs[a] = runs[a],runs[b]
                if case=="time":
                    doc["started"] = doc["finished"]
                if case=="exit":
                    runs[b]["alive"] = False
                with self.assertRaises(ValueError):
                    view.outcomes(doc)
