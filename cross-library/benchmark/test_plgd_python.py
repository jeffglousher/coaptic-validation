import json
import unittest
from copy import deepcopy

import plgd_report
import plgd_python_report as report


class PythonPeer(unittest.TestCase):
    def setUp(self):
        self.doc=json.loads((plgd_report.ROOT/report.FILE).read_bytes())
        self.go,self.py=[self.doc["runs"][a+"->"+b] for a,b in report.x.DIRECTIONS]

    def test_positive_results(self):
        current=report.load(plgd_report.ROOT)
        self.assertEqual([row["packets"] for row in current["rows"]],[6,6])
        self.assertEqual(self.go["effects"],["616c706861"])
        self.assertEqual(len(self.py["effects"]),3)

    def test_direction_substitution(self):
        for one,two in zip(self.go["steps"],self.py["steps"],strict=True):
            for sent,copied in zip(one["trace"],two["trace"],strict=True):
                for field in ("hex","forwarded_hex"):
                    copied[field]=sent[field]
        with self.assertRaisesRegex(ValueError,"client token"):
            report.verify(self.doc)

    def test_wrong_source_or_time(self):
        for path,value in (("finish",self.doc["start"]),("identity",{})):
            with self.assertRaises(ValueError):
                report.verify({**self.doc,path:value})
        item=self.go["steps"][0]
        item["closed"]=item["finish"]+1
        with self.assertRaisesRegex(ValueError,"drain"):
            report.verify(self.doc)

    def test_application_must_see_the_write(self):
        for key,row in self.doc["runs"].items():
            bad=deepcopy(self.doc)
            bad["runs"][key]["effects"]=[]
            with self.assertRaises(ValueError):
                report.verify(bad)
