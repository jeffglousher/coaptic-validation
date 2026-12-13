import unittest
from copy import deepcopy
from pathlib import Path

import plug_report as report
import existing

ROOT=Path(__file__).parent/"evidence/windows-20261211/extended"


class PlugCurrent(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.probe,cls.doc,cls.focus=report.receipts(ROOT)
        cls.prior=dict(rows=existing.td_matrix(cls.probe))

    def test_unchanged_td_results_and_failed_invocations(self):
        view=report.verify(self.probe,self.doc,self.focus,self.prior)
        self.assertEqual(view["counts"],dict(enginePassed=52,appPass=138,appSkip=39,appFail=0,matched=True))
        self.assertEqual((view["tests"]["app"]["passed"],view["tests"]["app"]["exit"]),(92,101))
        self.assertEqual([(r["status"],r["mutations"]) for r in view["policies"]],[("PASS",46)]*2)
        self.assertIn("SKIP",next(r for r in self.doc["jobs"]["app"]["pairs"] if r[1]=="TD_COAP_DTLS_02"))

    def reject(self,record=None,focus=None):
        with self.assertRaises(ValueError):
            report.verify(self.probe,record or self.doc,focus or self.focus,self.prior)

    def test_job_census(self):
        doc=deepcopy(self.doc)
        del doc["jobs"]["engine"]["passed"][0]
        self.reject(doc)
        doc=deepcopy(self.doc)
        app=doc["jobs"]["app"]
        app["exit"]=0
        self.reject(doc)
        doc=deepcopy(self.doc)
        doc["jobs"]["engine"]["units"][0]["passed"]=11
        self.reject(doc)

    def test_rebuild_and_fixtures(self):
        for key in ("app","engine"):
            doc=deepcopy(self.doc)
            doc["rebuild"][key].pop()
            self.reject(doc)
            doc=deepcopy(self.doc)
            doc["rebuild"][key][0]["fresh"]=True
            self.reject(doc)
        doc=deepcopy(self.doc)
        doc["inputs"]["fixtures"].popitem()
        self.reject(doc)

    def test_different_retry(self):
        for name,value in (("image","a"*64),("prior","b"*64),("args",[]),("exit",1),
                           ("finished",self.focus["started"]),("helper","c"*64)):
            self.reject(focus={**self.focus,name:value})

    def test_capture_copy_and_incomplete_recovery(self):
        for field,value in (("cleaned",False),("completed",False),("authenticated",[True,False])):
            bad=deepcopy(self.focus)
            bad["record_policy"]["dtls-record-policy"]["cases"][2][field]=value
            self.reject(focus=bad)
        bad=deepcopy(self.focus)
        views=list(bad["record_policy"].values())
        views[1]["captures"][0]=views[0]["captures"][0]
        self.reject(focus=bad)

    def test_bound_focus_order_cost_and_log(self):
        for key,value in (("elapsed_ns",1),("exit",False),("log","0"*64)):
            self.reject(focus={**self.focus,key:value})
        for field,value in (("elapsed_ms",10000),("case",True),("application_packets",False)):
            bad=deepcopy(self.focus)
            bad["record_policy"]["dtls-record-policy"]["cases"][1][field]=value
            self.reject(focus=bad)

    def test_failure_must_belong_to_lib(self):
        doc=deepcopy(self.doc)
        units=doc["jobs"]["app"]["units"]
        units[0].update(passed=70,failed=0)
        units[3].update(passed=21,failed=2)
        self.reject(doc)
        bad=deepcopy(self.probe)
        bad["rebuild"]["app"]=[]
        with self.assertRaises(ValueError):
            report.verify(bad,self.doc,self.focus,self.prior)
