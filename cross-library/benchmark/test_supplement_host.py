"""Verify all jobs excluded from the portable Python set."""
from copy import deepcopy
import json
from pathlib import Path
import unittest

import supplement_host as host


class WindowsSupplement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root=Path(__file__).resolve().parent/"evidence/windows-20261211/extended"
        cls.doc,cls.orig,cls.retry=(json.loads((root/name).read_bytes())
                                     for name in (host.FILE,"candidate-host-1.json","esphome-recheck-1.json"))

    def test_split(self):
        result=host.verify(self.doc,self.orig,self.retry)
        self.assertEqual((result["passed"],result["skipped"]),(470,24))
        self.assertEqual(sum(r["modules"] for r in result["jobs"]),15)
        self.assertEqual(sum(len(r["reasons"]) for r in result["jobs"]),24)

    def test_failure_skip_and_silent_omission(self):
        job="python-qualification"
        for edit in (lambda d:d["plan"]["jobs"].pop(),
                     lambda d:d["summary"]["jobs"][job]["skipped"].clear(),
                     lambda d:d["summary"]["jobs"][job].update(exit=1),
                     lambda d:d["logs"].pop(job),
                     lambda d:d["logs"].update({job:d["logs"][job].replace("FAIL all","PASS all")})):
            altered=deepcopy(self.doc)
            edit(altered)
            with self.assertRaises(ValueError):
                host.verify(altered,self.orig,self.retry)

        prior=deepcopy(self.orig)
        prior["receipt"]["jobs"]["python-preparation"]["passed"].pop()
        with self.assertRaises(ValueError):
            host.verify(self.doc,prior,self.retry)

    def test_resigned_log_still_requires_exact_outcomes_and_time(self):
        name="python-benchmark"
        original=self.doc["logs"][name]
        for fake in (original.replace("... ok","... FAIL\r\nok",1),
                     original.replace("... ok","... ERROR\r\nok",1),
                     original.replace("19.402s","9999.999s"),
                     original.replace("error: hosted required","FAIL"),
                     original.replace("OK (skipped=23)","OK (skipped=1)")):
            self.assertNotEqual(fake,original)
            row=dict(self.doc["summary"]["jobs"][name],sha256=host.sha256(fake.encode()).hexdigest())
            with self.assertRaises(ValueError):
                host.transcript(name,fake,row)
