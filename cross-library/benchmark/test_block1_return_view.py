"""Reject changes in Block1 refusal, ownership or the operation after release."""
from copy import deepcopy
import gzip
import json
from pathlib import Path
import unittest

import block1_return_view as check


class Return(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root=Path(__file__).parent/"evidence/windows-20261211/extended"
        cls.result=check.load(root)
        with gzip.open(root/check.FILE,"rb") as file:
            cls.doc=json.load(file)

    def test_separate_outcomes_and_unchanged_limits(self):
        rows={r["actor"]:r for r in self.result["rows"]}
        for label in ("old","new"):
            row=rows[label+"-one"]
            self.assertEqual([row[k] for k in ("confirmed","atomic","rejected","service","reuse")],
                             [20,20,18,"FAIL","PASS"])
            self.assertEqual(row["overflow"]["verdict"],"PASS")
            self.assertEqual(row["overflow"]["errors"][0]["echoed"],label=="old")
            self.assertEqual(row["echoed"],18 if label=="old" else 0)
            self.assertEqual(row["handling"],"FAIL" if label=="old" else "PASS")
            self.assertEqual(rows[label+"-two"]["atomic"],36)
            self.assertEqual([t["second"] for t in row["returned"]],[1,0])
        self.assertEqual(rows["coap-rs"]["atomic"],0)
        self.assertEqual(rows["coap-rs"]["confirmed"],36)

    def test_overflow_requires_no_negotiation_or_ack_for_another_block(self):
        original=self.doc["windows"][24]
        for value in ("0401","03f2","040a"):
            bad=deepcopy(original)
            response=bad["events"][-2]
            self.assertIn("d2020402",response[4])
            response[4]=response[4].replace("d2020402","d202"+value)
            control=check.recovery(bad,True)
            control["errors"]=check.refusals(bad["events"])
            self.assertEqual(check.overflow_verdict(control),"FAIL")

    def test_refused_port_must_do_new_work(self):
        row=self.doc["windows"][21]
        for edit in (lambda events:events.pop(),
                     lambda events:events[2].__setitem__(0,0),
                     lambda events:events[-2].__setitem__(2,events[1][2]),
                     lambda events:events[3].__setitem__(1,events[1][1])):
            changed=deepcopy(row)
            edit(changed["events"])
            with self.assertRaises(ValueError):
                check.recovery(changed,False)
        bad=deepcopy(row)
        tail=bad["events"][-1]
        self.assertTrue(tail[4].endswith("34"))
        tail[4]=tail[4][:-2]+"33"
        self.assertFalse(check.recovery(bad,False)[-1]["returned"])

    def test_reject_swapped_controls_and_missing_trials(self):
        before=self.doc["plan"]["builds"]["old"]
        for edit in (lambda d:d["windows"].pop(),
                     lambda d:d["windows"].reverse(),
                     lambda d:d["windows"][0].update(mode="two"),
                     lambda d:d["plan"]["builds"]["new"]["sizes"].update(one=35552)):
            changed=deepcopy(self.doc)
            edit(changed)
            with self.assertRaises(ValueError):
                check.verify(changed,before)
