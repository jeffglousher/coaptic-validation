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

    def test_byte_limit_uses_an_independent_rejection_grade(self):
        root=Path(__file__).resolve().parent/"evidence/windows-20261211/extended"
        limit=check.load(root,True)
        self.assertEqual(limit["cores"]["old"],self.result["cores"]["new"])
        rows={r["actor"]:r for r in limit["rows"]}
        for key in ("old","new"):
            row=rows[key+"-one"]
            over=row["overflow"]
            self.assertEqual((row["atomic"],row["rejected"],row["service"],row["handling"],row["reuse"]),
                             (20,18,"FAIL","PASS","PASS"))
            self.assertEqual((over["verdict"],over["limit_status"],over["observed"]),
                             ("PASS","PASS",4096) if key=="new" else ("PASS","FAIL",None))
            self.assertEqual((over["post_status"],over["post"],over["final"]),("FAIL",["4.13"],0))
            self.assertEqual(rows[key+"-two"]["atomic"],36)
        self.assertEqual(rows["coap-rs"]["atomic"],0)
        for peer in ("aiocoap","coap-rs","go-coap","libcoap"):
            self.assertEqual(rows[peer]["confirmed"],36)
            self.assertIsNone(rows[peer]["overflow"])

    def test_limit_requires_correlated_reply_correct_size_and_zero_effects(self):
        root=Path(__file__).resolve().parent/"evidence/windows-20261211/extended"
        with gzip.open(root/check.LIMIT_FILE,"rb") as stream:
            row=json.load(stream)["windows"][25]
        def grade(trial):
            data=check.recovery(trial,True,True)
            data["errors"]=check.refusals(trial["events"][:67])
            return check.size_verdict(data,4096)
        self.assertEqual(grade(row),"PASS")
        # Content-Format (12) to Size1 (60), 2-byte value 4096.
        def mutate(option):
            trial=deepcopy(row)
            e=trial["events"][65]
            self.assertIn("d2231000",e[4])
            e[4]=e[4].replace("d2231000",option,1)
            return trial
        for value in ("","d2230fff","d2231001","d023"):
            self.assertEqual(grade(mutate(value)),"FAIL")
        for value in ("d2231000021000","d5230000001000"):
            with self.assertRaises(check.wire.Mismatch):
                grade(mutate(value))
        wrong=deepcopy(row)
        e=wrong["events"][65]
        e[4]=e[4][:4]+"0000"+e[4][8:]
        with self.assertRaises(ValueError):
            grade(wrong)
        changed=deepcopy(row)
        e=changed["events"][66]
        self.assertTrue(e[4].endswith("30"))
        e[4]=e[4][:-2]+"31"
        self.assertEqual(grade(changed),"FAIL")

    def test_a_success_after_the_wrong_error_or_late_start_cannot_pass(self):
        root=Path(__file__).resolve().parent/"evidence/windows-20261211/extended"
        actual=check.load(root,True)["rows"][5]["overflow"]
        ok=dict(actual,post=["continue"]*15+["stored"],final=1,post_errors=[])
        self.assertEqual(check.post_verdict(ok),"PARTIAL")
        self.assertEqual(check.post_verdict(ok,500_000_000),"PASS")
        for change in (dict(step=0),dict(answer="4.00"),dict(errors=[]),dict(after=1),dict(before=1),
                       dict(errors=[dict(ok["errors"][0],code="4.00")]),dict(from_counter_ns=-1),
                       dict(from_refusal_ns=500_000_001),dict(from_refusal_ns=15_000_000_000)):
            self.assertNotEqual(check.post_verdict(dict(ok,**change),500_000_000),"PASS")
        self.assertEqual(check.post_verdict(dict(ok,final=0),500_000_000),"FAIL")

    def test_other_size1_refusals_are_still_refusals(self):
        root=Path(__file__).resolve().parent/"evidence/windows-20261211/extended"
        with gzip.open(root/check.LIMIT_FILE,"rb") as stream:
            row=json.load(stream)["windows"][25]
        e=row["events"][67]
        self.assertIn("c20101ff",e[4])
        e[4]=e[4].replace("c20101ff","c20101d2231000ff")
        data=check.post_result(check.recovery(row,True,True),row["events"],500_000_000)
        self.assertEqual(data["post_status"],"FAIL")
        self.assertEqual(data["post_errors"][0]["size1"],4096)
        self.assertEqual(check.pair.receipt(bytes.fromhex(e[2]),bytes.fromhex(e[4]),0,e[3]-e[1]),"4.13")
        self.assertEqual(check.size_verdict(data,4096),"PASS")

    def test_recovery_depends_on_the_correct_request_and_timing(self):
        root=Path(__file__).resolve().parent/"evidence/windows-20261211/extended"
        trial=check.latest(root)
        before=check.load(root,True)
        self.assertEqual(trial["cores"]["old"],before["cores"]["new"])
        self.assertEqual(trial["servers"],before["servers"])
        self.assertEqual(trial["images"]["old"],before["images"]["new"])
        for r,s in zip(trial["rows"],before["rows"],strict=True):
            for k in ("actor","rejected","confirmed","atomic","reuse","handling","codes","service"):
                self.assertEqual(r[k],s[k])
            if r["overflow"]:
                self.assertEqual(r["overflow"]["limit_status"],"PASS")
                self.assertEqual(r["overflow"]["post_status"],"PASS" if r["actor"]=="new-one" else "FAIL")
        with gzip.open(root/check.REUSE_FILE,"rb") as stream:
            row=json.load(stream)["windows"][25]
        def grade(trial):
            data=check.recovery(trial,True,True)
            return check.post_result(data,trial["events"],trial_budget)["post_status"]
        trial_budget=trial["policy"]["post_max_ns"]
        self.assertEqual(trial_budget,500_000_000)
        self.assertEqual(grade(row),"PASS")
        changed=deepcopy(row)
        for e in changed["events"][67:]:
            e[1]+=15_000_000_000
            e[3]+=15_000_000_000
        changed["end"]+=15_000_000_000
        self.assertEqual(grade(changed),"PARTIAL")
        changed=deepcopy(row)
        changed["events"][67][0]=0
        with self.assertRaises(ValueError):
            grade(changed)
        changed=deepcopy(row)
        e=changed["events"][65]
        e[4]=e[4][:2]+"80"+e[4][4:].replace("d2231000","")
        self.assertEqual(grade(changed),"NOT TESTED")
        changed=deepcopy(row)
        e=changed["events"][-1]
        self.assertTrue(e[4].endswith("31"))
        e[4]=e[4][:-2]+"30"
        self.assertEqual(grade(changed),"FAIL")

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
