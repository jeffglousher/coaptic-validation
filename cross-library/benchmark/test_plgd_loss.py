import unittest
from copy import deepcopy

import plgd_loss_report as r


class GoRetry(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root=r.current.ROOT
        cls.base=r.loss.load_archive()
        cls.doc=r.read(cls.root,r.AFTER)

    def test_recovery_does_not_override_sender_grade(self):
        checks=r.load(self.root,self.base)["rows"]
        self.assertEqual(len(checks),10)
        for v in checks:
            self.assertEqual(v["status"],"FAIL")
            new=v["version"]=="3.9.2"
            self.assertEqual((v["timely"],v["delivered"]),(new,new))
            self.assertEqual((v["violations"],v["attempts"],v["useful"]),
                             (16,17,1024) if new else (1,2,0))

    def test_reject_false_pass_and_invented_timeliness(self):
        for key,value in (("status","PASS"),("retry_ns",4_000_000_000),("m_set",[]),("useful",64)):
            row=deepcopy(self.doc["rows"]["reference"])
            row["verdict"][key]=value
            with self.assertRaises(ValueError):
                r.observed("reference",row)

    def test_reject_broken_receipt_and_missing_retry(self):
        for key in ("receipt","retry","server","quiet"):
            row=deepcopy(self.doc["rows"]["libcoap"])
            row["trace"].remove(next(e for e in row["trace"] if e["action"]==key))
            with self.assertRaises(ValueError):
                r.observed("libcoap",row)

    def test_match_adapter_and_clock(self):
        for name,value in (("source","0"*64),("finished","2026-12-14T00:00:00+00:00")):
            with self.assertRaises(ValueError):
                r.matched_adapter({**self.doc,name:value},self.base)

    def test_reject_foreign_origin(self):
        row=deepcopy(self.doc)
        row["rows"]["coaptic"]["server_sha256"]=row["binaries"]["coap-rs"]
        with self.assertRaises(ValueError):
            r.current.verify(row,self.base,r.AFTER[1])
