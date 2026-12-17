"""Archive aliases, role and timing checks for retained provider observations."""
from collections import Counter
from copy import deepcopy
import json
import unittest
from unittest.mock import patch

import current_ledger
import current_report
import provider_archive as archive


class ProviderArchive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base=current_report.BASE
        cls.pin=current_report.PIN
        cls.data=archive.collect(cls.base,cls.pin)
        cls.history=current_report.historical()
        cls.docs={k:json.loads((cls.base/(k+".json")).read_bytes()) for k in archive.FILES}

    def test_exact_reconciliation(self):
        archive.check(self.data,self.base,self.pin,self.history)
        history=list(current_ledger.historical_rows(self.history))
        rows=list(archive.trials(self.data,history,current_ledger.entry))
        self.assertEqual(Counter(e["campaign"] for e in rows),{archive.ACK:6,archive.LABEL:40})
        self.assertEqual(Counter(e["verdict"] for e in rows),{"PARTIAL":32,"PASS":12,"FAIL":2})
        aliases=[e for e in history if "#/peer_archive/" in e["related_tests"]]
        self.assertEqual(len(aliases),2)
        indexed={e["pointer"]:e for e in rows+aliases}
        self.assertEqual(len(indexed),48)
        positions=list(archive.exports(self.data))
        self.assertEqual(len(positions),48)
        self.assertEqual({p["trial_pointer"] for p in positions},indexed.keys())
        for i,r in enumerate(self.data["rows"]):
            name,source=archive.locate(self.docs,r["evidence"])
            event=indexed[positions[i]["trial_pointer"]]
            self.assertEqual(archive.sequential.digest(source),r["source_sha256"])
            self.assertIn(r["source_sha256"],event["evidence"])
            self.assertIn(archive.pointer(r),event["evidence"])
            self.assertEqual(event["verdict"],r["verdict"])
            self.assertEqual(bool(r["alias"]),name=="py-agreement-1")
            self.assertEqual(bool(event["coaptic_core"]),"coaptic" in r["peers"])
            self.assertTrue(all(k in event["identities"] for k in r["peers"]))
            self.assertNotIn("go-coap",r["peers"])
            self.assertFalse(name=="provider-oscore-1" and "go-coap" in event["client"])
            if not r["alias"]:
                self.assertEqual(event["role"],"pair" if r["delivery"] else "fixture")
        self.assertEqual(len(list(archive.sample_rows(self.data))),185)

    def test_delivery_before_and_after_ack(self):
        src=self.docs["ack-recheck-1"]["rows"]
        observed=[r for r in self.data["rows"] if r["delivery"]]
        self.assertEqual(len(observed),6)
        self.assertEqual([r["id"] for r in observed if r["verdict"]=="FAIL"],
                         ["ACK/before/matched-1","ACK/before/matched-2"])
        for r,t in zip(observed,src[2:],strict=True):
            s=r["samples"][0]
            self.assertIn("0 application deliveries",r["actual"])
            self.assertNotIn("demonstrated",r["limits"])
            self.assertIn("demonstrated",r["original_limits"])
            self.assertEqual(s["window_ns"],t["drained"]-t["sent"])
            self.assertGreaterEqual(s["window_ns"],3_500_000_000)
            self.assertEqual(s["ack_sent_ns"],t["sent"]-t["packets"][0]["at"])
            self.assertEqual((s["probes"],s["application_deliveries"],s["exit"]),(4,0,0))
            if s["mode"]=="held":
                self.assertLess(s["retry_ns"],s["ack_sent_ns"])
            elif s["arm"]=="before":
                self.assertGreater(s["retry_ns"],s["ack_sent_ns"])
            else:
                self.assertIsNone(s["retry_ns"])
        self.assertEqual(len(list(archive.ack_table(self.data))),6)

    def test_public_oscore_support(self):
        rows=[r for r in self.data["rows"] if r["source"]=="provider-oscore-1"]
        self.assertEqual([len(r["samples"]) for r in rows],[6]*6+[7,1])
        self.assertEqual([sum(len(s["packets"]) for s in r["samples"]) for r in rows],
                         [11,12,22,12,12,12,14,3])
        for r in rows:
            self.assertIn(archive.OS,r["peers"])
            for s in r["samples"]:
                for digest in s["packets"]:
                    self.assertEqual(len(bytes.fromhex(digest)),32)
        self.assertEqual([r["samples"][2]["client_to_server_codes"] for r in rows[:6]],[[2]]*6)
        self.assertEqual([r["samples"][2]["server_to_client_codes"] for r in rows[:6]],[[]]+[[128]]*5)
        self.assertEqual([r["samples"][2]["client_code"] for r in rows[:6]],[None]*3+[128,None,None])
        self.assertEqual([r["samples"][2]["callback_code"] for r in rows[:6]],[None,128]*3)
        self.assertEqual([r["samples"][5]["updates"] for r in rows[:6]],[None,1]*3)
        self.assertEqual([r[3] for r in archive.refusals(self.data)],
                         ["request timed out"]*3+["4.00","request timed out","NotAProtectedMessage"])
        self.assertEqual([s["callback_code"] for s in rows[6]["samples"]],[65,129,128,69,68,129,69])
        self.assertEqual(rows[7]["samples"][0]["server_to_client_codes"],[68,68])
        self.assertEqual(rows[7]["samples"][0]["client_code"],69)
        for key in ("client_to_server_codes","server_to_client_codes"):
            self.assertEqual(sum(s[key].count(0) for r in rows for s in r["samples"]),4)
        self.assertIn("code 0 marks an empty ACK",archive.CONTEXT)
        self.assertNotIn("payload_hex",json.dumps(self.data))
        self.assertNotIn("token_hex",json.dumps(self.data))

    def test_modified_samples_and_aliases_rejected(self):
        for i,change in [(0,dict(verdict="PASS")),(2,dict(source_sha256="0"*64)),
                         (10,dict(peers=["go-coap","coaptic"])),(15,dict(samples=[])),
                         (38,dict(delivery=1)),(40,dict(verdict="PASS")),(44,dict(alias=""))]:
            bad=deepcopy(self.data)
            bad["rows"][i].update(change)
            with self.subTest(index=i),patch.object(archive,"collect",return_value=self.data):
                with self.assertRaises(ValueError):
                    archive.check(bad,self.base,self.pin,self.history)
        history=list(current_ledger.historical_rows(self.history))
        for e in history:
            if e["evidence"]=="py-agreement-1.json#/rows/0":
                e["verdict"]="PASS"
        with self.assertRaises(ValueError):
            list(archive.trials(self.data,history,current_ledger.entry))
