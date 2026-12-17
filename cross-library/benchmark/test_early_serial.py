"""Historical acquisition, attribution and cross-campaign overlap checks."""
from collections import Counter
from copy import deepcopy
import unittest

import audit_release
from current_ledger import entry
import early_serial as ev
import serial_view as view


class EarlySerial(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.archive=audit_release.load_archive()
        cls.rotations=ev.later.collect(cls.archive)
        cls.data=ev.collect(cls.archive,cls.rotations)
        cls.rows=cls.data["rows"]

    def test_plan_and_bounds(self):
        self.assertEqual(Counter(r["run"] for r in self.rows),dict.fromkeys(ev.TITLES,32))
        original,paired,modes=self.rows[:32],self.rows[32:64],self.rows[64:]
        self.assertTrue(all(r["scheduled"] is r["late"] is None for r in original))
        self.assertEqual([sum(r[k] for r in original) for k in ("late_low","late_high")],[2,1118])
        for batch,expected in ((paired,(11,7,6)),(modes,(7,3,7))):
            self.assertEqual((sum(r["late"] for r in batch),
                              sum(r["starts_at_least_one_period_late"] for r in batch),
                              sum(r["late"]>0 for r in batch)),expected)
        self.assertEqual(sum(r["services_at_least_one_period"] for r in self.rows),0)
        self.assertEqual(sum(r["positive_start_delays"] for r in self.rows),153600)
        self.assertEqual(sum(r["verified"] for r in self.rows),153600)
        history=list(view.comparisons(self.data))
        self.assertEqual([r["original_verdict"] for r in history],["PARTIAL"]*8)
        self.assertEqual(sorted(i for r in history for i in r["record_numbers"]),list(range(64)))
        self.assertEqual([len(list(view.panel(self.data,n))) for n in ev.TITLES],[8]*3)

    def test_samples_and_resolution(self):
        counts=Counter()
        cluster=[]
        for record in ev.samples(self.data):
            i=record["record"]
            counts[record["late"]]+=1
            if i<32:
                self.assertIsNone(record["delay_ns"])
                self.assertIsNone(record["dispatch"])
                self.assertIsNone(record["finish_from_due_ns"])
            else:
                self.assertEqual(record["dispatch"],record["position"])
                self.assertEqual(record["delay_ns"]+record["service_ns"],record["finish_from_due_ns"])
            if i==36 and record["late"]:
                cluster.append(record["dispatch"])
        self.assertEqual(counts,{None:51200,False:102382,True:18})
        self.assertEqual(cluster,[608,614,616,618,633,678])
        w=list(view.windows(self.data))
        self.assertEqual(len({frozenset(r) for r in w}),1)
        for side,short in (("client",70),("server",77)):
            self.assertEqual(sum(r[side+"_cpu_ns_per_read"] is None for r in w),short)
            for r in w:
                self.assertEqual(r[side+"_cycles_per_read"],r[side+"_cycles"]/1600)
                self.assertEqual(r[side+"_cpu_ns_per_read"] is None,r[side+"_ticks"]<20)
        absent=[s for s in view.storage(self.data) if s["field"]=="ledger" and not s["known"]]
        self.assertEqual(len(absent),48)

    def test_attribution(self):
        trials=list(view.trials(self.data,entry))
        self.assertEqual(len({t["pointer"] for t in trials}),96)
        self.assertEqual({t["verdict"] for t in trials},{"UNRANKED"})
        for i,(r,t) in enumerate(zip(self.rows,trials,strict=True)):
            refs=view.revisions(t)
            a=view.attribution(self.data,r)
            self.assertEqual(t["client_build"],a["client_build"])
            self.assertEqual(t["base_suite"],a["reported_build_suite"])
            self.assertEqual(refs["client"],[a["client_revision"],a["client_build"]])
            self.assertEqual(refs["server"],[a["server_revision"],a["server_build"]])
            raw=self.archive[r["run"]]["rows"][i%32]["raw"]
            for side in ("client","server"):
                self.assertEqual(a[side+"_image"],raw[side+"_sha256"])
                self.assertIn(a[side+"_image"],t["identities"])
            self.assertEqual(t["suite"],raw["observed_sources"]["suite"]["revision"])
        self.assertEqual(view.revisions(trials[65])["server"],[ev.group.CORE,ev.group.ORIGINAL])
        self.assertEqual(view.revisions(trials[66])["server"],[ev.later.C,ev.FIXTURE])

    def test_summary_aliases(self):
        proofs=list(view.proofs(self.data))
        self.assertEqual(len({r["pointer"] for r in proofs}),24)
        self.assertEqual(len({r["summary_sha256"] for r in proofs}),20)
        self.assertEqual(len({r["mode_summary_sha256"] for r in proofs}),18)
        for i,j in ((0,16),(8,20)):
            self.assertNotEqual(proofs[i]["summary_sha256"],proofs[j]["summary_sha256"])
            self.assertEqual(proofs[i]["equivalent_early"],[j])
            self.assertEqual(proofs[j]["equivalent_early"],[i])
        self.assertNotIn(17,proofs[0]["equivalent_early"])
        self.assertEqual(sum(len(r["matching_later_indices"]) for r in proofs),42)
        for index,r in enumerate(proofs):
            self.assertIn(index,r["matching_later_indices"])
            for i in r["matching_later_indices"]:
                p=self.rotations["preflights"][i]
                self.assertEqual(p["summary_sha256"],r["summary_sha256"])
                self.assertNotEqual(p["server_sha256"],r["server_image"])

    def test_missing_and_copied(self):
        original=self.archive[ev.PAIRED]
        for substitute in (original["rows"][:-1],original["rows"][::-1],[original["rows"][0]]*32):
            with self.assertRaisesRegex(ValueError,"changed early host"):
                ev.collect({**self.archive,ev.PAIRED:dict(original,rows=substitute)},self.rotations)
        first=self.archive[ev.group.OLD]["rows"][0]["raw"]["report"]
        with self.assertRaisesRegex(ValueError,"copied native timing"):
            ev.distinct(self.archive,{ev.seal(first["latencies_ns"])})
        p=deepcopy(original["rows"][0])
        p["raw"]["report"]["start_delays_ns"].pop()
        with self.assertRaises(ValueError):
            ev.window(ev.PAIRED,0,ev.host.plan()[0],p,self.data["inputs"][ev.PAIRED],set())
