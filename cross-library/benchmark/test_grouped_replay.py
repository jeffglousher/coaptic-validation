"""Reconcile the two grouping campaigns independently of their display totals."""
from collections import Counter
from copy import deepcopy
import unittest

import audit_release
import grouped_replay as ev
import grouped_view as view
from current_ledger import entry


class GroupedReads(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.archive={k:v for k,v in audit_release.load_archive().items() if k in ev.PINS}
        cls.data=ev.collect(cls.archive)
        cls.rows=cls.data["rows"]

    def test_both_full_plans(self):
        items=list(view.trials(self.data,entry))
        self.assertEqual(len(items),len({i["pointer"] for i in items}))
        self.assertEqual({i["verdict"] for i in items},{"UNRANKED"})
        for start,key in ((0,ev.OLD),(64,ev.NEW)):
            group=self.rows[start:start+64]
            self.assertEqual(Counter(r["case"]["width"] for r in group),{1:32,2:16,4:16})
            self.assertEqual(sum(r["sent"] for r in group),281600)
            self.assertEqual(sum(r["received"] for r in group),281600)
            self.assertEqual(sum(r["verified"] for r in group),51200)
            self.assertEqual(sum(r["services_at_least_one_period"] for r in group),0)
            for j,r in enumerate(group):
                sp=r["case"]
                self.assertEqual((r["run"],r["window"]),(key,j))
                self.assertEqual(r["period_ns"],sp["width"]*2_500_000)
                self.assertEqual(r["case"]["slot"],j%4)
                self.assertEqual(r["comparison_verdict"],"UNRANKED")
                if sp["width"]>1:
                    self.assertEqual(sum(r["lane_sent"]),r["sent"])
                    self.assertEqual(r["lane_received"],r["lane_sent"])
                    self.assertEqual(r["client_storage"]["window_metadata_bytes"],384)
                    self.assertEqual(r["client_storage"]["client_tx_slots"],5)
                    self.assertIsNone(r["client_storage"]["endpoint_peak_stack_bytes"])
                ids=view.revisions(items[start+j])
                self.assertEqual(ids["server"],[ev.CORE,ev.ORIGINAL])
                self.assertEqual(ids["client"],[ev.CORE,ev.INSTRUMENTED if start else ev.ORIGINAL])

    def test_no_imputed_pairings(self):
        self.assertEqual([(sum(r["late_low"] for r in rows),sum(r["late_high"] for r in rows))
                          for rows in (self.rows[:64],self.rows[64:])],[(1,165),(1,90)])
        self.assertTrue(all(r["late"] is None and r["scheduled"] is None for r in self.rows[:64]))
        missing={"dispatch","delay_ns","finish_from_due_ns","late","due_offset_ns","lane"}
        count=0
        for s in ev.samples(self.data):
            if s["record"]<64:
                self.assertEqual({k for k,v in s.items() if v is None},missing)
            else:
                self.assertNotIn(None,s.values())
            count+=1
        self.assertEqual(count,102400)

    def test_dispatch_alignment(self):
        later=self.rows[64:]
        self.assertEqual(sum(r["at_reference"] for r in later),28)
        self.assertEqual(sum(r["starts_at_least_one_period_late"] for r in later),1)
        self.assertEqual(sum(r["late"] for r in later),3)
        self.assertEqual(sum(r["late_groups"] for r in later),2)
        self.assertTrue(all(r["positive_start_delays"]==800 for r in self.rows))
        out=[]
        for s in ev.samples(self.data):
            if s["late"]:
                out.append((s["record"],s["dispatch"],s["lane"],s["delay_ns"],s["finish_from_due_ns"]))
        self.assertEqual(out,[(108,706,0,4998200,5208400),(108,707,1,5035700,5229100),
                              (119,271,3,9913600,10013100)])
        self.assertEqual([(i,r["reordered_positions"]) for i,r in enumerate(self.rows)
                          if r["reordered_positions"]],[(123,2)])
        swap=[s for s in ev.samples(self.data) if s["record"]==123 and s["dispatch"]!=s["completion"]]
        self.assertEqual(len(swap),2)
        for s in swap:
            self.assertEqual(s["lane"],s["dispatch"]%4)
            self.assertEqual(s["due_offset_ns"],s["dispatch"]//4*10_000_000)

    def test_reject_copied_or_incomplete_streams(self):
        raw=self.archive[ev.NEW]["rows"][1]["raw"]["report"]
        seen=set()
        ev.series(raw,2,True,seen)
        with self.assertRaisesRegex(ValueError,"repeated"):
            ev.series(raw,2,True,seen)
        for k in ("latencies_ns","dispatch_indices","start_delays_ns"):
            for value in (-1,False):
                changed=deepcopy(raw)
                changed[k][0]=value
                with self.assertRaises(ValueError):
                    ev.series(changed,2,True,set())
        with self.assertRaises(ValueError):
            ev.series(raw,2,False,set())
        other=deepcopy(self.archive)
        other[ev.NEW]["rows"][0]=other[ev.NEW]["rows"][3]
        with self.assertRaisesRegex(ValueError,"changed grouped campaign"):
            ev.collect(other)

    def test_two_contrasts_per_order(self):
        comparisons=list(ev.contrasts(self.data))
        self.assertEqual(len(comparisons),96)
        for r in comparisons:
            a,b=r["serial_record"],r["group_record"]
            self.assertEqual(abs(a-b),1)
            self.assertEqual(a//2,b//2)
            self.assertEqual(self.rows[a]["case"]["width"],1)
            self.assertEqual(self.rows[b]["case"]["width"],r["width"])
            self.assertEqual(r["delta_ns"],self.rows[b][r["metric"]]["p99"]-self.rows[a][r["metric"]]["p99"])
        self.assertEqual(Counter((r["width"],r["delta_ns"]>0) for r in comparisons),
                         {(4,True):48,(2,True):22,(2,False):26})
        with self.assertRaises(ValueError):
            list(ev.contrasts(dict(rows=self.rows[:-1])))

    def test_counters_and_unknowns(self):
        for start,client,server in ((0,7,12),(64,4,5)):
            for side,zeros in (("client",client),("server",server)):
                costs=[r[side] for r in self.rows[start:start+64]]
                self.assertEqual(sum(not c["meets_tick_floor"] for c in costs),56)
                self.assertEqual(sum(not c["ticks"] for c in costs),zeros)
                self.assertEqual(sum(c["cpu_ns_per_read"] is None for c in costs),56)
        storage=list(view.storage(self.data))
        self.assertEqual(sum(not s["known"] for s in storage),768)
        self.assertTrue(all((s["value"] is not None)==s["known"] for s in storage))
        self.assertEqual(len(storage),len({s["pointer"] for s in storage}))
        raw=deepcopy(self.archive[ev.NEW]["rows"][0]["raw"])
        raw["after"]["server"]["memory"]["peak_wset"]=1
        with self.assertRaises(ValueError):
            ev.counters(raw,"server")
