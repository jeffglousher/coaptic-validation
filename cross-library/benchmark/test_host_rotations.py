"""Negative controls for serialized measurements, identities and single-operation timing."""
from copy import deepcopy
import unittest

import audit_release
import host_rotations as ev
import rotation_view as view
from current_ledger import entry


class NativeRotation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data=ev.collect(audit_release.load_archive())
        cls.ws=cls.data["windows"]
        cls.rows=list(view.trials(cls.data,entry))

    def test_schedules(self):
        self.assertEqual(len(self.ws),128)
        self.assertEqual(len({r["pointer"] for r in self.rows}),129)
        self.assertEqual(self.rows[-1]["verdict"],"FAIL")
        self.assertEqual({r["verdict"] for r in self.rows[:-1]},{"UNRANKED"})
        self.assertEqual(sum(r["verified"] for r in self.ws),204800)
        self.assertEqual(sum(r["missed"] for r in self.ws),26)
        self.assertEqual(sum(r["late_starts"] for r in self.ws),15)
        self.assertEqual(sum(r["service_at_least_period"] for r in self.ws),0)
        self.assertEqual(sum(r["missed"]>0 for r in self.ws),21)
        self.assertEqual(sum(r["server"]["ticks"]<20 for r in self.ws),105)
        self.assertEqual(sum(r["client"]["ticks"]<20 for r in self.ws),91)
        self.assertEqual(sum(r["server_revision"]==ev.deadline.CANDIDATE for r in self.ws),16)
        self.assertEqual({r["client_revision"] for r in self.ws},{ev.perf.CORE})
        self.assertEqual(len({r["server_image"] for r in self.ws}),3)
        self.assertEqual({r["client_build"] for r in self.rows[:-1]},{ev.perf.CORE})
        self.assertEqual({r["server"] for r in self.rows[:-1]},{"coaptic","libcoap"})

    def test_original_and_repeated_summary(self):
        rows=list(ev.preflights(self.data))
        self.assertEqual(len(rows),36)
        self.assertEqual(len({r["pointer"] for r in rows}),36)
        self.assertEqual(len({r["summary_sha256"] for r in rows}),22)
        self.assertEqual(rows[24]["summary_sha256"],rows[25]["summary_sha256"])
        self.assertNotEqual(rows[24]["server_sha256"],rows[25]["server_sha256"])
        self.assertEqual(len(list(ev.metadata(self.data))),128)

    def test_contrasts(self):
        rows=list(ev.contrasts(self.ws))
        self.assertEqual(len(rows),96)
        for r in rows:
            for x,y in ("DA","BA","BD","BC"):
                missing=x in r["below_20_ticks"] or y in r["below_20_ticks"]
                self.assertEqual(r[x+"_vs_"+y+"_pct"] is None,missing or not r[y])
        controls=[r for r in rows if r["metric"]=="server_cycles" and r["security"]=="oscore"
                  and r["body_bytes"]==64]
        self.assertEqual([round(r["D_vs_A_pct"],2) for r in controls],[4.97,12.78,8.68,12.65])
        self.assertIsNone(ev.percent(1,0))
        self.assertIn(["64 B · oscore","+10.14%","+4.97% to +12.78%","+7.26%","-2.62%","-31.89%"],
                      list(view.summary(self.data))[1][2])
        self.assertEqual(self.ws[87]["tail"],
                         dict(first=1412,last=1431,count=15,threshold_ns=344200,width=20,tail=17))
        broken=deepcopy(self.ws)
        broken[66]["server_image"]=broken[65]["server_image"]
        for altered in (broken,self.ws[:-1],self.ws+[self.ws[-1]]):
            with self.assertRaises(ValueError):
                list(ev.contrasts(altered))

    def test_distribution_endpoints(self):
        self.assertEqual(ev.distribution([49_999,50_000,99_999,100_000,2_499_999,2_500_000]),
                         [1,2,1,0,0,0,1,1])
        for r in self.ws:
            self.assertEqual(sum(r["service_bins"]),1600)
            self.assertEqual(sum(r["scheduled_bins"]),1600)
            self.assertEqual(r["scheduled_bins"][-1],r["missed"])

    def test_clock_boundaries(self):
        report=dict(dispatch_indices=list(range(ev.OPS)),latencies_ns=[100]*ev.OPS,
                    start_delays_ns=[0]*ev.OPS,elapsed_ns=ev.PERIOD_NS*ev.OPS,
                    completed=ev.OPS,attempted=ev.OPS,failed=0,operation_deadline_ms=1000)
        report["start_delays_ns"][0]=ev.PERIOD_NS-100
        seen=set()
        self.assertEqual(ev.serial(report,seen)[0],ev.PERIOD_NS)
        for field in ("latencies_ns","start_delays_ns"):
            changed=deepcopy(report)
            changed[field][-1]+=1
            with self.assertRaisesRegex(ValueError,"duplicate"):
                ev.serial(changed,seen)
        for key,value in (("start_delays_ns",ev.PERIOD_NS),("latencies_ns",True),
                          ("dispatch_indices",False),("start_delays_ns",-1)):
            changed=deepcopy(report)
            changed[key][0]=value
            with self.assertRaises(ValueError):
                ev.serial(changed,set())
        with self.assertRaisesRegex(ValueError,"after measured"):
            ev.serial(dict(report,elapsed_ns=(ev.OPS-1)*ev.PERIOD_NS),set())

    def test_reject_changed_canonical_projection(self):
        corrupted=deepcopy(self.data)
        corrupted["inputs"]["deadline_experiment"]["status"]="PASS"
        with self.assertRaisesRegex(ValueError,"unreviewed"):
            ev.replay(corrupted)
        corrupted=deepcopy(self.data)
        corrupted["windows"][87]["service"]["p99"]=1
        with self.assertRaisesRegex(ValueError,"projection"):
            ev.replay(corrupted)
