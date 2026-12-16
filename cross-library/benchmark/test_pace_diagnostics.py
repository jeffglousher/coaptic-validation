"""Independent controls on the same executable never establish a product lead."""
from copy import deepcopy
from fractions import Fraction
import unittest

import current_report
import pace_diagnostics as checks
import pace_protocol as rules
import test_pace_view as fixture


def controls():
    run = fixture.fixture()
    for row in run["windows"]:
        obs = row["observation"]
        for name in ("idle_start","idle_end","before","after"):
            obs[name] = {}
            for role in ("server","driver"):
                ticks = 0
                if name == "after" and row["costs"]:
                    ticks = row["costs"][role]["active"]["ticks"]
                obs[name][role] = dict(user=ticks*rules.TICK_NS,kernel=0,
                                       cycles=123456789 if name=="after" else 0)
    return run


class Controls(unittest.TestCase):
    def test_exact_boundaries(self):
        a,b = (fixture.example(spec) for spec in rules.schedule()[:2])
        for x,y,status in [(100,105,"within margin"),(100,95,"within margin"),(100,94,"lower"),
                           (0,100,"zero baseline"),(100,106,"higher")]:
            for v,r in ((x,a),(y,b)):
                r["traffic"]["stats"]["service"]["p99"] = v
            self.assertEqual(checks.contrast(a,b,"service",{})["classification"],status)
        for x,ticks,expected in [(21,23,"tick intervals touch or overlap"),(21,24,"higher"),(24,21,"lower")]:
            a["costs"]["server"]["active"]["ns"] = x*rules.TICK_NS
            b["costs"]["server"]["active"]["ns"] = ticks*rules.TICK_NS
            r = checks.contrast(a,b,"server_cpu",dict(server=True))
            self.assertEqual(r["classification"],expected)
        self.assertIsNone(checks.contrast(a,b,"server_cpu",dict(server=False))["change_pct"])

    def test_sensitivity_extrema_and_exact_margin(self):
        tick=rules.TICK_NS
        for x in (20,21,39,41,60,61,101,1_000_000):
            for y in (20,21,24,37,43,66,105,x):
                band=checks.sensitivity(x*tick,y*tick)
                moves=[100*(Fraction(b,a)-1) for a in range(x-1,x+2) for b in range(y-1,y+2)]
                self.assertEqual(band["tick_low_pct"],float(min(moves)))
                self.assertEqual(band["tick_high_pct"],float(max(moves)))
                self.assertEqual(band["entire_tick_range_beyond_five"],min(moves)>5 or max(moves)<-5)
        # The endpoint ratios are exactly +5% and -5% after widening.
        for x,y,key,cut in ((39,43,"tick_low_pct",5),(41,37,"tick_high_pct",-5)):
            band=checks.sensitivity(x*tick,y*tick)
            self.assertEqual(band[key],cut)
            self.assertFalse(band["entire_tick_range_beyond_five"])
        for value in (19*tick,20*tick+1,20.0*tick,True):
            with self.assertRaisesRegex(ValueError,"unresolved tick"):
                checks.sensitivity(value,20*tick)

    def test_sensitivity_exposure_and_denominators(self):
        data=checks.analyze([controls(),controls()])
        rows=data[1]
        for r in rows:
            defined=r["metric"].endswith("_cpu") and r["change_pct"] is not None
            for k in ("tick_low_pct","tick_high_pct","entire_tick_range_beyond_five"):
                self.assertEqual(r[k] is not None,defined)
            if defined:
                self.assertLess(r["tick_low_pct"],r["change_pct"])
                self.assertGreater(r["tick_high_pct"],r["change_pct"])
        results=list(checks.band_lines(rows))
        self.assertEqual(len(results),8)
        for row in results:
            self.assertEqual(sum(map(int,row[4:7])),25)
            if row[6]!="0":
                self.assertEqual(int(row[7]),int(row[8])+int(row[9]))
        broken=deepcopy(rows)
        broken.remove(next(r for r in broken if r["metric"]=="driver_cpu"))
        with self.assertRaisesRegex(ValueError,"control counts"):
            list(checks.band_lines(broken))
        line=next(r for r in rows if r["metric"]=="driver_cpu" and r["change_pct"] is not None)
        line["entire_tick_range_beyond_five"]=None
        with self.assertRaisesRegex(ValueError,"control counts"):
            list(checks.band_lines(rows))

    def test_keep_all_slots_and_gate_by_role(self):
        run = controls()
        readings,pairs = checks.analyze([run,run])
        self.assertEqual(len(readings),800)
        self.assertEqual(len(pairs),800)
        self.assertEqual(len({(r["pointer"],r["role"],r["phase"]) for r in readings}),800)
        self.assertEqual(sum(r["state"]=="incomplete" for r in readings),4)
        self.assertEqual(sum(r["phase"]=="idle" and r["state"]=="zero" for r in readings),400)
        active = checks.cohort(readings,"Fixed cadence",1,actor="coaptic",role="server",phase="active")
        self.assertTrue(any(r["state"] == "meets floor" for r in active))
        self.assertTrue(all(not r["series_cpu_resolved"] for r in active))
        group = checks.cohort(pairs,"Fixed cadence",1,actor="coaptic")
        server = [r for r in group if r["metric"] == "server_cpu"]
        driver = [r for r in group if r["metric"] == "driver_cpu"]
        self.assertEqual(checks.exposure(server),(0,0))
        self.assertEqual(checks.exposure(driver),(0,5))
        self.assertTrue(all(r["A_value"] is None and r["B_value"] is None for r in server))
        partial = [r for r in pairs if r["campaign"]=="Fixed cadence" and 38 in (r["A"],r["B"])]
        self.assertEqual(len(partial),8)
        self.assertTrue(all(r["classification"] == "incomplete" and r["change_pct"] is None for r in partial))
        with self.assertRaises(ValueError):
            checks.strip(driver[::-1])

    def test_idle_before_interruption_is_still_measured(self):
        run = controls()
        early = run["windows"][38]["observation"]
        early["idle_end"]["driver"]["user"] = 21*rules.TICK_NS
        records = checks.stats.export(run,checks.stats.LABELS[0])
        self.assertEqual(records[38]["driver_idle_ticks"],21)
        self.assertEqual(records[38]["server_idle_ticks"],0)
        self.assertEqual(records[38]["driver_idle_resolved_windows"],1)
        for role in ("server","driver"):
            self.assertIsNone(records[38][role+"_active_ticks"])
            self.assertIsNone(records[38][role+"_cpu_us_per_reply"])
        clocks,_ = checks.analyze([run,run])
        for point in clocks[:400]:
            name = point["role"]+"_"+point["phase"]+"_ticks"
            self.assertEqual(records[point["index"]][name],point["ticks"])

    def test_drift_and_wrong_denominators(self):
        run = controls()
        for mutation in ("cycles","ticks","denominator","image","order"):
            changed = deepcopy(run)
            first = changed["windows"][0]
            if mutation == "cycles":
                first["observation"]["after"]["server"]["cycles"] += 1
            elif mutation == "ticks":
                first["observation"]["idle_end"]["driver"]["kernel"] = 1
            elif mutation == "denominator":
                first["traffic"]["useful"] -= 1
            elif mutation == "image":
                first["observation"]["image"] = "replacement"
            else:
                changed["windows"].reverse()
            with self.assertRaises(ValueError):
                checks.analyze([run,changed])

    def test_directions_keep_arm_and_order_distinct(self):
        run = controls()
        data = checks.analyze([run,run])
        r = next(row for row in data[1] if row["A"] > row["B"])
        self.assertEqual(r["first"],"B")
        self.assertIn("B first",checks.point(r))
        html = checks.render(data,current_report.table)
        self.assertEqual(html.count('class="tiles" aria-hidden="true"'),160)
        self.assertEqual(html.count('class="sr"'),160)
        self.assertIn("Active CPU clock coverage",html)
        self.assertEqual(html.count("Late / verified replies"),800)
        self.assertEqual(html.count("matrix.json pointers"),800)
        self.assertIn("Rotation 5",html)
        self.assertIn("Unresolved",html)
        self.assertIn("idle intervals",html)
        self.assertIn("contrasts.csv","\n".join(checks.markdown(data)))
