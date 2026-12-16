"""Make process identity, paired uncertainty and unfinished windows visible."""
import csv
from io import StringIO
import unittest

import current_explorer as explorer
import current_ledger as ledger
import current_report
import pace_protocol as p
import pace_replay as replay
import pace_stats as stats
import pace_view as view


def example(spec):
    i = spec["index"]
    obs = dict(spec=spec, image=spec["actor"], trace=f"{i:064x}", ready_ns=15_000_000, started="before",
               finished="after", warm_ns=20, elapsed_ns=8_000_000_001, status="complete", offset_ns=50)
    points = [dict(at=n*10**9, server=dict(private=8192+4096*n)) for n in range(9)]
    obs.update(before=points[0], samples=points[1:-1], after=points[-1])
    raw = dict(cycles=123456789, private_start=5000, private_max=7000, private_end=7000, rss_max=32768,
               growth=2000, lifetime_peak=33500, active=dict(resolved=True, ticks=21, ns=p.TICK_NS*21),
               idle=dict(resolved=False, ticks=0, ns=0))
    stats = dict(p50=40_000, p95=60_000, p99=80_000, maximum=454_000, jitter=40_000, n=p.COUNT)
    bins = [0, p.COUNT-1, 0, 0, 0, 1, 0, 0, 0, 0, 0]
    t = dict(planned=p.COUNT, useful=p.COUNT, primed=64, late=0, early=0, late_groups=0, groups=p.COUNT//spec["width"],
             rate=2048, bytes=22*p.COUNT, formats={"absent": p.COUNT}, pending=0, mismatches=0,
             stats={k: dict(stats) for k in replay.CLOCKS}, bins={"service": bins, "scheduled": bins})
    return dict(costs=dict(server=raw, driver=raw), observation=obs, traffic=t)


def fixture():
    run = dict(windows=[example(s) for s in p.schedule()], receipt=dict(windows=["a"*64]*100),
               plan=dict(policy=p.POLICY, inputs=dict(observer="collector", proof=dict(package="wheel",
                   suite="suite", core="core"))))
    missing = run["windows"][38]
    missing.update(costs=None)
    for phase in ("idle_start","idle_end"):
        missing["observation"][phase] = {role: dict(user=0,kernel=0) for role in replay.ROLES}
    missing["observation"].update(status="incomplete", reason="window time guard")
    missing["traffic"].update(useful=14938, late=14937, groups=14938, late_groups=14937,
                              bytes=22*14938, formats={"absent": 14938})
    first = run["windows"][0]
    first["costs"]["server"] = dict(first["costs"]["server"], active=dict(ticks=0, ns=0, resolved=False))
    return run


class Display(unittest.TestCase):
    def test_partial_windows_keep_their_place(self):
        run = fixture()
        def sample(row, spec):
            return str(spec["index"])
        table = view.aligned(run, 1, sample)
        self.assertEqual(table[2][0], "Rotation 2 · A")
        self.assertEqual(table[2][3], "Window 38 · incomplete")
        self.assertEqual(table[3][3], "31")
        for i, (_, *slots) in enumerate(table):
            for actor, slot in zip(p.PEERS, slots, strict=True):
                if slot.isnumeric():
                    spec = run["windows"][int(slot)]["observation"]["spec"]
                    self.assertEqual((spec["actor"], spec["rotation"], spec["arm"]), (actor, i//2, "AB"[i%2]))

    def test_distinct_summary_labels_and_intervals(self):
        run = fixture()
        output = view.render([run, run], current_report.table)
        self.assertIn("Fixed cadence · ", output)
        self.assertIn("1 socket · ", output)
        self.assertIn("coaptic · service · rotation 1 arm A", output)
        self.assertIn("Unresolved · 9/10 windows", output)
        self.assertIn("intervals overlap", output)
        self.assertIn("1,446 unsent · 0 awaiting reply", output)
        self.assertIn("target 2,048 requests/s", output)
        self.assertNotIn("None active ticks", output)
        self.assertIn("&gt; 400 to ≤ 800 µs · 1", output)
        self.assertIn("&gt; 12,800 µs · 0", output)
        self.assertEqual(output.count('<svg aria-hidden="true"'), 396)
        self.assertEqual(view.number(-.003), "-0.003")
        trials = list(view.trials([run], ledger.entry))
        self.assertEqual(len(trials), 100)
        test = next(t for t in trials if t["pointer"].endswith("/38"))
        self.assertEqual(test["verdict"], "PARTIAL")
        self.assertEqual(explorer.observation(test).count("Window 38 · rotation 2 · arm A"), 3)
        self.assertEqual(ledger.direction(test), "go-coap")

    def test_cpu_gate_applies_per_endpoint_and_complete_pairs(self):
        run = fixture()
        windows = stats.export(run, "Fixed cadence")
        pairs = stats.pairs(run, "Fixed cadence")
        records = list(csv.DictReader(StringIO(ledger.csv_text(windows))))
        self.assertEqual(len(records), 100)
        self.assertEqual(records[0]["server_cpu_us_per_reply"], "")
        self.assertNotEqual(records[0]["driver_cpu_us_per_reply"], "")
        self.assertEqual(records[9]["server_cpu_us_per_reply"], "")
        self.assertEqual(records[38]["service_p99_ns"], "")
        self.assertEqual(records[38]["useful_per_s"], "")
        self.assertEqual(records[38]["rotation"], "2")
        self.assertEqual(records[38]["rotation_index"], "1")
        self.assertEqual(records[38]["unsent"], "1446")
        self.assertEqual(records[38]["pending"], "0")
        self.assertEqual(records[38]["late"], "14937")
        pair = next(d for d in pairs if d["A"] == 38)
        self.assertEqual((pair["rotation"], pair["B"], pair["complete"]), (2, 31, False))
        self.assertIsNone(pair["rate_change_pct"])
        self.assertIsNone(pair["server_cpu_disjoint"])

    def test_cannot_display_forged_distributions_or_replaced_binaries(self):
        run = fixture()
        run["windows"][0]["traffic"]["bins"]["service"][0] += 1
        with self.assertRaises(ValueError):
            view.histograms(run, "Fixed cadence", 1, current_report.table)
        run["windows"][0]["observation"]["image"] = "other"
        with self.assertRaises(ValueError):
            stats.pairs(run, "Fixed cadence")


if __name__ == "__main__":
    unittest.main()
