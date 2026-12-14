"""Adversarial checks for the single-client path comparison."""
from copy import deepcopy
from pathlib import Path
import unittest

import server_path_view as view

ROOT = Path(__file__).parent / "evidence/windows-20261211/extended"
A, B, C = view.MODES


def example():
    rows = []
    for index, name in enumerate("".join(view.ORDERS)):
        server = view.ARMS[name]
        factor = 2 if server == A else 1
        cost = dict(ticks=40, cpu_ns_per_completion=200_000*factor,
                    cycles_per_completion=50_000*factor)
        rows.append(dict(index=index, server=server, status=True,
                         work=dict(completed=3200), client=dict(ticks=25), server_cost=cost))
    return rows


class ServerPath(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = ROOT / view.ROOT / "complete"
        manifest = view.pinned(folder / "campaign.json", view.SEAL)
        cls.plan = view.pinned(folder / "plan.json", manifest["plan"])
        cls.row = view.pinned(folder / "00.json.gz", manifest["entries"][0])

    def test_full_recount(self):
        result = view.load(ROOT)
        windows = result["windows"]
        self.assertEqual(len(windows), 18)
        self.assertEqual(sum(w["work"]["completed"] for w in windows), 57_600)
        self.assertEqual(sum(w["status"] for w in windows), 18)
        self.assertEqual(sum(w["work"]["late"] for w in windows), 1)
        self.assertEqual([(d["cycle_signal"], d["cpu_signal"]) for d in result["comparisons"]],
                         [(1, 0), (0, 0), (1, 0)])
        self.assertIn("BLOCKED", view.markdown(result))
        self.assertIn("0.00\\*", view.markdown(result))

    def test_other_image(self):
        row = deepcopy(self.row)
        image = self.plan["build"]["binaries"][C]
        row["bindings"]["server"]["image"] = row["raw"]["server_sha256"] = image
        with self.assertRaises(ValueError):
            view.check(row, 0, self.plan, set(), set())

    def test_duplicate_samples_or_process(self):
        samples, owners = set(), set()
        view.check(self.row, 0, self.plan, owners, samples)
        for o, s in [(owners, set()), (set(), samples)]:
            with self.assertRaises(ValueError):
                view.check(self.row, 0, self.plan, o, s)

    def test_cost_denominator(self):
        row = deepcopy(self.row)
        row["raw"]["cpu_cost"]["server"]["ns_per_verified_operation"] *= 2
        with self.assertRaises(ValueError):
            view.check(row, 0, self.plan, set(), set())

    def test_reject_mismatched_rate_and_window(self):
        row = deepcopy(self.row)
        row["raw"]["requested_operations_per_second"] = 400
        with self.assertRaises(ValueError):
            view.check(row, 0, self.plan, set(), set())

    def test_resource_threshold(self):
        for span, passed in [(16_160_000_000, True), (16_160_000_001, False)]:
            row = deepcopy(self.row)
            raw = row["raw"]
            raw["resource_window_ns"] = span
            phases = raw["phase_durations_seconds"]
            phases.update(resource_window=span/1e9, measurement_and_report=16.17, total=18)
            row["end"] = row["start"] + 18_000_000_000
            row["summary"]["status"] = passed
            self.assertIs(view.check(row, 0, self.plan, set(), set())["status"], passed)
            row["end"] -= 1
            with self.assertRaisesRegex(ValueError, "phases outside"):
                view.check(row, 0, self.plan, set(), set())

    def test_reject_changed_server_behavior(self):
        row = deepcopy(self.row)
        row["raw"]["server_resources"]["response_exchange"] = "separate-con"
        with self.assertRaises(ValueError):
            view.check(row, 0, self.plan, set(), set())
        folder = ROOT / view.ROOT / "complete"
        manifest = view.pinned(folder / "campaign.json", view.SEAL)
        for key, value in [("security", "oscore"), ("calls", 12), ("rx_datagram_bytes", 1152)]:
            row = view.pinned(folder / "01.json.gz", manifest["entries"][1])
            row["raw"]["server_resources"][key] = value
            with self.assertRaises(ValueError):
                view.check(row, 1, self.plan, set(), set())

    def test_omissions_and_reordering(self):
        rows = example()
        for bad in (rows[:-1], rows[::-1], rows[:1]*18):
            with self.assertRaises(ValueError):
                view.contrast(bad, A, B)

    def test_gates_are_pair_specific(self):
        rows = example()
        self.assertEqual(view.contrast(rows, A, B)["cpu_signal"], 1)
        self.assertEqual(view.contrast(rows, B, A)["cpu_signal"], -1)
        rows[2]["status"] = False  # C
        self.assertEqual(view.contrast(rows, A, B)["cpu_signal"], 1)
        self.assertEqual(view.contrast(rows, A, C)["cycle_signal"], 0)
        rows[0]["client"]["ticks"] = 19
        result = view.contrast(rows, A, B)
        self.assertEqual((result["cycle_signal"], result["cpu_signal"]), (1, 0))

    def test_high_spread_vetoes_both(self):
        rows = example()
        rows[0]["server_cost"]["cycles_per_completion"] = 35_000
        result = view.contrast(rows, A, B)
        self.assertEqual(result["cycles"]["guard"], 65_000)
        self.assertEqual((result["cycle_signal"], result["cpu_signal"]), (0, 0))

    def test_agreement_and_resolution(self):
        rows = example()
        for gap in (-100_000, 2*view.grade.TICK/view.OPS):
            for r in rows:
                if r["server"] == A:
                    r["server_cost"]["cpu_ns_per_completion"] = 200_000 + gap
            self.assertEqual(view.contrast(rows, A, B)["cpu_signal"], 0)

    def test_higher_rate_isolated_and_reproduced(self):
        data = view.load(ROOT, 400)
        self.assertEqual((view.pair.RATE, view.pair.PERIOD), (200, 5_000_000))
        self.assertEqual(sum(w["work"]["completed"] for w in data["windows"]), 115_200)
        self.assertEqual(sum(w["work"]["bytes"] for w in data["windows"]), 7_372_800)
        self.assertTrue(all(w["status"] and not w["work"]["late"] and not w["work"]["missed_starts"]
                            for w in data["windows"]))
        self.assertEqual([(c["cycle_signal"], c["cpu_signal"]) for c in data["comparisons"]],
                         [(1, 0), (0, 0), (1, 0)])
        report = view.markdown(data)
        self.assertIn("6,400 GETs at 400/s",report)
        self.assertIn("2.5 ms", report)
        self.assertNotIn("3,200",report)
        with self.assertRaisesRegex(ValueError, "different operations"):
            view.contrast(data["windows"], A, B, 3200)

    def test_wrong_rate_or_busy_compiler(self):
        with self.assertRaises(ValueError):
            view.profile(399)
        fast = view.profile(400)
        with self.assertRaises(ValueError):
            view.check(self.row, 0, self.plan, set(), set(), fast)
        directory = ROOT / "native-rate/complete"
        manifest = view.pinned(directory / "campaign.json", view.FAST_SEAL)
        plan = view.pinned(directory / "plan.json", manifest["plan"])
        row = view.pinned(directory / "00.json.gz", manifest["entries"][0])
        with self.assertRaises(ValueError):
            view.check(row, 0, plan, set(), set())
        for gate in ("quiet_start", "quiet_end"):
            with self.assertRaises(ValueError):
                view.check(dict(row, **{gate:False}), 0, plan, set(), set(), fast)
        wrong_rate = dict(row["raw"], requested_operations_per_second=200)
        with self.assertRaises(ValueError):
            view.check(dict(row,raw=wrong_rate), 0, plan, set(), set(), fast)

    def test_module_identity_and_flags(self):
        directory = ROOT / "native-rate/complete"
        manifest = view.pinned(directory / "campaign.json", view.FAST_SEAL)
        proof = view.pinned(directory / "plan.json", manifest["plan"])["imports"]
        view.validate_imports(proof)
        for key in ("safe_path", "no_user_site", "no_bytecode_writes"):
            with self.assertRaises(ValueError):
                view.validate_imports(dict(proof, **{key:False}))
        for source in proof["loaded"]:
            changed = deepcopy(proof)
            changed["loaded"][source] = "1"*64
            with self.assertRaises(ValueError):
                view.validate_imports(changed)
