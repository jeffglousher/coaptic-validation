from copy import deepcopy
import json
from pathlib import Path
import unittest

import host_control as control


class HostControlTests(unittest.TestCase):
    def test_balanced_rotations_cover_all_cells(self):
        plan = control.plan()
        self.assertEqual(len(plan), 32)
        self.assertEqual(len({row["case"] for row in plan}), 4)
        for case in {row["case"] for row in plan}:
            self.assertEqual([row["server"] for row in plan if row["case"] == case],
                             [control.SERVERS[key] for key in "ABBABAAB"])

    def test_missing_or_reordered_trial_cannot_support_comparison(self):
        rows = [dict(row, status="FAIL") for row in control.plan()]
        self.assertEqual({entry["status"] for entry in control.compare(rows).values()}, {"BLOCKED"})
        for invalid in (rows[:-1], rows[::-1], rows + rows[:1]):
            with self.assertRaises(ValueError):
                control.compare(invalid)

    def test_summary_alone_cannot_support_comparison(self):
        rows = [dict(row, status="PASS", summary={}, raw={"report": {}}) for row in control.plan()]
        with self.assertRaises(ValueError):
            control.compare(rows)


class HostReceiptTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = Path(__file__).resolve().parents[2]
        evidence = root / "cross-library/benchmark/evidence/windows-20261211/results.json"
        data = json.loads(evidence.read_bytes())
        cls.runs = [data["host_control"], data["paired_host"]]

    def test_original_rotations_and_loss_retention(self):
        for original in self.runs:
            self.assertEqual(control.regrade(original), original["comparison"])
            run = deepcopy(original)
            row = run["rows"][0]
            row.pop("summary")
            row.update(status="FAIL", reason="timeout")
            result = control.regrade(run)
            self.assertEqual(result[row["case"]]["status"], "BLOCKED")
            self.assertEqual(sum(v["status"] == "PARTIAL" for v in result.values()), 3)

    def test_repeated_windows_cannot_fill_another_slot(self):
        for original in self.runs:
            for source, target in ((0, 3), (1, 2)):
                with self.subTest(paired="scheduled_misses" in original["rows"][0]["summary"],
                                  source=source):
                    run = deepcopy(original)
                    first, other = run["rows"][source], run["rows"][target]
                    other.update(raw=deepcopy(first["raw"]), summary=deepcopy(first["summary"]))
                    with self.assertRaisesRegex(ValueError, "duplicated window"):
                        control.regrade(run)

    def test_measurement_contract_survives_summary_recalculation(self):
        for n, change in enumerate((
            lambda r: r.update(concurrency=True),
            lambda r: r.update(message_type="non"),
            lambda r: r.update(passed=False),
            lambda r: r.update(independent_endpoints=True),
            lambda r: r.update(admission_diagnostics=True),
            lambda r: r.update(requested_operations_per_second=200),
            lambda r: r.update(cpu_boundary="includes formatting"),
            lambda r: r.update(resource_window_ns=r["report"]["elapsed_ns"] - 1),
            lambda r: r["phase_durations_seconds"].update(measurement_and_report=0),
            lambda r: r["idle"].update(elapsed_ns=float("inf")),
            lambda r: r["report"].update(operation_deadline_ms=1000.0),
            lambda r: r["report"].update(bootstrap_echo_retries=False),
            lambda r: (r["report"].pop("start_delays_ns"), r["report"].pop("dispatch_indices")),
            lambda r: r["report"].update(timing_heap_bytes=20 * control.OPS),
        )):
            with self.subTest(change=n):
                row = deepcopy(self.runs[1]["rows"][0])
                raw = row["raw"]
                change(raw)
                raw["phase_durations_seconds"]["resource_window"] = raw["resource_window_ns"] / 1e9
                with self.assertRaises(ValueError):
                    control.summarize(raw, row)

    def test_counters_checked_at_both_gates_for_both_endpoints(self):
        for role in ("server", "client"):
            for n, change in enumerate((
                lambda r: r["idle"]["before"][role].update(cpu_system_seconds=-1),
                lambda r: r["idle"]["before"][role].update(cpu_user_seconds=False),
                lambda r: r["idle"]["before"][role].update(process_cycles=r["before"][role]["process_cycles"] + 1),
                lambda r: r["after"][role].update(process_cycles=float(r["after"][role]["process_cycles"])),
                lambda r: r["after"][role].update(process_cycles=r["before"][role]["process_cycles"]),
                lambda r: r["after"][role].update(cpu_user_seconds=float("inf")),
                lambda r: r["windows_process_cycles"].update(counter="unrelated"),
                lambda r: r.pop("windows_process_cycles"),
            )):
                with self.subTest(role=role, change=n):
                    row = deepcopy(self.runs[1]["rows"][0])
                    raw = row["raw"]
                    change(raw)
                    raw["cpu_cost"] = control.cpu_cost(raw["before"], raw["after"], control.OPS)
                    if "windows_process_cycles" in raw:
                        raw["windows_process_cycles"]["cost"] = control.process_cycle_cost(
                            raw["before"], raw["after"], control.OPS)
                    with self.assertRaises(ValueError):
                        control.summarize(raw, row)

    def test_rotation_numbers_must_be_integers(self):
        run = deepcopy(self.runs[1])
        run["planned"][0]["round"] = run["rows"][0]["round"] = False
        run["planned"][0]["slot"] = run["rows"][0]["slot"] = 0.0
        with self.assertRaises(ValueError):
            control.regrade(run)

    def test_zero_cpu_ticks_are_no_proof_of_a_stopped_cycle_counter(self):
        row = deepcopy(self.runs[1]["rows"][0])
        raw = row["raw"]
        for role in ("client", "server"):
            for key in ("cpu_user_seconds", "cpu_system_seconds"):
                raw["after"][role][key] = raw["before"][role][key]
        raw["cpu_cost"] = control.cpu_cost(raw["before"], raw["after"], control.OPS)
        summary = control.summarize(raw, row)
        self.assertEqual((summary["client_cpu_ns"], summary["server_cpu_ns"]), (0, 0))

    def test_portable_counter_shape_without_windows_cycles(self):
        # Exercise just the shared checks with a synthetic non-Windows layout.
        raw = deepcopy(self.runs[1]["rows"][0]["raw"])
        raw["platform"] = "Linux"
        raw["observed_sources"]["suite"]["revision"] = "0" * 40
        raw["report"]["timing_heap_bytes"] = 20 * control.OPS
        raw.pop("windows_process_cycles")
        for snapshot in (raw["idle"]["before"], raw["idle"]["after"], raw["before"], raw["after"]):
            for endpoint in snapshot.values():
                endpoint.pop("process_cycles")
        control.check_counters(raw)
        control.check_measurement(raw)
        raw["platform"] = "Windows"
        with self.assertRaises(ValueError):
            control.check_counters(raw)
