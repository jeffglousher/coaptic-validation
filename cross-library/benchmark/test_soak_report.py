"""Report regressions using synthetic receipts, without launching endpoints."""
from copy import deepcopy
import csv
import gzip
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import server_soak as runner
import soak_audit as audit
import soak_report as report
import soak_variation as variation
from test_server_soak import current_period, IMAGES, PEERS, WORKERS


class ServerReport(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.common = self.base / "common"
        self.common.write_bytes(b"{}")
        self.root = self.base / "soak"
        self.root.mkdir()
        self.inputs = dict(hashes=IMAGES, adapter="e"*64, versions=dict.fromkeys(PEERS, "1.2.3"),
                           suite=dict(commit="3"*40, dirty=False),
                           core=dict(candidate_commit="4"*40, dirty=False))
        drivers = runner.sources()
        self.plan = dict(self.inputs, source="2"*40, drivers=drivers, script=drivers["server_soak.py"],
                         policy=runner.POLICY, capture=runner.b.digest(self.common), scheduled=1)
        self.epoch = current_period()
        self.save("workers.json", WORKERS)
        self.save("diagnostics.json", {k: {"stderr": "private-log"} for k in PEERS})

    def save(self, name, obj):
        (self.root / name).write_bytes(json.dumps(obj).encode())

    def read(self, revision="2"*40):
        self.save("plan.json", self.plan)
        (self.root / "00.json.gz").write_bytes(gzip.compress(json.dumps(self.epoch).encode()))
        with patch.object(audit, "preflight", return_value=self.inputs):
            return report.record(self.root, self.common, audit.fingerprint(self.root), revision)

    def test_variation_missing_spans_stay_missing(self):
        for slot in (24, 25):
            self.epoch = current_period()
            self.epoch[PEERS[0]]["reads"][slot].update(error="not exported", datagrams=[])
            data = self.read()
            variation.include(data)
            view = data["peers"][PEERS[0]]["variation"]
            self.assertIsNone(view["reads_per_second"])
            self.assertIsNone(view["private_change"])
            self.assertEqual(view["recoveries"], 0)
            self.assertIsNone(view["recovery_p95_ns"])
            self.assertEqual(view["windows"][0]["span_status"],
                             "Failed abandonment" if slot == 24 else "Failed download")
            self.assertEqual(sum(r["errors"] for r in view["rotation"]), 1)
            self.assertEqual(data["peers"][PEERS[1]]["variation"]["recoveries"], 1)
            self.assertNotIn(b"not exported", report.html(data))

    def test_variation_error_and_phase_break_adjacency(self):
        self.epoch[PEERS[0]]["reads"][10].update(error="failed", datagrams=[])
        data = self.read()
        variation.include(data)
        first = data["peers"][PEERS[0]]
        ops = first["periods"][0]["operations"]
        self.assertEqual(first["variation"]["steady"]["pairs"], 17)
        self.assertEqual(first["variation"]["burst"]["pairs"], 3)
        self.assertEqual([i for i, op in enumerate(ops) if op["change_ns"] is None],
                         [0, 10, 11, 20, 24, 25, 26])
        self.assertEqual(ops[9]["change_ns"], 0)
        self.assertEqual(variation.p95(list(range(20))), 18)
        self.assertIsNone(variation.p95([]))

    def test_variation_shared_burst_target_is_not_slot_start(self):
        data = self.read()
        variation.include(data)
        for slot in range(20, 24):
            first = PEERS[slot % len(PEERS)]
            final = PEERS[(slot - 1) % len(PEERS)]
            op = data["peers"][first]["periods"][0]["operations"][slot]
            last = data["peers"][final]["periods"][0]["operations"][slot]
            self.assertEqual((op["position"], op["offset_ns"]), (1, 0))
            self.assertEqual(op["slip_ns"], (slot - 20) * 50_000)
            self.assertEqual((last["position"], last["offset_ns"]), (5, 40_000))
        peer = data["peers"][PEERS[0]]["variation"]
        self.assertEqual(sum(g["attempts"] for g in peer["rotation"]), 27)
        self.assertEqual(sum(g["verified"] for g in peer["rotation"]), 26)
        self.assertEqual(sum(g["abandoned"] for g in peer["rotation"]), 1)

    def test_variation_rejects_changed_dispatch(self):
        data = self.read()
        data["peers"][PEERS[0]]["periods"][0]["operations"][0]["start_ns"] += 25_000
        with self.assertRaisesRegex(ValueError, "dispatch"):
            variation.include(data)

    def test_variation_counter_steps_and_signed_changes(self):
        data = self.read()
        variation.include(data)
        peer = data["peers"][PEERS[0]]
        other = deepcopy(peer["periods"][0])
        other["number"] = 2
        other["before"]["cpu_seconds"] = 1
        other["after"].update(cpu_seconds=1.015625, private=1000, rss=1124)
        peer["periods"].append(other)
        result = variation.peer_summary(peer, 60_000_000_000)
        self.assertEqual(result["flat_windows"], 1)
        self.assertEqual(result["smallest_increase_seconds"], 0.015625)
        self.assertEqual((result["private_change"], result["rss_change"]), (-24, 100))
        self.assertEqual(result["reads_per_second"], 52/60)
        self.assertEqual(result["steady"]["pairs"], 38)

    def test_variation_verify_all_files_without_writes(self):
        data = self.read()
        variation.include(data)
        folder = self.base / "rotation"
        report.export(data, folder)
        self.assertEqual(len(list(folder.iterdir())), 7)
        report.export(data, folder, verify=True)
        html = (folder / "index.html").read_text(encoding="utf8")
        self.assertIn("Rehearsal only", html)
        self.assertEqual(html.count("<section data-phase="), 5)
        csv_path = folder / "rotation.csv"
        csv_path.write_text("changed")
        with self.assertRaisesRegex(ValueError, "rotation.csv"):
            report.export(data, folder, verify=True)
        self.assertEqual(csv_path.read_text(), "changed")
        (folder / "windows.csv").unlink()
        with self.assertRaisesRegex(ValueError, "inventory"):
            report.export(data, folder, verify=True)

    def test_variation_control_error_preserves_download_span(self):
        self.epoch[PEERS[0]]["reads"][26].update(error="failed", datagrams=[])
        data = self.read()
        variation.include(data)
        sample = data["peers"][PEERS[0]]["variation"]["windows"][0]
        self.assertEqual((sample["span_status"], sample["control"]), ("Measured", "error"))
        self.assertIsNotNone(sample["recovery_ns"])

    def test_variation_keeps_short_gap_separate_from_success(self):
        data = self.read()
        peer = data["peers"][PEERS[0]]
        download = peer["periods"][0]["operations"][25]
        download["gap_ns"] = 5_000_000_000
        variation.include(data)
        obs = peer["variation"]
        self.assertEqual((obs["recoveries"], obs["short_gaps"]), (1, 1))
        self.assertTrue(obs["windows"][0]["short_gap"])
        self.assertEqual(obs["recovery_p95_ns"], 5_000_000_000 + download["ns"])
        self.assertIsNone(peer["verdict"])
        self.assertIn(b"Short gaps in sampled periods", report.markdown(data))

    def test_variation_child_image_is_counter_source(self):
        workers = deepcopy(WORKERS)
        workers["aiocoap"].update(pid=901, image="b"*64)
        self.epoch["aiocoap"]["owner"]["pid"] = 901
        self.save("workers.json", workers)
        data = self.read()
        self.assertEqual(data["peers"]["aiocoap"]["child_image"], "b"*64)
        for render in (report.html, report.markdown):
            content = render(data)
            self.assertIn(b"b"*64, content)
            self.assertIn(IMAGES["aiocoap"].encode(), content)
            self.assertNotIn(b'"pid"', content)
        variation.include(data)
        self.assertIn(b"Sampled UDP child", report.html(data))

    def test_rehearsal_and_private_fields(self):
        op = self.epoch[PEERS[0]]["reads"][1]
        op["error"] = "private-error"
        op["datagrams"] = []
        data = self.read()
        self.assertEqual(data["reason"], "Rehearsal only")
        self.assertTrue(all(p["verdict"] is None for p in data["peers"].values()))
        folder = self.base / "result"
        report.export(data, folder)
        with self.assertRaises(FileExistsError):
            report.export(data, folder)
        for p in folder.iterdir():
            text = p.read_text(encoding="utf8")
            for secret in ("private-log", "private-error", '"pid"', "peer_port", "local_port",
                           "reference-to-server", "420100010001", "PASS"):
                self.assertNotIn(secret, text)
        self.assertEqual(json.loads((folder / "record.json").read_bytes()), data)
        self.assertIn("No verdict", (folder / "summary.md").read_text(encoding="utf8"))
        page = (folder / "index.html").read_text(encoding="utf8")
        self.assertEqual(page.count('<details data-key="'), 5)
        self.assertIn("Rehearsal only", page)
        self.assertIn("End private (B)", page)

    def test_phase_counts_and_recovery(self):
        data = self.read()
        records = list(csv.DictReader(io.StringIO(report.csv_bytes(report.operations_csv(data)).decode())))
        self.assertEqual(len(records), 135)
        self.assertEqual(len(list(report.samples_csv(data))), 11)
        self.assertEqual([r["outcome"] for r in records[24:27]], ["abandoned", "verified", "verified"])
        self.assertGreaterEqual(int(records[25]["gap_ns"]), 6_000_000_000)
        self.assertEqual(records[26]["gap_ns"], "")
        for peer in data["peers"].values():
            self.assertEqual(peer["datagrams"], 204)
            self.assertEqual(sum(g["completed"] for g in peer["latency"].values()), 26)
            self.assertEqual(sum(g["planned"] for g in peer["latency"].values()), 1560)

    def test_missing_is_never_zero(self):
        self.epoch[PEERS[0]]["reads"][25].update(error="diagnostic", datagrams=[])
        peer = self.read()["peers"][PEERS[0]]
        readings = peer["latency"]["recovery download"]
        self.assertEqual((readings["completed"], readings["attempted"]), (0, 1))
        self.assertIsNone(readings["p95_ns"])
        self.assertIsNone(next(report.trends(peer))[2])
        missing = report.plot("Recovery", [None], 0, "ms")
        self.assertNotIn("<circle", missing)
        self.assertIn("No verified samples", missing)
        self.assertEqual(report.percentile(list(range(20)), 95), 18)
        self.assertEqual(report.ms(100_000_001), "100.000001")

    def test_reviewed_source_and_capture(self):
        with self.assertRaisesRegex(ValueError, "revision"):
            self.read("b"*40)
        self.plan["drivers"]["wire.py"] = "b"*64
        with self.assertRaisesRegex(ValueError, "different acquisition driver"):
            self.read()
        with self.assertRaisesRegex(ValueError, "capture digest"):
            report.record(self.root, self.common, "c"*64, "2"*40)

    def test_second_read_rejects_changed_samples(self):
        self.read()
        pin = audit.fingerprint(self.root)
        first = audit.archive(self.root)
        edited = dict(first, **{"00.json.gz": b"changed"})
        with patch.object(audit, "preflight", return_value=self.inputs), \
                patch.object(audit, "archive", side_effect=[first, edited]):
            with self.assertRaisesRegex(ValueError, "changed during replay"):
                report.record(self.root, self.common, pin, self.plan["source"])

    def test_version_is_only_a_version(self):
        self.plan["versions"][PEERS[0]] = "1.0.0</script>"
        with self.assertRaisesRegex(ValueError, "version"):
            self.read()

    def test_nonpassing_results_keep_their_own_column(self):
        data = self.read()
        sample = data["peers"][PEERS[0]]["periods"][0]
        totals = dict(verified=26, blocks=5, failures=0, recovered=2, abandoned=1, slow=0,
                      short_gaps=0, late=0)
        report.check_totals(sample["operations"], totals)
        with self.assertRaisesRegex(ValueError, "disagree"):
            report.check_totals(sample["operations"], dict(totals, verified=27))
        # Rendering fixture only. Full acquisition and budget checks live in soak_audit.
        for key in PEERS:
            data["peers"][key]["verdict"] = dict(
                deepcopy(totals), status="PASS", first_p95_ns=101, last_p95_ns=100,
                drift_ns=-1, block_p95_ns=1000, private_at_first_end=0,
                peak_private_growth=0, peak_rss=2048, cpu_seconds=0)
        data["peers"][PEERS[1]]["verdict"].update(status="FAIL", failures=1, verified=25)
        data["peers"][PEERS[3]]["verdict"].update(status="PARTIAL", diagnostic_review=True)
        self.assertEqual(list(report.table(data))[2][1:], ["PASS", "FAIL", "PASS", "PARTIAL", "PASS"])
        self.assertIn(b"PASS | FAIL | PASS | PARTIAL | PASS", report.markdown(data))
        self.assertIn(b'data-status="FAIL"', report.html(data))
