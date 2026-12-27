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
