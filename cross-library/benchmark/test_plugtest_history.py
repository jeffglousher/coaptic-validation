"""Exercise the archive boundary and every exported representation."""
import csv
import io
import json
from pathlib import Path
import tempfile
import unittest
import zipfile

import plugtest_census as census
import plugtest_history as history
from test_plugtest_census import LIBRARY, SUITE, hosted


def sample(attempt, version=8, status="PASS", missing=None, suite=SUITE, library=LIBRARY, unexpected=False):
    reports = hosted()
    for group, report in reports.items():
        report["schema"] = f"plugtest-census/{version}"
        report["acquisition"].update(attempt=str(attempt), suite=suite, library=library)
        for row in report["rows"]:
            if census.skip_allowed(row["id"], row["server"], generation=version - 1):
                row["status"] = "SKIP"
    reports["CORE"]["rows"][0]["status"] = status
    if unexpected:
        next(r for r in reports["DTLS"]["rows"] if r["id"] == "TD_COAP_DTLS_02")["status"] = "UNEXPECTED_SKIP"
    if missing:
        del reports[missing]
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("validation-source.json", json.dumps(dict(
            suite_source=suite, suite_dirty=True, library_revision=library, source=library, dirty=False)))
        for name, report in reports.items():
            z.writestr(census.PREFIX + name + ".json", json.dumps(report))
    raw = buf.getvalue()
    return raw, census.digest(raw), suite, library, f"123.{attempt}", str(version)


class History(unittest.TestCase):
    def test_every_transition_survives_recovery(self):
        data = history.compare([sample(1), sample(2, status="FAIL"), sample(3)])
        self.assertEqual(data["changed"], 1)
        self.assertIn("PASS (required) → FAIL (required) → PASS (required)", history.markdown(data))
        self.assertEqual(len(data["rows"]), 177)
        self.assertEqual([r["status"] for r in data["rows"][0]["results"]], ["PASS", "FAIL", "PASS"])
        self.assertTrue(data["rows"][0]["changed"])

    def test_client_off_changes_only_the_stock_server_requirement(self):
        data = history.compare([sample(1, 16, suite="1" * 40), sample(2, 18, suite="2" * 40)])
        changed = [r for r in data["rows"] if r["changed"]]
        self.assertEqual([(r["id"], r["client"], r["server"]) for r in changed],
                         [("TD_COAP_OBS_05", "coaptic", "coap-rs")])
        self.assertEqual([r["counts"]["SKIP"] for r in data["runs"]], [19, 18])

    def test_stock_block_changes_only_the_two_server_positions(self):
        data = history.compare([sample(1, 18), sample(2, 20, suite="2" * 40)])
        self.assertEqual([(r["id"], r["client"], r["server"]) for r in data["rows"] if r["changed"]],
                         [("TD_COAP_OBS_13", "coaptic", "coap-rs"), ("TD_COAP_OBS_14", "coaptic", "coap-rs")])
        self.assertEqual([r["counts"]["SKIP"] for r in data["runs"]], [18, 16])

    def test_availability_is_a_separate_dimension(self):
        data = history.compare([sample(i, v, suite=str(i) * 40)
                                for i, v in enumerate((2, 4, 6, 8, 10, 12, 14, 16), 1)])
        self.assertIn("0 had differing receipt statuses", history.highlights(data)[0])
        self.assertEqual([r["counts"]["SKIP"] for r in data["runs"]], [27, 26, 25, 24, 23, 22, 21, 19])
        changed = [row for row in data["rows"] if row["changed"]]
        self.assertEqual({row["id"] for row in changed},
                         {"TD_COAP_DTLS_03", "TD_COAP_OBS_04", "TD_COAP_OBS_06", "TD_COAP_OBS_07", "TD_COAP_OBS_08", "TD_COAP_OBS_09", "TD_COAP_OBS_11", "TD_COAP_OBS_12"})
        for row in changed:
            self.assertEqual(row["results"][0], dict(status="SKIP", fixture="Unavailable"))
            self.assertEqual(row["results"][-1], dict(status="PASS", fixture="Required"))
            self.assertEqual((row["client"], row["server"]), ("coaptic", "coap-rs"))

    def test_missing_group_stays_visible(self):
        data = history.compare([sample(1), sample(2, missing="OBS")])
        self.assertEqual(data["changed"], 39)
        self.assertEqual(data["runs"][1]["counts"]["MISSING"], 39)
        self.assertIsNone(data["runs"][1]["groups"]["OBS"])
        self.assertIn("No group file", history.page(data))
        conflict = history.compare([sample(1), sample(2, unexpected=True)])
        self.assertIn("unexpected skip", history.page(conflict))
        self.assertNotIn("did not run a required direction", history.page(conflict))

    def test_untrusted_identities_are_refused(self):
        first = sample(1)
        second = sample(2)
        for bad in (first, sample(1, status="FAIL"), sample(2, library="4" * 40), sample(2, 6),
                    (*second[:4], None, "8"), (*first[:4], "123.2", "8"),
                    (*second[:5], "7"), (second[0], "0" * 64, *second[2:])):
            with self.assertRaises(ValueError):
                history.compare([first, bad])
        with self.assertRaisesRegex(ValueError, "Coaptic source differs"):
            history.compare([first, sample(2, library="4" * 40)])
        with self.assertRaisesRegex(ValueError, "conflicting fixture"):
            history.compare([first, sample(2, 6)])
        for inputs in ([], [first], [sample(i) for i in range(1, 10)]):
            with self.assertRaises(ValueError):
                history.compare(inputs)

    def test_outputs_match_position_for_position_and_refuse_overwrite(self):
        data = history.compare([sample(1), sample(2, status="EMPTY_CAPTURE")])
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / "history"
            history.write(data, target)
            with self.assertRaises(FileExistsError):
                history.write(data, target)
            def read(name):
                return (target / name).read_text(encoding="utf8")

            self.assertEqual(json.loads(read("record.json")), data)
            rows = list(csv.DictReader(io.StringIO(read("positions.csv"))))
            self.assertEqual(len(rows), 354)
            md = read("summary.md")
            html = read("index.html")
            self.assertEqual(html.count('<th scope="row">'), 177)
            for i, row in enumerate(data["rows"]):
                cells = rows[2*i:2*i+2]
                for j, obs in enumerate(cells):
                    self.assertEqual((obs["column"], obs["id"], obs["client"], obs["server"]),
                                     ("AB"[j], row["id"], row["client"], row["server"]))
                    self.assertEqual(obs["status"], row["results"][j]["status"])
                    self.assertEqual(obs["fixture"], row["results"][j]["fixture"])
                self.assertIn(f"| {row['id']} | {row['client']} → {row['server']} |", md)
            self.assertIn("EMPTY_CAPTURE", html)
            self.assertIn("EMPTY_CAPTURE", md)
            for text in (html, md, read("positions.csv")):
                self.assertIn(history.TOKEN_NOTE, text)
                self.assertIn("/actions/runs/123/attempts/2", text)
            self.assertIn(history.DIRTY_NOTE, md)
