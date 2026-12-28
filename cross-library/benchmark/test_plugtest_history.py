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


def with_profiles(attempt=2, *, omit=(), fail=(), missing=None, version=20, copy_attempt=None):
    from test_observe_stock_blocks import fixtures

    raw, _, *pins = sample(attempt, version, missing=missing, suite="2" * 40)
    files = fixtures()
    out = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(raw)) as source, zipfile.ZipFile(out, "w") as target:
        for name in source.namelist():
            content = source.read(name)
            if name == census.PREFIX + "OBS.json":
                obs = json.loads(content)
                for item in obs["rows"]:
                    if (item["id"], "scheduled") in fail and item["server"] == "coap-rs":
                        item["status"] = "FAIL"
                content = json.dumps(obs)
            target.writestr(name, content)
        del files["OBS"]
        for key, receipt in files.items():
            if key in omit:
                continue
            receipt["acquisition"].update(suite=pins[0], attempt=str(copy_attempt or attempt))
            if key in fail:
                receipt["case"]["status"] = "FAIL"
                row = receipt["rows"][0]
                row["start"].update(passed=False, matching_formats=0)
                row["counts"].update(run_error=True)
            target.writestr(history.blocks.DIRECTORY + "-".join(key) + ".json", json.dumps(receipt))
    raw = out.getvalue()
    return raw, census.digest(raw), *pins


def add_tokens(archive, *, omit=(), failure=None, copied=None, bind=None, no_packets=None):
    from test_token_server_replay import sample as token_sample, replay

    raw, _, suite, library, acquisition, version = archive
    report = token_sample()[replay.CONTROLS]
    report["schema"] = f"plugtest-census/{version}"
    run, attempt = acquisition.split(".")
    report["acquisition"] = dict(suite=suite, library=library, run=run, attempt=bind or attempt)
    for i, trial in enumerate(report["rows"]):
        for packet in trial["frames"]:
            packet[2] = int(copied or attempt)
        if i == failure:
            trial["status"] = "FAIL"
        if i == no_packets:
            trial["frames"] = None
    report["rows"] = [r for i, r in enumerate(report["rows"]) if i not in omit]
    buf = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(raw)) as src, zipfile.ZipFile(buf, "w") as out:
        for name in src.namelist():
            out.writestr(name, src.read(name))
        out.writestr(replay.CONTROLS, json.dumps(report))
    result = buf.getvalue()
    return result, census.digest(result), suite, library, acquisition, version


class TokenHistory(unittest.TestCase):
    def test_missing_controls_distinct_from_earlier_roster(self):
        data = history.compare([sample(1, 12), sample(2, 14, suite="3"*40), sample(3, 16, suite="4"*40)])
        self.assertNotIn("token_receipt", data["runs"][0])
        self.assertEqual(history.exit_status(data), 1)
        checks = [c["token"] for _, _, c in history.token.entries(data)]
        self.assertEqual(len(checks), 8)
        self.assertEqual([t["label"] for t in checks].count("No export or missing"), 4)
        self.assertEqual([t["label"] for t in checks].count("Missing evidence"), 4)
        self.assertTrue(all(t["status"] == "MISSING" and "token_bytes" not in t for t in checks))
        self.assertNotIn("token-controls.csv", history.page(history.compare([sample(1), sample(2)])))

    def test_no_replacement_for_missed_schedule(self):
        data = history.compare([add_tokens(sample(1, 16)), add_tokens(sample(2, 16, missing="CORE"))])
        self.assertEqual(len(data["rows"]), 177)
        self.assertEqual(data["runs"][1]["counts"]["MISSING"], 72)
        for run, row, cell in history.token.entries(data):
            self.assertEqual(cell["status"], "PASS" if run["column"] == "A" else "MISSING")
            self.assertEqual((row["client"], cell["token"]["client"]), ("coaptic", "coap-rs"))
            self.assertEqual(cell["token"]["label"], "Verified exchange")
        self.assertEqual(history.exit_status(data), 1)

    def test_original_and_copy_both_ambiguous(self):
        data = history.compare([add_tokens(sample(1, 14)), add_tokens(sample(2, 14), copied=1, failure=1)])
        self.assertEqual(history.exit_status(data), 1)
        self.assertEqual(data["changed"], 0)
        for run, _, cell in history.token.entries(data):
            trial = cell["token"]
            self.assertEqual(cell["status"], "PASS")
            self.assertIn("repeated", history.token.labels(cell))
            self.assertEqual(trial["repeats"], [("B" if run["column"] == "A" else "A") + " / " + trial["server"]])
            self.assertEqual(trial["label"], "Control failed" if trial["status"] == "FAIL" else "Repeated bytes")

    def test_incomplete_control_visible_across_exports(self):
        data = history.compare([add_tokens(sample(1, 16)), add_tokens(sample(2, 16), omit=[0], failure=2, no_packets=2)])
        self.assertEqual(history.exit_status(data), 1)
        self.assertEqual(data["changed"], 0)
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / "report"
            history.write(data, target)
            stored = json.loads((target / "record.json").read_bytes())
            self.assertEqual(stored, data)
            export = (target / "token-controls.csv").read_bytes()
            self.assertEqual(export, history.token.export(stored).encode())
        items = list(csv.DictReader(io.StringIO(export.decode())))
        self.assertEqual(len(items), 8)
        positions = list(csv.DictReader(io.StringIO(history.export_csv(data))))
        eligible = [r for r in positions if r["token_controls_file"]]
        self.assertEqual([r["token_control"] for r in eligible], [r["assessment"] for r in items])
        self.assertTrue(all(not r["control_grade"] and r["token_controls_file"] == "token-controls.csv"
                            for r in eligible))
        self.assertEqual(len(eligible), 8)
        self.assertEqual(sum(t["observed_bytes"] == "0" for t in items), 3)
        self.assertEqual(sum(t["observed_bytes"] == "" for t in items), 2)
        for text in (history.markdown(stored), history.page(stored)):
            for term in ("Missing evidence", "Control failed", "token-controls.csv", "Observed unknown",
                         "Observed 0", "coap-rs client", "Self-pair", items[0]["request_sha256"]):
                self.assertIn(term, text)
        self.assertIn("row.dataset.token", history.page(data))

    def test_wrong_acquisition_and_generation(self):
        for bad in (add_tokens(sample(2, 16), bind="3"), add_tokens(sample(2, 12, suite="3"*40)),
                    add_tokens(sample(2, 16), no_packets=1)):
            with self.assertRaises(ValueError):
                history.compare([add_tokens(sample(1, 16)), bad])


class Prerequisites(unittest.TestCase):
    def test_missing_receipts_keep_directional_prerequisites_without_skip_credit(self):
        data = history.compare([sample(1, 18), with_profiles(missing="DTLS")])
        self.assertEqual(data["runs"][1]["counts"]["MISSING"], 21)
        self.assertEqual(data["runs"][1]["counts"]["SKIP"], 1)
        for i, n in enumerate((18, 16)):
            gaps = [(r["id"], r["server"], history.gap_for(r, r["results"][i])["kind"])
                    for r in data["rows"] if history.gap_for(r, r["results"][i])]
            self.assertEqual(len(gaps), n)
            self.assertEqual(sum(g == "alert" for _, _, g in gaps), 3)
            self.assertEqual(sum(g == "rpk" for _, _, g in gaps), 12)
            self.assertEqual([(td, s) for td, s, g in gaps if g == "non"], [("TD_COAP_OBS_02", "coap-rs")])
            self.assertEqual(sum(g == "earlier" for _, _, g in gaps), 2 if i == 0 else 0)
        for view in (history.page(data), history.markdown(data)):
            self.assertIn("Unavailable positions 16", view)
            self.assertIn("Unavailable positions 18", view)
            self.assertIn("122 and 123", view)
            self.assertIn("19 and 20", view)
            self.assertIn("bad_record_mac", view)
            self.assertIn("repeated NON", view)
            self.assertIn("webrtc-dtls", view)
            self.assertIn("overlap the census totals", view)
            self.assertIn("reference checkout", view)
            self.assertIn("also permits CON registration", view)
        self.assertIn('data-gap="earlier -"', history.page(data))
        self.assertIn('data-gap="rpk rpk"', history.page(data))

    def test_only_unavailable_cells_have_next_checks(self):
        for version in history.VERSIONS:
            data = history.compare([sample(1, int(version)), with_profiles()])
            rows = list(csv.DictReader(io.StringIO(history.export_csv(data))))
            for r in rows:
                missing = r["fixture"] == "Unavailable"
                for k in ("unavailable_reason", "reference_prerequisite", "reference_next_check"):
                    self.assertEqual(bool(r[k]), missing)
                if r["id"].startswith("TD_COAP_DTLS_"):
                    self.assertIn("webrtc-dtls", r["limitation"])
                    if r["id"].endswith(("01", "03", "04", "07")):
                        self.assertIn("/secure", r["limitation"])
                        self.assertIn("/test", r["limitation"])
                if r["unavailable_reason"] == "Raw public keys":
                    self.assertIn("iana.org", r["references"])
                    self.assertIn("rfc7250.html#section-7", r["references"])
                    if r["id"].endswith("05"):
                        self.assertIn("untrusted server", r["reference_next_check"])
                    if r["id"].endswith("06"):
                        self.assertIn("untrusted client", r["reference_next_check"])

    def test_reviewed_test_description_conflicts_still_apply(self):
        source = census.CATALOG.parents[3] / "tests/plugtest/td-coap4"
        dtls = (source / "dtls.yml").read_text(encoding="utf8")
        self.assertIn("122 for the client_certificate_type and 123 for the server_certificate_type", dtls)
        self.assertEqual(dtls.count("GET request to Server for /test resource"), 4)
        self.assertIn("/secure with a non-empty representation", dtls)
        self.assertEqual(dtls.count("Alert message (decrypt_error)"), 1)
        self.assertEqual(dtls.count("Alert message (certificate_unknown)"), 2)
        block = (source / "block.yml").read_text(encoding="utf8")
        obs = block.split("TD_COAP_OBS_02:", 1)[1].split("TD_COAP_OBS_04:", 1)[0]
        self.assertIn("/obs-non", obs)
        self.assertIn("could as well be a confirmable request", obs)
        self.assertEqual(obs.count("Type = 1 (NON)"), 2)


class StockHistory(unittest.TestCase):
    def test_independent_profile_grades_and_scheduled_changes(self):
        control = ("TD_COAP_OBS_14", "explicit")
        first = with_profiles(1)
        data = history.compare([first, with_profiles(fail=[control])])
        self.assertEqual(data["changed"], 0)
        self.assertEqual(history.exit_status(data), 1)
        self.assertEqual(history.exit_status(history.compare([first, with_profiles()])), 1)
        self.assertEqual(history.exit_status(history.compare([add_tokens(first), add_tokens(with_profiles())])), 0)
        for row in data["rows"]:
            cell = row["results"][1]
            if row["id"] == control[0] and row["server"] == "coap-rs":
                self.assertEqual(cell["status"], "PASS")
                self.assertIn("failed-control", history.profile_filter(cell))
                self.assertEqual(cell["blocks"]["explicit"]["grade"], "FAIL")
            elif row["server"] != "coap-rs" or row["id"] != "TD_COAP_OBS_13":
                self.assertNotIn("blocks", cell)
        mixed = history.compare([first, with_profiles(fail=[(control[0], "scheduled")])])
        self.assertEqual(mixed["changed"], 1)
        self.assertIn("Scheduled · implicit · FAIL", history.page(mixed))
        self.assertIn("Control · 1,024 B · PASS", history.markdown(mixed))

    def test_missing_profiles_and_census_never_cover_each_other(self):
        old = sample(1, 18)
        new = with_profiles(omit=[("TD_COAP_OBS_14", "scheduled"), ("TD_COAP_OBS_13", "explicit")])
        data = history.compare([old, new])
        self.assertEqual(history.exit_status(data), 1)
        self.assertNotIn("block_receipts", data["runs"][0])
        self.assertEqual(data["runs"][1]["block_receipts"],
                         dict(scheduled_missing=1, scheduled_failures=0, control_missing=1, control_failures=0, cases=2))
        self.assertIn("Scheduled MISSING · Control PASS", history.page(data))
        self.assertIn("Scheduled PASS · Control MISSING", history.markdown(data))
        starts = list(csv.DictReader(io.StringIO(history.block_csv(data))))
        self.assertEqual(len(starts), 6)
        self.assertEqual({r["column"] for r in starts}, {"B"})
        self.assertEqual(sum(r["start_grade"] == "MISSING" for r in starts), 3)
        for r in starts:
            self.assertEqual(r["census"], "PASS" if r["profile"] == "scheduled" else "")
            if r["start_grade"] == "MISSING":
                self.assertEqual((r["receipt_sha256"], r["callback_bytes"]), ("", ""))
        data = history.compare([old, with_profiles(missing="OBS")])
        self.assertEqual(data["runs"][1]["counts"]["MISSING"], 39)
        self.assertEqual(history.exit_status(data), 1)
        for row in data["rows"]:
            cell = row["results"][1]
            if "blocks" in cell:
                self.assertEqual((cell["status"], cell["blocks"]["scheduled"]["grade"]), ("MISSING", "PASS"))

        key = ("TD_COAP_OBS_14", "scheduled")
        data = history.compare([old, with_profiles(missing="OBS", fail=[key])])
        page = history.page(data)
        self.assertIn("No census receipt", page)
        self.assertIn("Census MISSING · Scheduled FAIL · Control PASS", page)
        self.assertIn("stock,failed-scheduled", page)
        self.assertIn("Scheduled receipts received 2 · Missing 0 · Failed 1", history.markdown(data))

    def test_controls_visible_even_when_the_census_passes(self):
        controls = [(td, "explicit") for td in history.blocks.STARTS]
        data = history.compare([with_profiles(1, omit=controls), with_profiles(10, fail=controls)])
        self.assertEqual(history.exit_status(data), 1)
        page = history.page(data)
        for text in (page, history.markdown(data)):
            self.assertIn("Controls received 0 · Missing 2 · Failed 0", text)
            self.assertIn("Controls received 2 · Missing 0 · Failed 2", text)
            self.assertIn("3 used another token", text)
            self.assertNotIn("3 distinct", text)
        self.assertIn("Census verdict", page)
        self.assertIn("Show census or eligibility changes", page)
        self.assertIn("0 of 177 positions changed census verdict or fixture eligibility", history.markdown(data))
        for grade, tone in (("FAIL", "error"), ("MISSING", "gap")):
            label = f"Census PASS · Scheduled PASS · Control {grade}"
            self.assertEqual(history.markdown(data).count(label), 2)
            self.assertEqual(page.count(label + "</summary>"), 2)
            for part in page.split(label + "</summary>")[:-1]:
                self.assertIn(f'class="{tone}"', part.rsplit("<summary", 1)[1])
        positions = list(csv.DictReader(io.StringIO(history.export_csv(data))))
        by_case = {(r["id"], r["column"]): r for r in positions if r["scheduled_grade"]}
        self.assertEqual(len(by_case), 4)
        for row in csv.DictReader(io.StringIO(history.block_csv(data))):
            match = by_case[row["id"], row["column"]]
            profile = "scheduled" if row["profile"] == "scheduled" else "control"
            self.assertEqual(match[profile + "_grade"], row["profile_grade"])
            self.assertEqual(match[profile + "_sha256"], row["receipt_sha256"])
            for name in ("run", "attempt", "receipt_version", "group_sha256", "archive_sha256"):
                self.assertEqual(match[name], row[name])
            self.assertEqual(row["attempt"], "10" if row["column"] == "B" else "1")
            self.assertIn(history.blocks.OTHER, row)

    def test_refuse_unbound_or_anachronistic_profiles(self):
        for wrong in (with_profiles(copy_attempt=1), with_profiles(version=18)):
            with self.assertRaises(ValueError):
                history.compare([sample(1, 16), wrong])

    def test_profile_rows_round_trip_across_all_views(self):
        first = with_profiles(1, fail=[("TD_COAP_OBS_14", "scheduled")])
        data = history.compare([first, with_profiles()])
        with tempfile.TemporaryDirectory() as temp:
            dest = Path(temp) / "comparison"
            history.write(data, dest)
            record = json.loads((dest / "record.json").read_bytes())
            self.assertEqual(record, data)
            for name, export in [("positions.csv", history.export_csv), ("observe-starts.csv", history.block_csv),
                                 ("summary.md", history.markdown), ("index.html", history.page)]:
                self.assertEqual((dest / name).read_bytes(), export(record).encode())
        values = list(csv.DictReader(io.StringIO(history.block_csv(data))))
        self.assertEqual(len(values), 12)
        self.assertEqual(sum(r["start_grade"] == "FAIL" for r in values), 1)
        self.assertEqual(sum(r["profile_grade"] == "FAIL" for r in values), 2)
        for text in (history.markdown(data), history.page(data)):
            self.assertIn("Expected bytes 2000 / 64 / 2000", text)
            self.assertIn("Matching formats 0/3", text)
            self.assertIn("observe-starts.csv", text)
            for row in values:
                self.assertIn(row["receipt_sha256"], text)
        old = history.compare([sample(1), sample(2)])
        self.assertNotIn("observe-starts.csv", history.page(old))


class ComparisonAudit(unittest.TestCase):
    def test_recurring_failure_in_every_directional_export(self):
        data = history.compare([sample(i, status="FAIL") for i in range(1, 4)])
        self.assertEqual(data["changed"], 0)
        self.assertEqual(history.exit_status(data), 1)
        self.assertEqual([history.recurring(r) for r in data["rows"]].count("FAIL"), 1)
        for view in [history.page(data), history.markdown(data)]:
            self.assertIn("same census problem in every column", view)
            self.assertIn("FAIL · 1 · CORE_01", view)
        self.assertEqual(history.page(data).count('data-repeat="1"'), 1)
        table = csv.DictReader(io.StringIO(history.export_csv(data)))
        self.assertEqual([r["column"] for r in table if r["same_required_problem"] == "FAIL"], ["A", "B", "C"])

    def test_mixed_results_and_changed_eligibility_are_not_recurring(self):
        for middle in ("PASS", "EMPTY_CAPTURE", "MISSING"):
            row = dict(results=[dict(status=s, fixture="Required") for s in ("FAIL", middle, "FAIL")])
            self.assertEqual(history.recurring(row), "")
        for status in ("FAIL", "MISSING", "UNEXPECTED_SKIP", "WRONG_TOKEN_LENGTH", "EMPTY_CAPTURE"):
            row = dict(results=[dict(status=status, fixture="Required") for _ in range(2)])
            self.assertEqual(history.recurring(row), status)
            row["results"][0]["fixture"] = "Unavailable"
            self.assertEqual(history.recurring(row), "")

    def test_missing_and_skipped_fixtures_are_distinct(self):
        data = history.compare([sample(i, missing="DTLS") for i in (1, 2)])
        missing = [row for row in data["rows"] if history.recurring(row) == "MISSING"]
        self.assertTrue(missing)
        self.assertTrue(all("prerequisite" not in row for row in missing))
        self.assertTrue(any("prerequisite" in row for row in data["rows"]))
        self.assertIn("evidence gap", history.standing(data)[0])

    def test_separate_bad_control_does_not_change_the_census(self):
        data = history.compare([add_tokens(sample(i, 16), failure=1) for i in (1, 2)])
        self.assertEqual(history.exit_status(data), 1)
        self.assertFalse(any(history.recurring(r) for r in data["rows"]))

    def test_check_every_file_without_repairing_it(self):
        data = history.compare([add_tokens(with_profiles(i)) for i in (1, 2)])
        with tempfile.TemporaryDirectory() as temp:
            dest = Path(temp) / "history"
            history.write(data, dest)
            saved = json.loads((dest / "record.json").read_bytes())
            history.write(saved, dest, verify=True)
            self.assertEqual(len(list(dest.iterdir())), 6)
            for file in dest.iterdir():
                original = file.read_bytes()
                changed = bytes([original[0] ^ 1]) + original[1:]
                file.write_bytes(changed)
                with self.subTest(file=file.name), self.assertRaisesRegex(ValueError, "comparison file"):
                    history.write(data, dest, verify=True)
                self.assertEqual(file.read_bytes(), changed)
                file.write_bytes(original)
            (dest / "extra").write_bytes(b"stale")
            with self.assertRaisesRegex(ValueError, "inventory"):
                history.write(data, dest, verify=True)

    def test_another_replay_cannot_supply_a_missing_file(self):
        data = history.compare([sample(1), sample(2)])
        other = history.compare([sample(2), sample(1)])
        with tempfile.TemporaryDirectory() as temp:
            dest = Path(temp) / "history"
            history.write(data, dest)
            with self.assertRaisesRegex(ValueError, "comparison file"):
                history.write(other, dest, verify=True)
            file = dest / "positions.csv"
            file.unlink()
            with self.assertRaisesRegex(ValueError, "inventory"):
                history.write(data, dest, verify=True)
            self.assertFalse(file.exists())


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
        self.assertIn("0 had differing census verdicts", history.highlights(data)[0])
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
