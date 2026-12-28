import io
import json
import re
import unittest
import zipfile
from unittest.mock import patch

import plugtest_census as census


SUITE = "1" * 40
LIBRARY = "2" * 40


def archive(reports):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("validation-source.json", json.dumps(dict(
            suite_source=SUITE, suite_dirty=True, library_revision=LIBRARY, source=LIBRARY, dirty=False)))
        for group, receipt in reports.items():
            z.writestr(census.PREFIX + group + ".json", json.dumps(receipt))
    return buf.getvalue()


def run(reports, acquisition=None, *, legacy_dtls=False, pre_update=False, pre_cancel=False, pre_reset=False, pre_loss=False, pre_refresh=False, pre_terminal=False, pre_off=False, pre_blocks=False):
    raw = archive(reports)
    return census.audit(raw, census.digest(raw), SUITE, LIBRARY, acquisition=acquisition,
                        legacy_dtls=legacy_dtls, pre_update=pre_update, pre_cancel=pre_cancel, pre_reset=pre_reset,
                        pre_loss=pre_loss, pre_refresh=pre_refresh, pre_terminal=pre_terminal, pre_off=pre_off, pre_blocks=pre_blocks)


def reports():
    return {group: dict(schema="plugtest-census/19", group=group, rows=[
        dict(id=n, client=c, server=s, status="SKIP" if census.skip_allowed(n, s) else "PASS")
        for n, c, s in planned]) for group, planned in census.schedule().items()}


def hosted(*, before_blocks=False):
    data = reports()
    for report in data.values():
        report.update(schema="plugtest-census/20",
                      acquisition=dict(suite=SUITE, library=LIBRARY, run="123", attempt="2"))
    if before_blocks:
        for report in data.values():
            report["schema"] = "plugtest-census/18"
        for row in data["OBS"]["rows"]:
            if row["server"] == "coap-rs" and row["id"] in ("TD_COAP_OBS_13", "TD_COAP_OBS_14"):
                row["status"] = "SKIP"
    return data


class Census(unittest.TestCase):
    def test_hosted_groups_require_independent_source_run_and_attempt(self):
        data = hosted()
        result = run(data, "123.2")
        self.assertEqual(result["acquisition"], data["OBS"]["acquisition"])
        self.assertEqual(set(result["bound_groups"]), set(data))
        self.assertEqual(result["counts"], {"PASS": 161, "SKIP": 16})
        for wrong in ("123.1", "124.2"):
            with self.assertRaises(ValueError):
                run(data, wrong)
        for change in (dict(run="124"), dict(attempt="1"), dict(suite=LIBRARY),
                       dict(library=SUITE), dict(run=123), dict(attempt=True), dict(extra="x")):
            data = hosted()
            data["OBS"]["acquisition"].update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                run(data, "123.2")

    def test_missing_groups_never_inherit_the_expected_identity(self):
        data = hosted()
        del data["BLOCK"]
        data["LINK"]["rows"].pop()
        result = run(data, "123.2")
        self.assertEqual(set(result["bound_groups"]), set(data))
        self.assertIsNone(result["groups"]["BLOCK"])
        self.assertEqual(result["counts"]["MISSING"], 19)
        self.assertEqual(run({}, "123.2")["bound_groups"], [])

    def test_legacy_groups_cannot_substitute_for_hosted_receipts(self):
        for version in range(1, 19):
            identity = "123.2" if version % 2 == 0 else None
            data = hosted() if identity else reports()
            mode = ("legacy_dtls", "pre_update", "pre_cancel", "pre_reset", "pre_loss", "pre_refresh", "pre_terminal", "pre_off", "pre_blocks")[(version - 1) // 2]
            options = {mode: True}
            with self.assertRaises(ValueError):
                run(data, identity, **options)
            for report in data.values():
                report["schema"] = f"plugtest-census/{version}"
            for group, case, first in [("OBS", "13", 19), ("OBS", "14", 19), ("OBS", "05", 17), ("OBS", "07", 15), ("OBS", "08", 15), ("OBS", "04", 13), ("OBS", "11", 11), ("OBS", "06", 9), ("OBS", "12", 7), ("OBS", "09", 5), ("DTLS", "03", 3)]:
                if version >= first:
                    continue
                row = next(r for r in data[group]["rows"]
                           if r["id"] == f"TD_COAP_{group}_{case}" and r["server"] == "coap-rs")
                with self.assertRaisesRegex(ValueError, "unavailable fixture"):
                    run(data, identity, **options)
                row["status"] = "SKIP"
            historic = run(data, identity, **options)
            passes = 150 + (version - 1) // 2 + int(version >= 15)
            self.assertEqual(historic["counts"], {"PASS": passes, "SKIP": 177 - passes})
            self.assertEqual(historic["dtls03_servers"],
                             ["coaptic"] if version < 3 else ["coaptic", "coap-rs"])
            self.assertEqual(historic["stock_observe_update"], version >= 5)
            self.assertEqual(historic["stock_observe_cancel"], version >= 7)
            self.assertEqual(historic["stock_observe_reset"], version >= 9)
            self.assertEqual(historic["stock_observe_loss"], version >= 11)
            self.assertEqual(historic["stock_observe_refresh"], version >= 13)
            self.assertEqual(historic["stock_observe_terminal"], version >= 15)
            self.assertEqual(historic["stock_observe_off"], version >= 17)
            self.assertFalse(historic["stock_observe_blocks"])
            with self.assertRaises(ValueError):
                run(data, identity)
            with self.assertRaises(ValueError):
                run(data, identity, **{**options, "legacy_dtls": True, "pre_cancel": True})
            data["LINK"]["schema"] = f"plugtest-census/{version + 2}"
            with self.assertRaises(ValueError):
                run(data, identity, **options)
        self.assertTrue(run(reports())["stock_observe_cancel"])
        old = run(reports())
        self.assertTrue(old["stock_observe_reset"])
        self.assertTrue(old["stock_observe_loss"])
        self.assertTrue(old["stock_observe_refresh"])
        self.assertTrue(old["stock_observe_terminal"])
        self.assertTrue(old["stock_observe_off"])
        self.assertTrue(old["stock_observe_blocks"])
        self.assertTrue(old["stock_observe_update"])
        self.assertIsNone(old["acquisition"])
        self.assertEqual(old["bound_groups"], [])
        mixed = hosted()
        mixed["CORE"] = reports()["CORE"]
        for data, mode in [(mixed, "123.2"), (mixed, None), (hosted(), None), (reports(), "123.2")]:
            with self.assertRaises(ValueError):
                run(data, mode)
        for schema in ("plugtest-census/1", "plugtest-census/2", "plugtest-census/3", "other"):
            data = hosted()
            data["OBS"]["schema"] = schema
            with self.assertRaises(ValueError):
                run(data, "123.2")

    def test_noncanonical_run_or_attempt_is_rejected_even_without_receipts(self):
        for bad in (True, 123, "", "1", "1.", ".1", "0.2", "1.0", "01.2", "1.02", "-1.2",
                    "1.2.3", "1.2\n", "1.\u0662", "1" * 21 + ".2", "1." + "2" * 21):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                run({}, bad)

    def test_cli_requires_exactly_one_receipt_mode(self):
        for flags in ([], ["--unbound", "--acquisition", "123.2"]):
            args = ["census", "archive", "--sha256", "0" * 64, "--suite", SUITE,
                    "--library", LIBRARY, *flags]
            with patch("sys.argv", args), patch("sys.stderr", io.StringIO()) as err:
                with self.assertRaises(SystemExit) as raised:
                    census.main()
                self.assertEqual(raised.exception.code, 2)
                self.assertIn("--unbound", err.getvalue())

    def test_default_matrix_is_distinct_from_the_focused_control(self):
        result = run(reports())
        self.assertEqual(result["scheduled"], 177)
        self.assertEqual(result["counts"], {"PASS": 161, "SKIP": 16})
        for group, count in {"CORE": 72, "BLOCK": 18, "LINK": 27, "OBS": 39, "DTLS": 21}.items():
            self.assertEqual(len(census.schedule()[group]), count)
        self.assertEqual(sum(r["id"] == "TD_COAP_CORE_01" for r in result["rows"]), 3)

    def test_scenarios_match_vendored_plugtests(self):
        directory = census.CATALOG.parents[3] / "tests/plugtest/td-coap4"
        ids = []
        for group in ("base", "block", "link", "dtls"):
            text = (directory / (group + ".yml")).read_text(encoding="utf8")
            ids.extend(re.findall(r"^(TD_COAP_\w+):", text, re.MULTILINE))
        scheduled = [row for rows in census.schedule().values() for row in rows]
        peers = ("coaptic", "coap-rs")
        self.assertCountEqual(scheduled, [(td, c, s) for td in ids for c in peers for s in peers
                                          if "coaptic" in (c, s)])

    def test_catalog_and_receipts_cannot_drop_or_replace_the_same_case(self):
        for replacement in (None, "TD_COAP_CORE_24"):
            catalog = census.document(census.CATALOG.read_bytes())
            entry = catalog.pop("TD_COAP_CORE_31")
            data = reports()
            rows = data["CORE"]["rows"]
            if replacement is None:
                rows[:] = [r for r in rows if r["id"] != "TD_COAP_CORE_31"]
            else:
                catalog[replacement] = entry
                for row in rows:
                    if row["id"] == "TD_COAP_CORE_31":
                        row["id"] = replacement
            with self.subTest(replacement=replacement), patch.object(census, "CATALOG") as source:
                source.read_bytes.return_value = json.dumps(catalog).encode()
                with self.assertRaisesRegex(ValueError, "scenario roster"):
                    run(data)

    def test_failures_and_gaps_remain_visible(self):
        self.assertEqual(run({})["counts"], {"MISSING": 177})
        data = reports()
        del data["BLOCK"]
        rows = data["CORE"]["rows"]
        rows.pop()
        for status, row in zip(("FAIL", "UNEXPECTED_SKIP", "EMPTY_CAPTURE"), rows):
            row["status"] = status
        result = run(data)
        self.assertIsNone(result["groups"]["BLOCK"])
        self.assertEqual(result["counts"], dict(MISSING=19, FAIL=1, UNEXPECTED_SKIP=1,
                                                EMPTY_CAPTURE=1, PASS=139, SKIP=16))

    def test_skips_match_the_exact_scenario_and_server(self):
        # Freeze role eligibility independently of skip_allowed and the report
        # builders. A change can swap a failure and a skip without changing totals.
        unavailable = {
            (f"TD_COAP_OBS_{n:02d}", "coaptic", "coap-rs")
            for n in (2,)
        }
        for n in (2, 4, 5, 6, 7):
            for client, server in census.PAIRS:
                unavailable.add((f"TD_COAP_DTLS_{n:02d}", client, server))

        planned = census.schedule()
        self.assertEqual(len(unavailable), 16)
        self.assertTrue(unavailable.issubset(set().union(*planned.values())))
        for group, positions in planned.items():
            for td, client, server in positions:
                with self.subTest(td=td, client=client, server=server):
                    skip = (td, client, server) in unavailable
                    row = dict(id=td, client=client, server=server, status="SKIP" if skip else "PASS")
                    report = dict(schema="plugtest-census/19", group=group, rows=[row])

                    raw = json.dumps(report).encode()
                    self.assertIn(row, census.reconcile(group, positions, raw, None))
                    row["status"] = "PASS" if skip else "SKIP"
                    error = "unavailable fixture" if skip else "unexplained skip"
                    with self.assertRaisesRegex(ValueError, error):
                        census.reconcile(group, positions, json.dumps(report).encode(), None)

    def test_token_fixture_mismatches_are_scoped_and_earn_no_credit(self):
        data = hosted()
        for row in data["CORE"]["rows"]:
            if row["id"] in {"TD_COAP_CORE_10", "TD_COAP_CORE_11", "TD_COAP_CORE_12"}:
                row["status"] = "WRONG_TOKEN_LENGTH"
        self.assertEqual(run(data, "123.2")["counts"], dict(PASS=152, SKIP=16, WRONG_TOKEN_LENGTH=9))
        data["CORE"]["rows"][0]["status"] = "WRONG_TOKEN_LENGTH"
        with self.assertRaisesRegex(ValueError, "wrong token fixture"):
            run(data, "123.2")

    def test_wrong_source_and_wrong_group_are_rejected(self):
        raw = archive(reports())
        for pins in [("0" * 64, SUITE, LIBRARY), (census.digest(raw), LIBRARY, SUITE)]:
            with self.assertRaises(ValueError):
                census.audit(raw, *pins, acquisition=None)
        data = reports()
        data["OBS"] = data["CORE"]
        with self.assertRaises(ValueError):
            run(data)
        with self.assertRaises(ValueError):
            run({"CORE_01": data["CORE"]})

    def test_duplicate_unknown_and_leaking_rows_are_rejected(self):
        for update in (dict(client="coap-rs", server="coap-rs"), dict(status="SKIP"),
                       dict(status=True), dict(diagnostic="untrusted"), dict(id="TD_COAP_CORE_02")):
            data = reports()
            data["CORE"]["rows"][0].update(update)
            with self.subTest(update=update), self.assertRaises(ValueError):
                run(data)
        data = reports()
        skip = next(r for r in data["DTLS"]["rows"] if r["status"] == "SKIP")
        skip["status"] = "PASS"
        with self.assertRaises(ValueError):
            run(data)
