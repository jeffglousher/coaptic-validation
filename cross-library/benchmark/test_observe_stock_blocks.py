"""Synthetic receipt checks. No endpoint measurements."""
import copy
import io
import json
import unittest
import zipfile

import observe_stock_blocks as blocks
from test_plugtest_census import LIBRARY, SUITE, hosted


LARGE, PUMP = "TD_COAP_OBS_13", "TD_COAP_OBS_14"


def fake(sizes, initial):
    tails = sizes.count(2000)
    count = 3 + tails
    return dict(start=dict(initial=initial, packets=4 * count, published=3, deliveries=sizes,
                           matching_bodies=3, matching_formats=3,
                           publisher_verified=True, taps_verified=True, passed=True),
                counts=dict(run_error=False, registration_gets=1, undecodable=0,
                            block2_gets_matching_registration=0,
                            block2_gets_distinct_from_registration=tails,
                            block2_gets_without_registration=0),
                puts=count, content=count, continue_more=0)


def fixtures():
    obs = hosted()["OBS"]
    data = {"OBS": obs}
    for td, runs in [(LARGE, [[2000] * 3]), (PUMP, [[32, 2000, 64], [2000, 64, 2000]])]:
        for profile in ("scheduled", "explicit"):
            data[td, profile] = dict(schema="plugtest-census/20", group="STOCK_BLOCK_OBSERVE",
                                     case=dict(id=td, client="coaptic", server="coap-rs", status="PASS"),
                                     profile=profile, acquisition=obs["acquisition"].copy(),
                                     rows=[fake(sizes, i) for i, sizes in enumerate(runs)])
    return data


def check(files, acquisition="123.2"):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("validation-source.json", json.dumps(dict(
            suite_source=SUITE, suite_dirty=True, library_revision=LIBRARY, source=LIBRARY, dirty=False)))
        for key, value in files.items():
            name = (blocks.census.PREFIX + "OBS.json" if key == "OBS"
                    else blocks.DIRECTORY + "-".join(key) + ".json")
            z.writestr(name, value if isinstance(value, bytes) else json.dumps(value))
    raw = buf.getvalue()
    return blocks.audit(raw, blocks.digest(raw), SUITE, LIBRARY, acquisition=acquisition)


class StockBlocks(unittest.TestCase):
    def test_local_and_hosted_sources_cannot_substitute(self):
        files = fixtures()
        self.assertEqual(blocks.exit_status(check(files)), 0)
        for identity in ("123.1", "124.2", None):
            with self.assertRaises(ValueError):
                check(files, identity)
        for row in files.values():
            del row["acquisition"]
            row["schema"] = "plugtest-census/19"
        self.assertIsNone(check(files, None)["acquisition"])
        with self.assertRaises(ValueError):
            check(files)

    def test_copies_wrong_generation_and_unknown_fields_fail(self):
        for field, value in [("schema", "plugtest-census/18"), ("profile", "explicit"),
                             ("raw", "unapproved"), ("group", "OBS"), ("acquisition", {}),
                             ("case", dict(id=LARGE, client="coaptic", server="coap-rs", status="PASS"))]:
            files = fixtures()
            files[PUMP, "scheduled"][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                check(files)
        for other in [(PUMP, "explicit"), (LARGE, "scheduled")]:
            files = fixtures()
            files[PUMP, "scheduled"] = files[other]
            with self.assertRaises(ValueError):
                check(files)
        files = fixtures()
        files[PUMP, "scheduled"] = b'{"schema":0,' + json.dumps(files[PUMP, "scheduled"]).encode()[1:]
        with self.assertRaisesRegex(ValueError, "duplicate"):
            check(files)

    def test_complete_counts_are_required_for_every_pass(self):
        for section, mutations in [("start", dict(packets=15, published=2, deliveries=[32, 2000],
                    matching_bodies=2, matching_formats=2, initial=False, passed=False,
                    publisher_verified=False, taps_verified=False, duplicate=0)),
                ("counts", dict(registration_gets=True, undecodable=1, run_error=True, **{
                    blocks.SAME: 1, blocks.OTHER: 0, blocks.UNKNOWN: 1})),
                (None, dict(puts=3, content=3, continue_more=2))]:
            for field, value in mutations.items():
                files = fixtures()
                first = files[PUMP, "scheduled"]["rows"][0]
                (first[section] if section else first)[field] = value
                with self.subTest(section=section, field=field), self.assertRaises(ValueError):
                    check(files)
        for i in (0, 1):
            files = fixtures()
            rows = files[PUMP, "scheduled"]["rows"]
            rows[i] = copy.deepcopy(rows[1 - i])
            with self.assertRaises(ValueError):
                check(files)
            rows.pop()
            with self.assertRaises(ValueError):
                check(files)

    def test_failed_observer_can_send_unexpected_traffic_but_cannot_invent_a_token_history(self):
        files = fixtures()
        trial = files[LARGE, "explicit"]
        trial["case"]["status"] = "FAIL"
        row = trial["rows"][0]
        row["start"].update(passed=False, packets=26)
        row.update(puts=7, continue_more=4)
        row["counts"]["run_error"] = True
        self.assertEqual(check(files)["rows"][1]["grade"], "FAIL")
        row["counts"]["registration_gets"] = 0
        with self.assertRaisesRegex(ValueError, "without registration"):
            check(files)
        row["counts"].update({blocks.OTHER: 0, blocks.UNKNOWN: 3})
        self.assertEqual(check(files)["rows"][1]["starts"][0]["unknown"], 3)

    def test_missing_and_failed_starts_get_no_credit_from_the_control(self):
        for absent in ("OBS", (PUMP, "scheduled"), (LARGE, "explicit")):
            files = fixtures()
            del files[absent]
            report = check(files)
            self.assertEqual(blocks.exit_status(report), 1)
            self.assertTrue(any("MISSING" in (r["grade"], r["census"]) for r in report["rows"]))
        files = fixtures()
        series = files[PUMP, "scheduled"]
        series["case"]["status"] = "FAIL"
        first = series["rows"][0]
        first["start"].update(deliveries=[32], matching_bodies=1, matching_formats=0, packets=8,
                              published=2, passed=False)
        first.update(puts=3, content=1)
        first["counts"].update(run_error=True, **{blocks.OTHER: 0})
        with self.assertRaisesRegex(ValueError, "contradictory"):
            check(files)
        next(row for row in files["OBS"]["rows"] if row["id"] == PUMP
             and row["server"] == "coap-rs")["status"] = "FAIL"
        report = check(files)
        self.assertEqual(blocks.exit_status(report), 1)
        a, b = report["rows"][2:]
        self.assertEqual([a["grade"], b["grade"], b["census"]], ["FAIL", "PASS", None])
        self.assertEqual([r["missing_deliveries"] for r in a["starts"]], [2, 0])
        self.assertEqual([r["unconfirmed_publications"] for r in a["starts"]], [1, 0])
