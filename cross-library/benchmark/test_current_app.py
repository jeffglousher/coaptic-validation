"""Synthetic libtest logs exercise the current profile without any network traffic."""
from collections import Counter
import json
import unittest
from unittest.mock import patch

import existing as g
import current_app as c


# Define the extension independently of the production selector.
ADDED = {"04", "05", "06", "07", "08", "10", "11", "12", "13", "14"}


def traces():
    return {"rows": [dict(case="TD_COAP_OBS_"+n, arm=arm, status="PASS", wire="PASS", path="test.pcap")
                     for n in ("06", "11", "01", "10") for arm in ("group", "control")],
            "limits": "Synthetic traces"}


def log(*, failure=None, archive=False, controls=()):
    path = g.HERE/"evidence/windows-20261211/extended/plug-472b188.json"
    ref = json.loads(path.read_bytes())["run"]["jobs"]["app"]
    pairs = {}
    for group, case, pair, status, reason in ref["pairs"]:
        if not archive and pair == g.PAIRS[0] and group == "OBS" and case[-2:] in ADDED:
            status, reason = "PASS", ""
        if not archive and "06" in ADDED and pair == g.PAIRS[1] and case in ("TD_COAP_OBS_01", "TD_COAP_OBS_10"):
            status, reason = "PASS", ""
        if failure == (group, case, pair):
            status, reason = "FAIL", "timeout"
        pairs.setdefault(g.app_function(group), []).append(
            f"{status}  {group} {case} {pair}" + ("  "+reason if reason else ""))
    lines = []
    start = 0
    for index, unit in enumerate(ref["units"]):
        n = unit["passed"]
        names = ref["passed"][start:start+n]
        start += n
        if index == 0 and not archive:
            names.extend([
                "coap_rs::observe_tests::block_zero_must_match_the_assembled_callback_and_is_consumed_once",
                "coap_rs::observe_tests::quiet_intervals_refuse_listener_failure_and_unexpected_delivery",
            ])
            n = len(names)
        lines.append(f"running {n} tests")
        failed = {t for t in names if t in controls or (failure and t == g.app_function(failure[0]))}
        for name in names:
            lines.append(f"test {name} ... " + ("FAILED" if name in failed else "ok"))
        for success in (True, False):
            lines.append("successes:" if success else "failures:")
            for name in names:
                if name in pairs and success == (name not in failed):
                    lines.append(f"---- {name} stdout ----")
                    lines.extend(pairs[name])
        lines.append("test result: " + ("FAILED" if failed else "ok") +
                     f". {n-len(failed)} passed; {len(failed)} failed; 0 ignored; "
                     "0 measured; 0 filtered out; finished in 0.01s")
    return "\n".join(lines) + "\n"


class CurrentApp(unittest.TestCase):
    def test_profile_selects_only_declared_directions(self):
        app = c.parse_current_app(log().encode(), 0)
        self.assertEqual(app["profile"], c.CURRENT_APP)
        self.assertEqual(len(app["passed"]), 96)
        self.assertEqual(len(app["pairs"]), 180)
        statuses = Counter(row[3] for row in app["pairs"] if row[0] != "CORE_01")
        self.assertEqual(statuses, {"PASS": 140+len(ADDED), "SKIP": 37-len(ADDED)})
        self.assertEqual(sum(row[3] == "PASS" and row[2] == g.PAIRS[2]
                             and row[0] not in ("CORE_01", "DTLS") for row in app["pairs"]), 52)
        with self.assertRaises(ValueError):
            g.app_observations(app, g.fixtures())
        with self.assertRaises(ValueError):
            c.parse_current_app(log(archive=True).encode(), 0)

    def matrix(self, *controls, failure=None):
        raw = log(controls=controls, failure=failure).encode()
        app = c.parse_current_app(raw, 101 if controls or failure else 0)
        self.assertTrue(set(controls) <= set(app["failed"]))
        path = g.HERE/"evidence/windows-20261211/extended/plug-472b188.json"
        section = json.loads(path.read_bytes())["run"]
        section["jobs"]["app"] = app
        section["observe"] = traces()
        return {row["id"].removeprefix("TD_COAP_"): row["cells"][1:]
                for row in c.td_matrix(section) if row["group"] != "6LoWPAN"}

    def test_each_declared_control_exists_and_all_green_has_no_partial(self):
        roster = set.union(*c.current_app_targets())
        rows = self.matrix()
        self.assertEqual(Counter(s for cells in rows.values() for s, _ in cells),
                         {"PASS": 140+len(ADDED), "NOT TESTED": 37-len(ADDED)})
        for case, cells in rows.items():
            for pair, (status, _) in zip(g.PAIRS, cells):
                if status == "PASS":
                    required = c.prerequisites("TD_COAP_"+case, pair)
                    self.assertTrue(required and required <= roster, (case, pair, required-roster))

    def test_unavailable_control_does_not_count_as_passed(self):
        # A declared dependency absent from the executable roster must also
        # withhold the verdict even if the complete, pinned job itself passed.
        name = "missing_large_snapshot_control"
        with patch.dict(c.OBSERVE_CASES, {"13": (*c.OBSERVE_CASES["13"], name)}):
            rows = self.matrix()
        self.assertEqual([s for s, _ in rows["OBS_13"]], ["PARTIAL", "NOT TESTED", "PARTIAL"])
        self.assertIn(name, rows["OBS_13"][0][1])
        self.assertEqual([s for s, _ in rows["OBS_14"]], ["PASS", "NOT TESTED", "PASS"])

    def test_failed_assembly_control_only_affects_mixed_large_observe(self):
        name = "coap_rs::observe_tests::block_zero_must_match_the_assembled_callback_and_is_consumed_once"
        rows = self.matrix(name)
        self.assertEqual(Counter(s for cells in rows.values() for s, _ in cells),
                         {"PASS": 138+len(ADDED), "PARTIAL": 2, "NOT TESTED": 37-len(ADDED)})
        for case in ("OBS_13", "OBS_14"):
            self.assertEqual([s for s, _ in rows[case]], ["PARTIAL", "NOT TESTED", "PASS"])
            self.assertIn(name, rows[case][0][1])

    def test_partial_control_summary_keeps_all_reasons_and_direct_failure(self):
        shared = "observe_pumping_covers_both_initial_sizes_and_complete_notifications"
        quiet = "coap_rs::observe_tests::quiet_intervals_refuse_listener_failure_and_unexpected_delivery"
        rows = self.matrix(quiet, shared, failure=("OBS", "TD_COAP_OBS_12", g.PAIRS[0]))
        self.assertEqual(rows["OBS_12"][0], ["FAIL", "timeout"])
        self.assertEqual([s for s, _ in rows["OBS_14"]], ["PARTIAL", "NOT TESTED", "PARTIAL"])
        self.assertIn(shared, rows["OBS_14"][0][1])
        self.assertIn(quiet, rows["OBS_14"][0][1])
        self.assertIn(shared, rows["OBS_14"][2][1])
        self.assertNotIn(quiet, rows["OBS_14"][2][1])
        self.assertEqual({case for case, cells in rows.items() if cells[0][0] == "PARTIAL"},
                         {"OBS_04", "OBS_06", "OBS_07", "OBS_08", "OBS_11", "OBS_14"})

    def test_shared_and_role_specific_controls_do_not_promote_skips_or_hide_smoke_failure(self):
        rows = self.matrix("grade::tests::grades_core_01_shape",
                           "runner::link_grade_tests::hierarchy_refuses_partial_duplicate_extra_and_wrong_format",
                           "dtls::loss::dtls03_coap_rs_intact_losses_refuse_permanent_loss_and_fresh_recovery",
                           "dtls::record_policy::dtls_record_policy_gcm_wrong_key_refusal_and_fresh_recovery",
                           failure=("CORE_01", "TD_COAP_CORE_01", g.PAIRS[1]))
        for case, statuses in {
            "CORE_01": ["PARTIAL", "FAIL", "PARTIAL"], "CORE_02": ["PASS"]*3,
            "LINK_08": ["PASS"]*3, "LINK_09": ["PARTIAL"]*3,
            "DTLS_01": ["PASS"]*3, "DTLS_02": ["NOT TESTED"]*3,
            "DTLS_03": ["PARTIAL", "NOT TESTED", "PASS"],
        }.items():
            self.assertEqual([s for s, _ in rows[case]], statuses, case)
        self.assertIn("Smoke FAIL timeout", rows["CORE_01"][1][1])

    def test_prior_profile_cannot_certify_the_new_trials(self):
        with patch.dict(globals(), ADDED=ADDED - {"06", "11"}):
            old = log().encode()
        self.assertEqual(c.parse_current_app(old, 0, c.ORIGINAL_APP)["profile"], c.ORIGINAL_APP)
        with self.assertRaises(ValueError):
            c.parse_current_app(old, 0)
        with self.assertRaises(ValueError):
            c.parse_current_app(log().encode(), 0, c.ORIGINAL_APP)
        for n in ("06", "11"):
            rows = self.matrix(failure=("OBS", "TD_COAP_OBS_"+n, g.PAIRS[0]))
            self.assertEqual(rows["OBS_"+n][0], ["FAIL", "timeout"])

    def test_previous_profile_has_no_stock_readback(self):
        current = "PASS  OBS TD_COAP_OBS_10 "+g.PAIRS[1]
        old = "SKIP  OBS TD_COAP_OBS_10 "+g.PAIRS[1]+"  (SKIP: independent peer fixture gap #200)"
        raw = log().replace(current, old).encode()
        self.assertEqual(c.parse_current_app(raw, 0, c.PREVIOUS_APP)["profile"], c.PREVIOUS_APP)
        with self.assertRaises(ValueError):
            c.parse_current_app(raw, 0)
        with self.assertRaises(ValueError):
            c.parse_current_app(log().encode(), 0, c.PREVIOUS_APP)

    def test_verified_repeat_loss_is_never_hidden_by_a_green_rust_control(self):
        app = {"profile": c.CURRENT_APP}
        for n, pair in (("06", g.PAIRS[0]), ("11", g.PAIRS[0]), ("01", g.PAIRS[1]), ("10", g.PAIRS[1])):
            case = "TD_COAP_OBS_"+n
            section = {"jobs": {"app": app}, "observe": traces()}
            rows = section["observe"]["rows"]
            control = next(t for t in rows if t["case"] == case and t["arm"] == "control")
            control["status"] = "FAIL"
            self.assertEqual(c.qualify_repeat(section, case, pair, "PASS", "")[0], "FAIL")
            rows.remove(control)
            self.assertEqual(c.qualify_repeat(section, case, pair, "PASS", "")[0], "PARTIAL")
            self.assertEqual(c.qualify_repeat(section, case, pair, "FAIL", "lost"), ("FAIL", "lost"))

    def test_direct_udp_registration_control_includes_loss_and_restart(self):
        rows = self.matrix("coap_rs::observe_tests::same_owner_readback_refuses_invalid_requests_then_preserves_observation")
        for case in ("OBS_01", "OBS_06", "OBS_11"):
            self.assertEqual(rows[case][0][0], "PARTIAL")
            self.assertEqual(rows[case][2][0], "PASS")
        self.assertEqual(rows["OBS_01"][1][0], "PASS")

    def test_current_does_not_erase_a_failed_direction(self):
        text = log(failure=("OBS", "TD_COAP_OBS_12", g.PAIRS[0]))
        app = c.parse_current_app(text.encode(), 101)
        self.assertEqual(app["failed"], ["td_coap_obs"])
        raw = (g.HERE/"evidence/windows-20261211/extended/plug-472b188.json").read_bytes()
        section = json.loads(raw)["run"]
        section["jobs"]["app"] = app
        section["observe"] = traces()
        rows = c.td_matrix(section)
        row = next(r for r in rows if r["id"] == "TD_COAP_OBS_12")
        self.assertEqual(row["cells"][1], ["FAIL", "timeout"])
        for code in (0, True):
            with self.assertRaises(ValueError):
                c.parse_current_app(text.encode(), code)

    def test_omitted_substituted_or_extra_cells(self):
        text = log()
        for group, case, pair in [
            ("CORE_01", "TD_COAP_CORE_01", g.PAIRS[2]),
            *(("OBS", "TD_COAP_OBS_"+n, g.PAIRS[0]) for n in sorted(ADDED)),
            ("OBS", "TD_COAP_OBS_11", g.PAIRS[2]),
            ("DTLS", "TD_COAP_DTLS_03", g.PAIRS[2]),
        ]:
            line = f"PASS  {group} {case} {pair}"
            self.assertIn(line, text)
            for bad in ("", line+"\n"+line, line.replace("PASS", "SKIP")+"  (SKIP: unavailable)"):
                with self.subTest(case=case, bad=bad), self.assertRaises(ValueError):
                    c.parse_current_app(text.replace(line, bad).encode(), 0)
        for case, pair in (("DTLS_02", g.PAIRS[2]), ("DTLS_03", g.PAIRS[1]),
                           ("OBS_02", g.PAIRS[1])):
            line = next(x for x in text.splitlines() if f"TD_COAP_{case} {pair}" in x)
            bad = line.partition("  (SKIP: ")[0].replace("SKIP", "PASS")
            with self.subTest(case=case), self.assertRaises(ValueError):
                c.parse_current_app(text.replace(line, bad).encode(), 0)

    def test_missing_policy_control_and_forged_status(self):
        raw = log().encode()
        for field, value in (("profile", "historical"), ("skipped", None), ("exit", False)):
            app = c.parse_current_app(raw, 0)
            app[field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                c.observations(app, g.fixtures())
        for mode in ("gcm", "ordinary"):
            name = f"dtls::record_policy::dtls_record_policy_{mode}_wrong_key_refusal_and_fresh_recovery"
            self.assertIn(name.encode(), raw)
            with self.assertRaises(ValueError):
                c.parse_current_app(raw.replace(name.encode(), b"unrelated_test"), 0)

    def test_filtered_ignored_or_wrong_binary(self):
        text = log()
        first, last = "catalog_matches_vendored_yaml", next(iter(c.current_app_targets()[4]))
        for bad in (
            text.replace("quiet_intervals_refuse_listener_failure_and_unexpected_delivery", "missing_regression"),
            text.replace("0 filtered out", "1 filtered out", 1),
            text.replace(first, "different_test"),
            text.replace(first, "tmp").replace(last, first).replace("tmp", last),
            text.replace(f"test {first} ... ok", f"test {first} ... ignored")
                .replace("23 passed; 0 failed; 0 ignored", "22 passed; 0 failed; 1 ignored"),
        ):
            with self.assertRaises(ValueError):
                c.parse_current_app(bad.encode(), 0)


if __name__ == "__main__":
    unittest.main()
