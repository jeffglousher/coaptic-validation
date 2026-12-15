"""Synthetic libtest logs exercise the current profile without any network traffic."""
from collections import Counter
import json
import unittest

import existing as g
import current_app as c


# Define the extension independently of the production selector.
ADDED = {"04", "05", "07", "08", "10", "12", "13", "14"}


def log(*, failure=None, archive=False):
    path = g.HERE/"evidence/windows-20261211/extended/plug-472b188.json"
    ref = json.loads(path.read_bytes())["run"]["jobs"]["app"]
    pairs = {}
    for group, case, pair, status, reason in ref["pairs"]:
        if not archive and pair == g.PAIRS[0] and group == "OBS" and case[-2:] in ADDED:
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
        failed = {t for t in names if failure and t == g.app_function(failure[0])}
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
        self.assertEqual(statuses, {"PASS": 138+len(ADDED), "SKIP": 39-len(ADDED)})
        self.assertEqual(sum(row[3] == "PASS" and row[2] == g.PAIRS[2]
                             and row[0] not in ("CORE_01", "DTLS") for row in app["pairs"]), 52)
        with self.assertRaises(ValueError):
            g.app_observations(app, g.fixtures())
        with self.assertRaises(ValueError):
            c.parse_current_app(log(archive=True).encode(), 0)

    def test_current_does_not_erase_a_failed_direction(self):
        text = log(failure=("OBS", "TD_COAP_OBS_12", g.PAIRS[0]))
        app = c.parse_current_app(text.encode(), 101)
        self.assertEqual(app["failed"], ["td_coap_obs"])
        raw = (g.HERE/"evidence/windows-20261211/extended/plug-472b188.json").read_bytes()
        section = json.loads(raw)["run"]
        section["jobs"]["app"] = app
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
                           ("OBS_01", g.PAIRS[1])):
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
