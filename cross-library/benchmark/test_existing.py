"""Regression checks against the actual archived scenario and command census."""
import copy
import json
import unittest
from unittest.mock import Mock

import check_replay_plug
import existing as g
import run_existing


class ExistingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.archive = json.loads((g.HERE/"evidence/windows-20261211/results.json").read_bytes())["existing"]

    def setUp(self):
        self.record = copy.deepcopy(self.archive)
        self.app = self.record["jobs"]["app"]
        self.engine = self.record["jobs"]["engine"]

    def reject(self):
        with self.assertRaises(ValueError):
            g.verify(self.record)

    def test_inventory_matches_every_key_and_both_mixed_directions(self):
        rows = g.verify(self.record)
        self.assertEqual(len(rows), 88)
        self.assertTrue(all(len(r["cells"]) == 4 for r in rows))
        self.assertEqual(sum(r["cells"][0][0] == g.PASS for r in rows), 52)
        self.assertEqual(sum(s[0] == g.PASS for r in rows for s in r["cells"][1:]), 138)
        self.assertFalse(any(x["id"] == "TD_COAP_OBS_03" for x in rows))

    def test_skipped_direction_is_not_a_pass(self):
        skipped = next(x for x in self.app["pairs"] if x[3] == "SKIP")
        skipped[3:] = ["PASS", ""]
        self.reject()

    def test_wrong_direction(self):
        self.app["pairs"][0][2] = "client"
        self.reject()

    def test_repetition_cannot_replace_a_pair(self):
        self.app["pairs"][0] = self.app["pairs"][1]
        self.reject()

    def test_run_inventory_is_not_execution(self):
        self.engine["passed"].remove("td_coap_core_all")
        self.reject()

    def test_rust_binary_results_cannot_cancel_one_another(self):
        ok = "running 1 test\ntest a ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n"
        fail = "running 1 test\ntest b ... FAILED\ntest result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n"
        self.assertEqual(g.test_lists(ok+fail, False)["failed"], ["b"])
        for log in (ok.replace("a ... ok", "a ... FAILED")+fail.replace("b ... FAILED", "b ... ok"),
                    ok.replace("ok.", "FAILED."), ok.replace("... ok", "... ok extra"),
                    ok.replace("1 test", "2 tests").replace("1 passed", "2 passed")
                      .replace("test a ... ok", "test a ... ok\ntest a ... ok"),
                    ok.replace("test a ... ok\n", "")+"test a ... ok\n",
                    ok.replace("0 measured", "1 measured"),
                    ok.split(" 0 measured")[0],
                    ok.replace("... ok", "... FAILED ... ok"),
                    ok+"test result: invalid\n", ok+"running 1 test\n"):
            with self.subTest(log=log), self.assertRaises(ValueError):
                g.test_lists(log, False)

    def test_repeated_names_in_separate_binaries_and_filtered_doctests(self):
        unit = ("running 1 test\r\ntest docs - path (line 5) ... ignored, manual\r\n"
                "test result: ok. 0 passed; 0 failed; 1 ignored; 0 measured; 5 filtered out; finished in 0.01s\r\n")
        empty = "running 0 tests\ntest result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n"
        result = g.test_lists(unit+empty+unit, False)
        self.assertEqual(result["skipped"], ["docs - path (line 5)"]*2)

    def test_app_pairs_require_their_own_stdout_section(self):
        body = ("running 2 tests\ntest td_coap_core ... ok\ntest td_core_01_pcap_green ... ok\n"
                "successes:\n---- td_coap_core stdout ----\nPASS  CORE TD_COAP_CORE_01 coap-rs→coaptic\n"
                "---- td_core_01_pcap_green stdout ----\nPASS  CORE_01 TD_COAP_CORE_01 coap-rs→coaptic\n"
                "test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n")
        self.assertEqual(len(g.parse_log("app", body.encode(), 0)["pairs"]), 2)
        for fake in (body.replace("---- td_coap_core stdout ----\n", ""),
                     body.replace("successes:", "failures:"),
                     body.replace("successes:\n", ""),
                     body.replace("test td_coap_core ... ok", "successes:\ntest td_coap_core ... ok"),
                     body.replace("CORE TD_", "CORE_01 TD_"),
                     body.replace("---- td_coap_core", "---- td_missing"),
                     body.replace("---- td_core_01_pcap_green", "---- td_coap_core"),
                     body+"PASS  CORE TD_COAP_CORE_01 coap-rs→coaptic\n"):
            with self.subTest(fake=fake), self.assertRaises(ValueError):
                g.parse_log("app", fake.encode(), 0)

    def test_app_output_can_report_both_success_and_failure(self):
        body = ("running 2 tests\ntest td_coap_core ... FAILED\ntest td_core_01_pcap_green ... ok\n"
                "successes:\n---- td_core_01_pcap_green stdout ----\nPASS  CORE_01 TD_COAP_CORE_01 coap-rs→coaptic\n"
                "successes:\nfailures:\n---- td_coap_core stdout ----\nFAIL  CORE TD_COAP_CORE_01 coap-rs→coaptic  timeout\n"
                "failures:\ntest result: FAILED. 1 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n")
        receipt = g.parse_log("app", body.encode(), 101)
        self.assertEqual(receipt["failed"], ["td_coap_core"])
        self.assertEqual([row[3] for row in receipt["pairs"]], ["PASS", "FAIL"])

    def test_each_core_01_invocation_owns_its_result(self):
        for family, fn in (("CORE", "td_coap_core"), ("CORE_01", "td_core_01_pcap_green")):
            app = copy.deepcopy(self.app)
            app["passed"].remove(fn)
            app["failed"].append(fn)
            with self.assertRaisesRegex(ValueError, "disagrees"):
                g.app_observations(app, g.fixtures())
            cell = next(x for x in app["pairs"] if x[:3] == [family, "TD_COAP_CORE_01", g.PAIRS[0]])
            cell[3:] = ["FAIL", "timeout"]
            rows = g.td_matrix(dict(jobs=dict(engine=self.engine, app=app)))
            row = next(r for r in rows if r["id"] == "TD_COAP_CORE_01")
            self.assertEqual([s for s,_ in row["cells"]], ["PASS", "FAIL", "PASS", "PASS"])
            self.assertIn("timeout", row["cells"][1][1])
            self.assertIn("PASS", row["cells"][1][1])

    def test_unassigned_td_cannot_replace_a_required_direction(self):
        defs = g.fixtures()
        other = next(case for case, d in defs.items() if d["group"] == "6LoWPAN")
        target = next(row for row in self.app["pairs"] if row[1] == "TD_COAP_CORE_02")
        target[:2] = ["6LoWPAN", other]
        with self.assertRaisesRegex(ValueError, "177 App cells"):
            g.app_observations(self.app, defs)

    def test_no_empty_skip_or_failure_diagnostic(self):
        for status, detail in (("FAIL", "   "), ("SKIP", "(SKIP:   )")):
            app = copy.deepcopy(self.app)
            target = next(row for row in app["pairs"] if row[3] == ("PASS" if status=="FAIL" else "SKIP"))
            target[3:] = [status, detail]
            with self.assertRaisesRegex(ValueError, "TD reason"):
                g.app_observations(app, g.fixtures())

    def test_missing_smoke(self):
        self.app["passed"].remove("td_core_01_pcap_green")
        self.reject()

    def test_duplicate_sweep(self):
        self.engine["passed"].remove("sweep_classic_block1_incoming")
        self.engine["passed"].append("sweep_q_block1_incoming_windowed")
        self.reject()

    def test_missing_feature(self):
        self.app["command"].remove("dtls,oscore")
        self.reject()

    def test_exit_bool_is_not_a_receipt(self):
        self.engine["exit"] = False
        self.reject()

    def test_wrong_source(self):
        self.record["source"]["core"]["revision"] = "1"*40
        self.reject()

    def test_raw_hash_before_line_ending_normalization(self):
        hashes = {}
        for path in g.FIXTURES.glob("*.yml"):
            raw = path.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
            hashes[path.relative_to(g.SUITE).as_posix().replace("/", "\\")] = g.sha256(raw).hexdigest()
        self.assertEqual(g.prepared_fixtures(hashes), g.fixture_hashes())
        hashes[next(iter(hashes))] = g.sha256(raw+b"# changed\n").hexdigest()
        with self.assertRaises(ValueError):
            g.prepared_fixtures(hashes)

    def test_unknown_fixture(self):
        self.record["fixtures"].pop("block.yml")
        self.reject()

    def test_control_replay_identity(self):
        self.record["app_recheck"]["attempts"][0]["command"].remove("--exact")
        self.reject()

    def test_dogfood_json_without_comparison(self):
        with self.assertRaises(ValueError):
            g.parse_log("dogfood", b"dogfood  ok\ndogfood  json  example.json\n", 0)

    def test_other_timing_control(self):
        trial = self.record["jobs"]["dogfood"]
        trial["timings"]["pairs"][0]["series"][0]["wall_ms"]["max"] += 1
        self.reject()

    def test_protocol_test_cannot_be_replaced_by_an_ignored_result(self):
        self.app["passed"].remove("td_coap_obs")
        self.app["skipped"].append("td_coap_obs")
        self.reject()

    def test_an_unrecognized_python_result_is_not_success(self):
        with self.assertRaises(ValueError):
            g.test_lists("test_one (m.C.test_one) ... pending\nRan 1 test in 0.01s\n\nOK\n", True)

    def test_legacy_benchmark_cannot_claim_new_tests(self):
        self.record["jobs"]["python-benchmark"]["command"].append("test_udp_readiness")
        self.reject()

    def test_interop_inventory_is_bound_to_acquisition(self):
        archived = self.record["jobs"]["python-interop"]["command"]
        current = dict((k,args) for k,_,args in run_existing.plan(g.SUITE))["python-interop"]
        self.assertNotIn("test_qblock_verified", archived)
        self.assertIn("test_qblock_verified", current)
        self.assertEqual(g.interop_command(archived, current), archived)
        with self.assertRaises(ValueError):
            g.interop_command(archived, [k for k in current if k!="test_qblock_con"])
        archived.append("test_qblock_verified")
        self.reject()

    def test_reject_changed_historical_result_names_and_logs(self):
        next_file = g.HERE/"evidence/windows-20261211/extended/candidate-host-1.json"
        for capture in (self.archive,json.loads(next_file.read_bytes())["receipt"]):
            job = capture["jobs"]["python-interop"]
            revision = capture["source"]["suite"]["revision"]
            g.historical_interop(job,revision)
            for change in (dict(passed=job["passed"][:1]),
                           dict(passed=job["passed"][:-1]+["test_qblock_con.Made.up"]),
                           dict(skipped=["test_qblock_con.Made.up"]),
                           dict(log_sha256="f"*64)):
                with self.assertRaises(ValueError):
                    g.historical_interop({**job, **change},revision)
        self.record["jobs"]["python-interop"]["passed"].pop()
        self.reject()

    def test_full_host_plan(self):
        jobs = {name: argv for name, _, argv in run_existing.plan(g.SUITE)}
        self.assertIn("test_macro_lock_selection", jobs["python-preparation"])
        self.assertIn("oscore_qblock1_tests", jobs["python-interop"])
        self.assertIn("profiles_tests", jobs["python-interop"])
        self.assertIn("test_udp_readiness", jobs["python-benchmark"])
        self.assertIn("--ignored", jobs["idle"])
        self.assertIn("dtls,oscore", jobs["app"])


class BlockedHostTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = g.HERE / "evidence/windows-20261211"
        archive = json.loads((root/"results.json").read_bytes())
        cls.rerun = archive["replay_plug"]
        cls.legacy = archive["existing"]
        cls.host = json.loads((root/"extended/candidate-host-1.json").read_bytes())["receipt"]

    def setUp(self):
        self.record = copy.deepcopy(self.host)

    def block(self, name):
        old = self.record["jobs"][name]
        raw = b"error: failed to select a version for the requirement\n"
        job = dict(command=old["command"], cwd=old["cwd"], elapsed_ns=1,
                   exit=101, log_sha256=g.sha256(raw).hexdigest())
        g.load_job(job, name, Mock(read_bytes=lambda: raw))
        self.record["jobs"][name] = job
        return job

    def test_pretest_failures_only_block_the_affected_host_columns(self):
        expected = g.verify(self.host)
        for blocked in (("engine",), ("app",), ("engine", "app")):
            with self.subTest(blocked=blocked):
                self.record = copy.deepcopy(self.host)
                for name in blocked:
                    self.block(name)
                summary = g.summary(self.record)
                self.assertEqual(len(summary["rows"]), 88)
                for old, new in zip(expected, summary["rows"], strict=True):
                    self.assertEqual(new["id"], old["id"])
                    for i, cell in enumerate(old["cells"]):
                        name = "app" if i else "engine"
                        if name in blocked and old["group"] != "6LoWPAN" and cell[0] != "NOT APPLICABLE":
                            self.assertEqual(new["cells"][i],
                                             ["BLOCKED", "Cargo failed before any test ran"])
                        else:
                            self.assertEqual(new["cells"][i], cell)
                self.assertEqual({j["name"] for j in summary["jobs"] if j["blocked"]}, set(blocked))
                history = check_replay_plug.verify(dict(existing=self.record, replay_plug=self.rerun))
                self.assertFalse(history["matched"])
                self.assertEqual((history["enginePassed"], history["appPass"]), (52, 138))

    def test_other_job_is_still_verified(self):
        self.block("engine")
        self.record["jobs"]["app"]["pairs"].pop()
        with self.assertRaises(ValueError):
            g.verify(self.record)
        self.record = copy.deepcopy(self.host)
        self.block("app")
        self.record["jobs"]["engine"]["passed"].remove("sweep_classic_block1_incoming")
        with self.assertRaises(ValueError):
            g.verify(self.record)

    def test_blocked_receipt_cannot_claim_results_or_a_successful_exit(self):
        for name in ("engine", "app"):
            for change in (dict(exit=0), dict(exit=True), dict(blocked=False), dict(blocked=""),
                           dict(blocked="unverified"), dict(passed=[]), dict(failed=["test"]),
                           dict(skipped=[]), dict(inventory=[]), dict(pairs=[]), dict(units=[])):
                with self.subTest(name=name, change=change):
                    self.block(name).update(change)
                    with self.assertRaises(ValueError):
                        g.verify(self.record)

    def test_started_job_cannot_be_reclassified_as_blocked(self):
        for raw in (b"running 1 test\n", b"test t ... FAILED\n", b"FAIL  CORE TD_COAP_CORE_01\n"):
            for marked in (False, True):
                with self.subTest(raw=raw, marked=marked):
                    job = self.block("engine")
                    if not marked:
                        del job["blocked"]
                    job["log_sha256"] = g.sha256(raw).hexdigest()
                    with self.assertRaises(ValueError):
                        g.load_job(job, "engine", Mock(read_bytes=lambda: raw))

    def test_archived_outcomes_stay_bound_even_with_a_blocked_fresh_run(self):
        self.block("app")
        for baseline in (self.legacy, self.host, self.record):
            rerun = copy.deepcopy(self.rerun)
            rerun["jobs"]["app"]["log"] = "0"*64
            with self.assertRaises(ValueError):
                check_replay_plug.verify(dict(existing=baseline, replay_plug=rerun))
        for baseline in (self.legacy, self.host):
            counts = check_replay_plug.verify(dict(existing=baseline, replay_plug=self.rerun))
            self.assertTrue(counts["matched"])
            self.assertEqual((counts["enginePassed"], counts["appPass"], counts["appSkip"]),
                             (52, 138, 39))


if __name__ == "__main__":
    unittest.main()
