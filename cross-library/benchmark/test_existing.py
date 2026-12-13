"""Regression checks against the actual archived scenario and command census."""
import copy
import json
import unittest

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

    def test_full_host_plan(self):
        jobs = {name: argv for name, _, argv in run_existing.plan(g.SUITE)}
        self.assertIn("test_macro_lock_selection", jobs["python-preparation"])
        self.assertIn("oscore_qblock1_tests", jobs["python-interop"])
        self.assertIn("profiles_tests", jobs["python-interop"])
        self.assertIn("test_udp_readiness", jobs["python-benchmark"])
        self.assertIn("--ignored", jobs["idle"])
        self.assertIn("dtls,oscore", jobs["app"])


if __name__ == "__main__":
    unittest.main()
