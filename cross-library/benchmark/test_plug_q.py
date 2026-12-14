from copy import deepcopy
import json
import unittest

import plug_q_view as view
from plug_q_view import check

ROOT = check.PRIOR.parent


class CurrentPlugtest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.record = json.loads((ROOT/view.FILE).read_bytes())
        data = json.loads((ROOT/"progress.json").read_bytes())
        cls.reference = data["plug_current"]
        cls.recovery = data["plug_recovery"]

    def test_population_and_app_directions(self):
        report = view.load(ROOT, self.reference, self.recovery)
        self.assertEqual(report["differences"], {})
        self.assertEqual(report["guard"], "PASS")
        self.assertEqual(report["counts"], dict(enginePassed=52, appPass=138, appSkip=39, appFail=0))
        self.assertEqual([report["tests"][k]["passed"] for k in ("engine","app")], [21,94])
        self.assertEqual([x["name"] for x in report["breakdown"]],
                         ["Engine","coap-rs→coaptic","coaptic→coap-rs","coaptic→coaptic"])
        self.assertEqual([list(x["counts"].values()) for x in report["breakdown"]],
                         [[52,0,0,7,0],[44,0,15,0,0],[40,0,19,0,0],[54,0,5,0,0]])

    def test_detect_different_recovery_outcome_even_if_first_run_matches(self):
        previous = deepcopy(self.recovery)
        row = self.reference["rows"][0]
        cells = deepcopy(row["cells"])
        cells[1] = ["NOT TESTED","earlier gap"]
        previous["differences"][row["id"]] = cells
        result = view.verify(self.record,self.reference,previous)
        self.assertEqual(result["differences"],{row["id"]:row["cells"]})

    def test_wrong_job_or_build(self):
        for field in ("extension","source","helper","extra_engine_case","driver","core","flags"):
            record = deepcopy(self.record)
            record["plan"][field] = "other"
            with self.subTest(field=field),self.assertRaises(ValueError):
                view.verify(record,self.reference,self.recovery)
        for name in ("engine","app"):
            record = deepcopy(self.record)
            record["run"]["rebuild"][name][0]["fresh"] = True
            with self.subTest(name=name),self.assertRaises(ValueError):
                view.verify(record,self.reference,self.recovery)
            record = deepcopy(self.record)
            record["run"]["jobs"][name]["passed"][0] = "different"
            with self.subTest(name=name),self.assertRaises(ValueError):
                view.verify(record,self.reference,self.recovery)

    def test_guard_failure_assigned_to_its_executable(self):
        record = deepcopy(self.record)
        job = record["run"]["jobs"]["engine"]
        job["exit"] = 101
        job["passed"].remove(check.GUARD)
        job["failed"] = [check.GUARD]
        job["units"][1].update(passed=7,failed=1)
        with self.assertRaisesRegex(ValueError,"per-target"):
            view.verify(record,self.reference,self.recovery)
        job["units"][1].update(passed=8,failed=0)
        job["units"][0].update(passed=12,failed=1)
        result = view.verify(record,self.reference,self.recovery)
        self.assertEqual(result["guard"],"FAIL")
        self.assertEqual(result["tests"]["engine"]["failed"],[check.GUARD])
        self.assertEqual(result["counts"]["enginePassed"],52)

    def test_group_failure_is_partial_and_does_not_move_to_socket_roles(self):
        record = deepcopy(self.record)
        job = record["run"]["jobs"]["engine"]
        job["exit"] = 101
        job["passed"].remove("td_coap_core_all")
        job["failed"] = ["td_coap_core_all"]
        job["units"][1].update(passed=7,failed=1)
        result = view.verify(record,self.reference,self.recovery)
        roles = result["breakdown"]
        self.assertGreater(roles[0]["counts"]["PARTIAL"],0)
        self.assertTrue(all(role["counts"]["PARTIAL"] == 0 for role in roles[1:]))
        self.assertEqual(result["counts"]["appPass"],138)

    def test_policy_and_smoke_tests_must_agree_with_their_receipts(self):
        policy = "dtls::record_policy::dtls_record_policy_{}_wrong_key_refusal_and_fresh_recovery"
        for name, unit, count, why in (
                (policy.format("ordinary"), 0, 70, "policy report"),
                (policy.format("gcm"), 0, 70, "policy report"),
                (policy.format("gcm"), 3, 23, "per-target"),
                ("td_core_01_pcap_green", 3, 23, "smoke test")):
            record = deepcopy(self.record)
            job = record["run"]["jobs"]["app"]
            job["passed"].remove(name)
            job["failed"] = [name]
            job["exit"] = 101
            job["units"][unit].update(passed=count-1,failed=1)
            with self.subTest(name=name,unit=unit),self.assertRaisesRegex(ValueError,why):
                view.verify(record,self.reference,self.recovery)
