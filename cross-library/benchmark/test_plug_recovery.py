from copy import deepcopy
import json
import unittest

import plug_recovery_view as report


ROOT = report.capture.HERE/"evidence/windows-20261211/extended"


class RecoveryPlugtest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.record = json.loads((ROOT/report.FILE).read_bytes())
        cls.prior = json.loads((ROOT/"progress.json").read_bytes())["plug_current"]

    def test_all_cases_and_versions(self):
        fresh = report.load(ROOT, self.prior)
        self.assertEqual(fresh["differences"], {})
        self.assertEqual(fresh["counts"], dict(enginePassed=52, appPass=138, appSkip=39, appFail=0))
        self.assertEqual([fresh["tests"][key]["passed"] for key in ("engine","app")], [20,94])
        self.assertEqual([p["mutations"] for p in fresh["policies"]], [46,46])
        self.assertEqual(len(self.prior["tests"]["app"]["failed"]), 2)
        self.assertEqual(sum(r["group"]=="6LoWPAN" for r in self.prior["rows"]), 29)

    def test_reject_wrong_source_or_profile(self):
        for field, value in (("source","0"*40), ("helper","0"*64), ("core",self.prior["core"]),
                             ("flags",report.runner.FLAGS), ("suite","0"*40)):
            bad = deepcopy(self.record)
            bad["plan"][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                report.verify(bad, self.prior)

    def test_reject_stale_unit_and_roster_drift(self):
        for target in ("engine","app"):
            bad = deepcopy(self.record)
            bad["run"]["rebuild"][target][0]["fresh"] = True
            with self.assertRaises(ValueError):
                report.verify(bad, self.prior)
            bad = deepcopy(self.record)
            bad["run"]["jobs"][target]["passed"].pop()
            with self.assertRaises((ValueError,RuntimeError)):
                report.verify(bad, self.prior)

    def test_compare_actual_observations(self):
        old = deepcopy(self.prior)
        old["rows"][0]["cells"][1] = ["NOT TESTED","Unobserved"]
        self.assertEqual(report.verify(self.record, old)["differences"],
                         {"TD_COAP_CORE_01":self.prior["rows"][0]["cells"]})
        old["rows"][2]["id"] = old["rows"][0]["id"]
        with self.assertRaises(ValueError):
            report.verify(self.record, old)

    def test_policy_recovery_required(self):
        bad = deepcopy(self.record)
        case = bad["run"]["record_policy"]["dtls-record-policy"]["cases"][-1]
        case["completed"] = False
        with self.assertRaises(ValueError):
            report.verify(bad, self.prior)
