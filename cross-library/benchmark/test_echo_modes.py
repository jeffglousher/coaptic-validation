"""One image and two distinct modes, without changing the original cohort."""
from copy import deepcopy
import unittest

import echo_modes as modes
from test_echo import trial


class Modes(unittest.TestCase):
    def setUp(self):
        self.rows = [trial(c) for c in modes.schedule()]

    def test_two_rotations_and_independent_controls(self):
        results = modes.grades(self.rows,[])
        self.assertEqual(len(results),32)
        self.assertTrue(all(r["status"]=="PASS" for r in results))
        self.assertEqual(sum(r["retries"] for r in results),24)
        self.assertEqual({(r["case"],r["mode"],r["round"]) for r in results},
                         {(name,mode,rnd) for name in modes.replay.STEPS for mode in modes.MODES for rnd in (1,2)})
        self.assertTrue(all(a["mode"] != b["mode"] for a,b in zip(results,results[16:])))
        self.rows[0]["stdout"] = ""
        blocked = [r for r in modes.grades(self.rows,[]) if r["status"] == "BLOCKED"]
        self.assertEqual(len(blocked),7)
        self.assertEqual({(r["mode"],r["round"]) for r in blocked},{("default",1)})

    def test_cross_campaign_copy_and_substitution(self):
        with self.assertRaisesRegex(ValueError,"reused"):
            modes.grades(self.rows,[deepcopy(self.rows[1])])
        for change in (dict(slot=7),dict(mode="default"),dict(actor="coaptic"),
                       dict(receipts=self.rows[0]["receipts"])):
            rows = deepcopy(self.rows)
            rows[1].update(change)
            with self.assertRaises(ValueError):
                modes.grades(rows,[])

    def test_missing_challenge_not_an_automatic_success(self):
        item = self.rows[-1]
        item["events"] = item["events"][:1]
        item["stdout"] = f'RESULT 129 {item["receipts"][0].encode().hex()}\n'.encode().hex()
        result = modes.grades(self.rows,[])[-1]
        self.assertEqual((result["status"],result["replies"],result["retries"]),("PARTIAL",1,0))
