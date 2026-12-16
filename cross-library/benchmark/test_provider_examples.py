"""Reject substituted records and preserve package, component and endpoint boundaries."""
from copy import deepcopy
import unittest

import current_explorer
import current_report
import current_ledger
import provider_examples as examples


class PackageHistory(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = examples.collect(current_report.PIN)

    def test_mixed_event_order_is_not_catalog_order(self):
        d = self.data
        examples.check(d,current_report.PIN)
        rows = list(examples.export(d))
        self.assertEqual(len(rows),13)
        self.assertEqual(len({(r["provider"],r["start_event"]) for r in rows}),13)
        self.assertEqual([(r["test"],r["start_event"]) for r in rows[-2:]],[("TestTrace1",3),("TestTrace2",1)])
        self.assertIn("unchecked",rows[-1]["limitation"])
        self.assertIn("freshness",rows[9]["limitation"])
        self.assertIn("HKDF",rows[0]["limitation"])
        self.assertIn("client derivation",rows[0]["profile"])
        self.assertIn("server derivation",rows[1]["profile"])

    def test_no_endpoint_or_other_implementation_credit(self):
        rows = list(examples.trials(self.data,current_ledger.entry))
        self.assertEqual(len({r["pointer"] for r in rows}),13)
        self.assertFalse(any(r["client"] or r["server"] or r["coaptic_core"] for r in rows))
        self.assertTrue(all(r["role"] == "provider" for r in rows))
        self.assertEqual(current_explorer.library_revisions(rows[12]),[examples.upstream.VERSIONS["edhoc"]])
        self.assertIn('value="provider"',current_explorer.filters(rows))
        self.assertIn("providers.csv",examples.render(self.data,current_report.table,current_report.verdict))

    def test_rejects_reused_event_and_mismatched_result(self):
        for field,value in (("terminal_event",3),("verdict","FAIL"),("provider","go-coap"),("index",False)):
            changed = deepcopy(self.data)
            changed["rows"][1][field] = value
            with self.assertRaises(ValueError):
                examples.check(changed,current_report.PIN)
        changed = deepcopy(self.data)
        del changed["acquisition"]["jobs"]["edhoc"]["events"][2]
        with self.assertRaises(ValueError):
            examples.check(changed,current_report.PIN)


if __name__ == "__main__":
    unittest.main()
