"""The archived upload-1 run is test input only. Live collection is never invoked."""
from copy import deepcopy
from pathlib import Path
import unittest

from current_report import table, txt, verdict
import current_upload_view as view
import upload_campaign as campaign
import upload_matrix as u
from release_progress import pinned


class UploadView(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path = Path(__file__).parent/"evidence/windows-20261211/extended/upload-1.json"
        cls.record = pinned("upload-1", path.read_bytes())
        campaign.verify(cls.record)
        cls.html = view.render(cls.record, txt, verdict, table)

    def test_complete_roster_and_sources(self):
        self.assertIn("30 directions · 24 PASS · 6 FAIL", self.html)
        self.assertIn("10 controls · 6 PASS · 4 FAIL", self.html)
        self.assertEqual(self.html.count("<tr>"), 42)
        self.assertEqual(self.html.count('data-grade="PASS"'), 30)
        self.assertEqual(self.html.count('data-grade="FAIL"'), 10)
        for index, pair in enumerate(u.plan()):
            self.assertIn(f"#/uploads/{index}</details>", self.html)
            row = self.record["uploads"][index]
            self.assertEqual(pair, (row["client"], row["server"]))
            self.assertIn(txt(row["result"]["reason"]), self.html)
        for name, version in u.VERSIONS.items():
            self.assertIn(name+" "+version.removeprefix(name+" "), self.html)
            for mode in ("stable", "rotating"):
                self.assertIn(f"#/isolation/{name}/{mode}", self.html)
        for ref in u.POLICY["rfc"]+campaign.TAG["rfc"]:
            self.assertIn(ref, self.html)
        for field in ("suite", "core"):
            self.assertIn(self.record[field], self.html)

    def test_receipt_effect_and_tag_failures_remain_distinct(self):
        rows = self.html.split("<tr>")
        receipt, = [r for r in rows if "client completion" in r]
        self.assertIn("after 2.04 and one verified server effect", receipt)
        self.assertIn("<td>0,0,1</td>", receipt)
        self.assertIn("No effect probe", self.html)
        self.assertEqual(self.html.count("15 mismatches"), 5)
        self.assertEqual(self.html.count("30 mismatches"), 2)
        for row in rows:
            if "#/isolation/libcoap/" in row:
                self.assertIn("no final response to separate ACK", row)
                self.assertIn("<td>0,0,1,2</td>", row)
                self.assertIn("No verified reply", row)
            if "#/isolation/coap-rs/" in row:
                self.assertIn("<td>2.04</td>", row)
                self.assertIn("<td>0,1,1,2</td>", row)
                self.assertIn("after B unexpected response payload or effect", row)

    def test_reject_mixed_profile_and_missing_rows(self):
        for change in (lambda d: d["policy"].update(deadline_ms=1),
                       lambda d: d["uploads"].pop(),
                       lambda d: d["isolation"]["coaptic"].pop("stable")):
            doc = deepcopy(self.record)
            change(doc)
            with self.assertRaises(ValueError):
                view.render(doc, txt, verdict, table)

    def test_capacity_refusal_is_partial_and_diagnostics_are_escaped(self):
        doc = deepcopy(self.record)
        doc["isolation"]["coaptic"]["stable"]["result"].update(status="PARTIAL", wrong_tag_response=163)
        doc["uploads"][0]["result"].update(status="FAIL", reason="<peer output>")
        html = view.render(doc, txt, verdict, table)
        self.assertIn("Capacity refusal", html)
        self.assertIn("<td>5.03</td>", html)
        self.assertIn('data-grade="PARTIAL"', html)
        self.assertNotIn("<peer output>", html)
        self.assertIn("&lt;peer output&gt;", html)


if __name__ == "__main__":
    unittest.main()
