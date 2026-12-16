"""Source traceability must never make an incomplete execution look complete."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import case_sources as source
import errata_review as errata
import source_view


def fixture():
    basis = source.current()
    rows = [{"id": key} for key in basis["plug"]]
    rules = {key: {"role": item["role"]} for key, item in basis["cases"].items()}
    return dict(basis=basis, plug=dict(rows=rows), common={"trial": {"rules": rules}})


class Register(unittest.TestCase):
    def test_sections_and_historical_scope(self):
        basis = source.current()
        self.assertEqual((34, 184, 30, 88), tuple(len(basis[k]) for k in ("originals", "headings", "cases", "plug")))
        self.assertIn("#appendix-A.2", source.url("9528/A.2"))
        self.assertIn("#section-3.3.1", source.url("7641/3.3.1"))
        self.assertTrue(all(n > 0 for n in basis["headings"].values()))
        for record, pair in [(errata.current(), (25, 32)), (errata.expanded(), (34, 69))]:
            self.assertEqual(pair, (len(record["scope"]), len(record["items"])))
        self.assertEqual({"Verified": 20, "Reported": 26, "Held for Document Update": 16, "Rejected": 7},
                         errata.expanded()["counts"])

    def test_historical_conflicts(self):
        td = source.plug_rules()
        for n in range(1, 7):
            self.assertIn("7959/2.3", td[f"TD_COAP_BLOCK_{n:02}"])
        for n in (5, 6):
            self.assertIn("4944/9", td[f"TD_6LoWPAN_FORMAT_{n:02}"])
        for n in (4, 5, 6, 7):
            self.assertTrue({"7250/7", "7251/2"} <= set(td[f"TD_COAP_DTLS_{n:02}"]))
        self.assertIn("7641/4.5.1", td["TD_COAP_OBS_11"])
        self.assertIn("7641/3.3.1", td["TD_COAP_OBS_04"])
        self.assertIn("16-bit short", errata.TRANSPORT_REVIEW["6194"])
        self.assertIn("0xC0AE", source_view.DTLS)
        self.assertIn("19 and 20", source_view.DTLS)

    def test_missing_duplicate_and_substitution(self):
        source_view.check(fixture())
        for mutation in (
                lambda d: d["plug"]["rows"].pop(),
                lambda d: d["plug"]["rows"].__setitem__(1, d["plug"]["rows"][0]),
                lambda d: d["common"].clear(),
                lambda d: d["common"]["trial"]["rules"].pop("S-PERSISTENCE"),
                lambda d: d["common"]["trial"]["rules"]["P-GET"].update(role="other"),
                lambda d: d["basis"]["plug"]["TD_COAP_BLOCK_05"].clear(),
                lambda d: d["basis"]["cases"]["P-OBSERVE"].update(related=[]),
                lambda d: d["basis"]["originals"]["RFC7250"].update(sha256="0"*64)):
            doc = fixture()
            mutation(doc)
            with self.assertRaises(ValueError):
                source_view.check(doc)

    def test_altered_register_and_errata(self):
        with TemporaryDirectory() as folder:
            index = Path(folder)/"copy.json"
            index.write_bytes(source.INDEX.read_bytes().replace(b'"7252/4.2"', b'"7252/4.3"'))
            with patch.object(source, "INDEX", index), self.assertRaisesRegex(ValueError, "changed original"):
                source.current()
            record = json.loads((errata.HERE/errata.TRANSPORT).read_bytes())
            record["items"][0]["errata_status_code"] = "Verified"
            index.write_text(json.dumps(record), encoding="utf-8")
            with patch.object(errata, "TRANSPORT", index), self.assertRaisesRegex(ValueError, "changed transport"):
                errata.expanded()

    def test_toc_does_not_count_as_heading(self):
        with TemporaryDirectory() as folder, patch.object(errata, "expanded", return_value={"scope": ["RFC7252"]}), \
                patch.object(source, "references", return_value={"7252/4.2"}):
            path = Path(folder)/"rfc7252.txt"
            header = b"RFC 7252\n   4.2.  TOC\n\f\n"
            path.write_bytes(header)
            with self.assertRaisesRegex(ValueError, "heading"):
                source.file_index(path.parent)
            section = b"4.2.  Messages\n"
            path.write_bytes(header+section)
            self.assertEqual({"7252/4.2": 4}, source.file_index(path.parent)["headings"])
            path.write_bytes(header+section*2)
            with self.assertRaisesRegex(ValueError, "heading"):
                source.file_index(path.parent)


if __name__ == "__main__":
    unittest.main()
