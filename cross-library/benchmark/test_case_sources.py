"""Source traceability must never make an incomplete execution look complete."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import case_sources as source
import errata_review as errata
import source_view
import existing
import lowpan_cases


def fixture():
    basis = source.current()
    facts=existing.fixtures()
    rows = [{"id":key,**facts[key]} for key in basis["plug"]]
    for row in rows:
        if row["group"]=="6LoWPAN":
            row["cells"]=[["NOT TESTED","6LoWPAN transport is outside these harnesses."] for _ in range(4)]
    rules = {key: {"role": item["role"]} for key, item in basis["cases"].items()}
    return dict(basis=basis, plug=dict(rows=rows), common={"trial": {"rules": rules}})


class Register(unittest.TestCase):
    def test_sections_and_historical_scope(self):
        basis = source.current()
        self.assertEqual((34, 191, 30, 88), tuple(len(basis[k]) for k in ("originals", "headings", "cases", "plug")))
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
            self.assertTrue({"4944/9","4944/3"}<=set(td[f"TD_6LoWPAN_FORMAT_{n:02}"]))
        for n in (4, 5, 6, 7):
            self.assertTrue({"7250/7", "7251/2"} <= set(td[f"TD_COAP_DTLS_{n:02}"]))
        self.assertIn("7641/4.5.1", td["TD_COAP_OBS_11"])
        self.assertIn("7641/3.3.1", td["TD_COAP_OBS_04"])
        self.assertIn("16-bit short", errata.TRANSPORT_REVIEW["6194"])
        self.assertIn("0xC0AE", source_view.DTLS)
        self.assertIn("19 and 20", source_view.DTLS)

    def test_link_projection(self):
        doc=fixture()
        source_view.check(doc)
        rows={r["case"].removeprefix("TD_6LoWPAN_"):r for r in source_view.link_rows(doc)}
        self.assertEqual(len(rows),29)
        self.assertEqual({r["status"] for r in rows.values()},{"NOT TESTED"})
        self.assertEqual(len({r["descriptor"] for r in rows.values()}),29)
        self.assertIn("301 bytes",rows["FORMAT_03"]["stimulus"])
        self.assertIn("1280 bytes",rows["FORMAT_04"]["stimulus"])
        self.assertIn("EUT2 sends the reply",rows["FORMAT_04"]["oracle"])
        self.assertIn("0xffff",rows["FORMAT_06"]["oracle"])
        self.assertIn("mesh",rows["FORMAT_05"]["limits"])
        self.assertIn("5683",rows["HC_06"]["oracle"])
        self.assertIn("61616",rows["HC_07"]["oracle"])
        self.assertIn("63 in-line",rows["HC_03"]["oracle"])
        self.assertIn("CID clear",rows["ND_HC_02"]["oracle"])
        self.assertIn("CID set",rows["ND_HC_04"]["oracle"])
        self.assertIn("interruption",rows["ND_05"]["limits"])
        self.assertTrue(all(r["sha256_lf"]==lowpan_cases.PIN for r in rows.values()))

    def test_link_procedures(self):
        doc=fixture()
        review=doc["basis"]["link"]
        rows={r["case"].removeprefix("TD_6LoWPAN_"):r for r in source_view.link_rows(doc)}
        for tag in ("FORMAT_05","FORMAT_06"):
            for term in ("0xffff","0x41","both directions","receipt by EUT1","unchanged echo data"):
                self.assertIn(term,rows[tag]["oracle"])
        for tag in ("ND_01","ND_02","ND_06","ND_07"):
            self.assertIn("compression enabled",rows[tag]["setup"])
            self.assertIn("router sends a four-byte",rows[tag]["stimulus"])
            for term in ("L clear","ARO and SLLAO","status zero","host-to-router","IPHC"):
                self.assertIn(term,rows[tag]["oracle"])
            for section in ("6775 §5.5","6282 §3.1.1"):
                self.assertIn(section,rows[tag]["sections"])
        for n in range(1,5):
            case=f"ND_HC_{n:02}"
            self.assertIn("6775 §5.4.2",rows[case]["sections"])
            for term in ("decompression only","send permission","zero-lifetime"):
                self.assertIn(term,rows[case]["limits"])
            steps=review["steps"]["TD_6LoWPAN_"+case]
            self.assertEqual([s["kind"] for s in steps if "CID" in s["text"]],
                             ["Feature" if n<3 else "Check"]*2)
        actual=list(source_view.link_steps(doc))
        self.assertEqual(len(actual),390)
        self.assertEqual(len({r["line"] for r in actual}),390)
        self.assertEqual(len({r["group_line"] for r in actual}),306)
        self.assertEqual(sum(r["alias_line"] is not None for r in actual),28)
        self.assertEqual(sum("EUT1 correctly fragments the Echo Reply" in r["text"] for r in actual),2)
        doc["basis"]["link"]["steps"]["TD_6LoWPAN_HC_08"][0]["text"]="substitution"
        with self.assertRaisesRegex(ValueError,"different requirement"):
            source_view.check(doc)

    def test_link_slots_and_source(self):
        for index in range(4):
            doc=fixture()
            row=next(r for r in doc["plug"]["rows"] if r["group"]=="6LoWPAN")
            row["cells"][index][0]="PASS"
            with self.assertRaisesRegex(ValueError,"link claim"):
                source_view.check(doc)
        for change in (dict(group="CORE"),dict(line=0),dict(reference="elsewhere"),dict(cells=[])):
            doc=fixture()
            next(r for r in doc["plug"]["rows"] if r["group"]=="6LoWPAN").update(change)
            with self.assertRaisesRegex(ValueError,"link"):
                source_view.check(doc)
        doc=fixture()
        doc["basis"]["link"]["cases"]["TD_6LoWPAN_FORMAT_03"]["oracle"]="other"
        with self.assertRaisesRegex(ValueError,"different requirement"):
            source_view.check(doc)
        with TemporaryDirectory() as folder:
            path=Path(folder)/"copy.yml"
            raw=lowpan_cases.SOURCE.read_bytes().replace(b"\r\n",b"\n")
            path.write_bytes(raw.replace(b"\n",b"\r\n"))
            with patch.object(lowpan_cases,"SOURCE",path):
                lowpan_cases.current()
                path.write_bytes(raw.replace(b"301 bytes",b"300 bytes"))
                with self.assertRaisesRegex(ValueError,"link description"):
                    lowpan_cases.current()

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
