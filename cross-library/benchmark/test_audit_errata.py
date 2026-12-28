"""The errata snapshot is an input to review, never execution evidence."""
import json
import unittest
from hashlib import sha256
from unittest.mock import patch

import audit_errata as audit
import audit_sources as sources


def encoded(rows):
    return json.dumps(rows).encode()


def example():
    row = dict(zip(audit.FIELDS, ("RFC7252", "4949", "Verified", "5.10.7", "Technical", None)))
    row.update(orig_text="a", correct_text="b", notes="γ", submitter_name="not exported")
    projected = {k: row[k] for k in audit.FIELDS}
    projected["content_sha256"] = sha256('["a","b","γ"]'.encode()).hexdigest()
    extra = dict(row, **{"doc-id": "RFC99999", "errata_id": "100"})
    data = encoded([row, extra])
    return dict(items=[projected], scope=["RFC7252"], sha256=sha256(data).hexdigest(),
                bytes=len(data)), [row, extra]


class OriginalSources(unittest.TestCase):
    def test_catalog_preserves_workloads_and_link_layer_scope(self):
        index, scheduled = sources.catalog()
        self.assertEqual(len(scheduled), 177)
        self.assertEqual(len(index["profiles"]), 14)
        self.assertEqual(len({name for name, _, _ in scheduled}), 59)
        self.assertEqual(sum(k.startswith("TD_6LoWPAN_") for k in index["plug"]), 29)
        self.assertEqual({k for k, v in index["cases"].items() if not v["refs"]}, {"R-CAPACITY", "R-SOAK"})
        with patch.object(sources, "MAP_PIN", "c"*64), self.assertRaisesRegex(ValueError, "different standards"):
            sources.catalog()

    def test_reject_missing_citation_or_substituted_direction(self):
        cases = json.loads((sources.HERE / "cases.json").read_bytes())
        get = next(c for c in cases["cases"] if c["id"] == "P-GET")
        get["also"].pop()
        read = sources.Path.read_bytes
        with patch.object(sources.Path, "read_bytes",
                          lambda p: encoded(cases) if p.name == "cases.json" else read(p)):
            with self.assertRaisesRegex(ValueError, "catalog citations"):
                sources.catalog()

        entries = sources.schedule()
        rows = entries["CORE"]
        rows[0] = (rows[0][0], "coap-rs", "coap-rs")
        self.assertEqual(len({r for group in entries.values() for r in group}), 177)
        with patch.object(sources, "schedule", return_value=entries), self.assertRaisesRegex(ValueError, "schedule"):
            sources.catalog()

    def test_changed_description_and_case_body_require_review(self):
        read = sources.Path.read_text
        with patch.object(sources.Path, "read_text", lambda p, **kw: read(p, **kw) + "edited"):
            with self.assertRaisesRegex(ValueError, "Plugtest text"):
                sources.catalog()
        cases = json.loads((sources.HERE / "cases.json").read_bytes())
        cases["cases"][0]["expect"] = "edited"
        raw = sources.Path.read_bytes
        with patch.object(sources.Path, "read_bytes",
                          lambda p: encoded(cases) if p.name == "cases.json" else raw(p)):
            with self.assertRaisesRegex(ValueError, "case definitions"):
                sources.catalog()

    def test_marker_coordinates_and_wrapped_negation(self):
        lines = ["1.  Section", " MUST NOT go, but MAY retry. SHALL", " NOT pass.", " NOT", " RECOMMENDED",
                 " SHOULD", "", " NOT across paragraphs.", " MUSTNOTE", "2.1.  Next", " REQUIRED."]
        headings, hits = sources.scan("7252", lines)
        self.assertEqual(hits[:3], [("7252-2-1", "7252/1", 2, "MUST NOT"), ("7252-2-2", "7252/1", 19, "MAY"),
                                   ("7252-2-3", "7252/1", 30, "SHALL NOT")])
        self.assertEqual([r[-1] for r in hits[3:]], ["NOT RECOMMENDED", "SHOULD", "REQUIRED"])
        self.assertEqual(sources.bounds("7252/1", headings, len(lines)), (1, 9))

    def test_require_unique_heading_within_right_document(self):
        headings = {"1/1": [2], "1/1.1": [10], "2/1": [5], "2/B": [12, 15]}
        self.assertEqual(sources.bounds("1/1", headings, 27), (2, 9))
        self.assertEqual(sources.bounds("1/1.1", headings, 27), (10, 27))
        for ref in ("2/B", "1/1.10", "1/B"):
            with self.assertRaisesRegex(ValueError, "ambiguous"):
                sources.bounds(ref, headings, 27)

    def test_require_a_unique_original_inside_the_section(self):
        lines = ["1.  Section", "Original", "statement here.", "2. Other", "Original statement here."]
        self.assertEqual(sources.locate("1", "Original statement", lines, 1, 3), [[2, 3]])
        for quote, stop in [("Original", 5), ("statement", 2), ("original", 3), ("", 2)]:
            with self.assertRaises(ValueError):
                sources.locate("1", quote, lines, 1, stop)
        with self.assertRaises(ValueError):
            sources.locate("8589", "Original statement", lines, 1, 3)
        with self.assertRaises(ValueError):
            sources.locate("8433", "X"*102 + "end", ["X"*102 + "changed gap end"], 1, 1)

    def test_keep_passage_distinct_from_application_of_correction(self):
        status = {"section": "6655/3", "spans": [[190, 191]], "overlapping": ["passage"],
                  "explicit": ["6655-187-1"], "review": "Check order."}
        record = dict(scope=sources.SCOPE, sections={"6655/3": dict(placement="Exact section", first=183, last=202,
                      cases=[], plug=[], profiles=[], broader=[])}, positions={}, verified={"3761": status},
                      cases={}, feed_sha256="4"*64)
        for name, line, word, eid, overlap in [("passage", 190, "", None, ["3761"]),
                                              ("6655-187-1", 187, "MAY", "3761", [])]:
            record["positions"][name] = dict(section="6655/3", first=line, last=line, term=word, column=None,
                                              correction=eid, overlap=overlap)
        output = sources.render(record)
        self.assertEqual(json.loads(output["record.json"]), record)
        self.assertEqual(sources.render(json.loads(output["record.json"])), output)
        self.assertIn("190\u2013191".encode(), output["summary.md"])
        self.assertIn(b",187,187,,MAY,3761,,", output["positions.csv"])
        self.assertIn(b",190,190,,,,3761,", output["positions.csv"])


class ErrataTests(unittest.TestCase):
    def test_snapshot(self):
        doc = audit.reviewed()
        self.assertEqual(34, len(doc["scope"]))
        self.assertIn("RFC9177", doc["scope"])
        self.assertEqual(71, len(doc["items"]))
        self.assertEqual(20, sum(r["errata_status_code"] == "Verified" for r in doc["items"]))
        reports = {r["errata_id"]: r for r in doc["items"]}
        for key, section in (("9435", "5.6.1"), ("9436", "3.4.3")):
            row = reports[key]
            self.assertEqual((row["doc-id"], row["section"], row["errata_status_code"]),
                             ("RFC8949", section, "Reported"))
            self.assertTrue(row["review"])
        for row in doc["items"]:
            self.assertLessEqual(row.keys(), set(audit.FIELDS) | {"review", "content_sha256"})

    def test_review_notes_for_all_statuses(self):
        for status in ("Verified", "Reported", "Held for Document Update", "Rejected"):
            row = {"errata_id": "99", "errata_status_code": status}
            with self.subTest(status=status):
                for invalid in (None, False, " ", "one|two", "first\nsecond"):
                    with self.assertRaisesRegex(ValueError, "review for 99"):
                        audit.check_notes([dict(row, review=invalid)])
                audit.check_notes([dict(row, review="Reviewed for this role.")])
        with self.assertRaisesRegex(ValueError, "unknown"):
            audit.check_notes([dict(row, errata_status_code="Pending", review="Reviewed.")])

    def test_markdown_binds_each_note_and_original(self):
        doc = audit.reviewed()
        report = audit.markdown(doc)
        rows = [line.split(" | ") for line in report.splitlines() if line.startswith("[RFC ")]
        self.assertEqual(len(doc["items"]), len(rows))
        by_id = {r["errata_id"]: r for r in doc["items"]}
        for source, link, status, note in rows:
            key = link.split("]")[0][1:]
            row = by_id.pop(key)
            self.assertEqual(link, f"[{key}](https://www.rfc-editor.org/errata/eid{key})")
            self.assertIn("/rfc/" + row["doc-id"].lower() + ".html", source)
            self.assertEqual((status, note), (row["errata_status_code"], row["review"]))
        self.assertFalse(by_id)
        for suffix in ("4861.html#page-89", "4861.html#page-94", "8505.html)",
                       "9528.html#appendix-C.2", "9175.html#section-2.4"):
            self.assertIn("/rfc/rfc" + suffix, report)
        self.assertEqual(report, audit.markdown(dict(doc, items=list(reversed(doc["items"])))))

    def test_drift(self):
        doc, rows = example()
        audit.compare(doc, encoded(rows), exact=True)
        for field in (*audit.FIELDS, "orig_text", "correct_text", "notes"):
            changed = {"doc-id": "RFC1234", "errata_id": "5000"}.get(field, "changed")
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "4949"):
                audit.compare(doc, encoded([dict(rows[0], **{field: changed}), rows[1]]))
        with self.assertRaisesRegex(ValueError, "4949"):
            audit.compare(doc, encoded(rows[1:]))
        with self.assertRaisesRegex(ValueError, "5010"):
            audit.compare(doc, encoded(rows + [dict(rows[0], errata_id="5010")]))
        with self.assertRaisesRegex(ValueError, "duplicate"):
            audit.compare(doc, encoded(rows + rows))
        for invalid in ("RFC09177", "RFC0", "RFC9177 ", "rfc9177"):
            malformed = dict(rows[0], **{"doc-id": invalid, "errata_id": "5010"})
            with self.subTest(doc=invalid), self.assertRaisesRegex(ValueError, "document identifier"):
                audit.compare(doc, encoded(rows + [malformed]))

    def test_live_scope_and_exact_archive(self):
        doc, rows = example()
        rows[1]["notes"] = "unrelated"
        rows[0]["submitter_name"] = "different"
        audit.compare(doc, encoded(rows))
        with self.assertRaisesRegex(ValueError, "different archived index"):
            audit.compare(doc, encoded(rows), exact=True)
        with patch.object(audit, "MAX_BYTES", 8), self.assertRaisesRegex(ValueError, "size"):
            audit.compare(doc, encoded(rows))

    def test_reject_missing_scope_and_changed_snapshot(self):
        with patch.object(audit, "documents", return_value=["RFC7252"]), self.assertRaisesRegex(ValueError, "scope"):
            audit.reviewed()
        with patch.object(audit, "SEAL", "0"*64), self.assertRaisesRegex(ValueError, "snapshot"):
            audit.reviewed()
