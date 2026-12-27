"""The errata snapshot is an input to review, never execution evidence."""
import json
import unittest
from hashlib import sha256
from unittest.mock import patch

import audit_errata as audit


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
