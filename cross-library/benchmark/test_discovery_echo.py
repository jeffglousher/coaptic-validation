"""Regression controls for RFC 8974 Section 2.2.2."""
import unittest

import extended_profile as wide
from test_progress import get


class TokenDiscovery(unittest.TestCase):
    def setUp(self):
        self.row = next(r for r in get("wide-1")["rows"]
                        if r["client"] == "libcoap" and r["server"] == "coaptic" and r["length"] == 32)

    def alter(self, event, code, wrong=False):
        raw = bytearray.fromhex(event["rx"])
        raw[1] = code
        if wrong:
            raw[36] ^= 1
        event["rx"] = event["returned"] = raw.hex()
        return wide.result(self.row)[0]

    def test_echo_on_error_still_demonstrates_recognition(self):
        for code in (128,163):
            with self.subTest(code=code):
                self.assertEqual(self.alter(self.row["events"][0],code), "PASS")

    def test_wrong_echo_rejected_on_discovery(self):
        self.assertEqual(self.alter(self.row["events"][0],128,True), "FAIL")

    def test_error_still_fails_application_get(self):
        self.assertEqual(self.alter(self.row["events"][1],163), "FAIL")

    def test_vector_source_not_transferable(self):
        import vector_cases
        from audit_release import load_archive
        base = load_archive()
        doc = get("vectors-1")
        vector_cases.verify(doc,base)
        with self.assertRaisesRegex(ValueError,"wrong profile"):
            vector_cases.verify(dict(doc,suite="1"*40),base)

    def test_archived_source_not_transferable(self):
        doc = get("wide-1")
        doc["suite"] = "f"*40
        with self.assertRaisesRegex(ValueError,"profile inputs"):
            wide.verify(doc)
