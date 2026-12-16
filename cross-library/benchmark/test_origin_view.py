"""Review the envelope independently of the original value decoder."""
import unittest

import origin_view as view
import origin_oracle as rules
from test_origin_oracle import event, reply, sent
import wire


def evaluate(name, frames, initial="PARTIAL", unresolved=()):
    status=dict(verdict=initial, reason="Original observation", unresolved=unresolved)
    return view.envelope(event(name,frames),status)


class OriginReview(unittest.TestCase):
    def test_reserved_value_cannot_hide_a_matching_code(self):
        name = "block-seven"
        raw = reply(name,69,wire.LARGE_BODY,options=bytes.fromhex("486c617267652d7631812ab107"))
        self.assertEqual(rules.inspect(name,sent(name),[raw])[0],"PARTIAL")
        corrected = evaluate(name,[raw])
        self.assertTrue(corrected["changed"])
        self.assertEqual((corrected["original"],corrected["verdict"]),("PARTIAL","FAIL"))
        self.assertEqual(corrected["codes"],["2.05"])
        self.assertIn("SZX 7",corrected["findings"][0])
        self.assertEqual((corrected["sender_verdict"],corrected["sender_markers"]),("FAIL",["7959-525-1"]))
        self.assertEqual(view.options(raw,8),[(4,b"large-v1"),(12,b"*"),(23,b"\x07")])
        self.assertFalse(evaluate(name,[raw],unresolved=["block-control"])["changed"])
        for wrong in [raw[:2]+b"zz"+raw[4:],raw[:4]+b"fake"+raw[8:]]:
            judgement=evaluate(name,[wrong])
            self.assertFalse(judgement["changed"])
            self.assertFalse(judgement["findings"])

    def test_critical_echo_is_an_additional_sender_finding(self):
        name="critical-con"
        raw=reply(name,130,b"Bad Option",options=bytes.fromhex("e1fcdc01"))
        self.assertEqual(view.options(raw,8),[(65001,b"\x01")])
        result=evaluate(name,[raw])
        self.assertEqual(result["duty"],"Required 4.02 · observed 4.02")
        self.assertFalse(result["changed"])
        self.assertIn("undefined option 65001",result["findings"][0])
        self.assertEqual((result["sender_verdict"],result["sender_markers"]),("FAIL",["7252-2039-1"]))
        self.assertFalse(evaluate(name,[reply(name,130,b"")])["findings"])

    def test_uncorrelated_or_ambiguous_evidence(self):
        case="critical-con"
        for packets in [[],[reply(case),reply(case,130,b"")]]:
            self.assertFalse(evaluate(case,packets)["changed"])
        raw=bytes.fromhex("50856706")
        self.assertFalse(evaluate("empty-non",[raw])["codes"])
        original=dict(verdict="PARTIAL",reason="Open",unresolved=[])
        for change in (dict(source_match=False), dict(ns=10**12)):
            ev=event(case,[reply(case)])
            ev["rx"][0].update(change)
            self.assertFalse(view.envelope(ev,original)["changed"])

    def test_no_missing_or_reserved_options(self):
        for fragment in ["ff","ff00ff", "f0", "ef", "e1fc", "e1fcdc", "d1", "1f"]:
            if fragment == "ff00ff":
                self.assertEqual(view.options(bytes.fromhex(fragment),0),[])
                continue
            with self.assertRaises(ValueError):
                view.options(bytes.fromhex(fragment),0)

    def test_missing_or_altered_origin_data(self):
        self.assertEqual(view.MARKERS.keys(),rules.CASES.keys())
        for value in [dict(), dict(sha256=view.FINISH, plan=dict(observer=view.OBSERVER), runs=[])]:
            with self.assertRaisesRegex(ValueError,"unreviewed origin"):
                view.check(value)
