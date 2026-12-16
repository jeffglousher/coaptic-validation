"""Counterexamples for the independent origin error-body reader."""
import unittest

import origin_problems as problems
from test_origin_oracle import reply
from test_origin_view import evaluate

SAMPLE=bytes.fromhex("a3206a426164204f7074696f6e2318822719fde9")


def inspect(body,code=130):
    return problems.inspect(0,code,[(12,b"\x01\x01")],body)


class DiagnosticTests(unittest.TestCase):
    def test_matching_origin_code_and_optional_fields(self):
        report=inspect(SAMPLE)
        self.assertEqual((report["scope"],report["response_code"],report["title_bytes"],
                          report["option_numbers"]),("Match",130,10,[65001]))
        self.assertEqual(inspect(SAMPLE,128)["scope"],"Mismatch")
        self.assertEqual(inspect(bytes.fromhex("a127820102"))["option_numbers"],[1,2])
        self.assertEqual(inspect(bytes.fromhex("a127820102"))["scope"],"Absent")
        self.assertEqual(inspect(bytes.fromhex("a13803190082"))["scope"],"Match")

    def test_no_guesses_for_unsupported_or_malformed_bodies(self):
        for bad in [SAMPLE[:-1],SAMPLE+b"\x00",b"\xa0",bytes.fromhex("a123190100"),
                    bytes.fromhex("a223188238031882"),bytes.fromhex("a12061ff"),
                    bytes.fromhex("a1278101"),bytes.fromhex("a12780"),bytes.fromhex("a127")]:
            self.assertEqual(inspect(bad)["scope"],"Invalid")
        for other in ["bf231882ff","a120d8268262656e60","a12800","a1279821"]:
            self.assertEqual(inspect(bytes.fromhex(other))["scope"],"Unresolved")
        for options in [[(12,b""),(12,b"")],[(12,b"\x01\x01"),(23,b"\x08")],
                        [(31,b"")],[(12,b"\x2a")],[(12,b"abc")]]:
            self.assertEqual(problems.inspect(0,130,options,SAMPLE)["scope"],"Unresolved")

    def test_framing_and_identity_precede_decoding(self):
        case="critical-con"
        # A 0xff option byte precedes the actual payload marker.
        packet=reply(case,130,SAMPLE,options=bytes.fromhex("41ff820101"))
        other=packet[:4]+b"nope"+packet[8:]
        row=evaluate(case,[other,packet],"FAIL")
        self.assertEqual(row["verdict"],"FAIL")
        self.assertEqual(len(row["diagnostics"]),1)
        self.assertEqual(row["diagnostics"][0]["arrival"],1)
        self.assertEqual(row["diagnostics"][0]["scope"],"Match")
        self.assertFalse(evaluate(case,[reply(case,69,SAMPLE,options=b"\xc2\x01\x01")])["diagnostics"])

    def test_format_zero_is_distinct_from_default_text(self):
        first=problems.inspect(0,130,[],b"Bad Option")
        second=problems.inspect(0,130,[(12,b"")],b"unknown critical option(s): 65001")
        self.assertIsNone(first["content_format"])
        self.assertEqual(second["content_format"],0)
        self.assertIn("does not name",first["detail"])
        self.assertIn("65001",second["detail"])
        self.assertEqual(first["marker"],"7252-2252-1")
        self.assertFalse(second["marker"])
        self.assertEqual(problems.inspect(0,128,[],b"")["scope"],"Empty")


if __name__=="__main__":
    unittest.main()
