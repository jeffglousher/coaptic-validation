"""Adversarial wire responses for the compact discovery profile."""
from itertools import permutations
import unittest

from discovery import check_discovery
import wire


LINKS = (b"</test>", b"</large>", b"</nested/test>")
BODY = b",".join(LINKS)
FORMAT = b"\xc1\x28"


def check(body=BODY, options=FORMAT, code=69):
    packet = wire.response(wire.ACK, code, wire.REQUEST_MID, wire.REQUEST_TOKEN, body, options)
    check_discovery(wire.decode(packet))


class DiscoveryTests(unittest.TestCase):
    def test_order_and_optional_discovery_link(self):
        for extra in ((), (b"</.well-known/core>;ct=40",), (b'</.well-known/core>;ct="40"',)):
            for order in permutations(LINKS + extra):
                check(b",".join(order))
        check(options=b"\xc2\x00\x28")
        check(options=FORMAT + wire.block2_option(0, False, 2, previous=12))

    def test_response_metadata(self):
        with self.assertRaises(wire.Mismatch):
            check(code=132)
        for options in (b"", b"\xc1\x2a", FORMAT + b"\x01\x28",
                        FORMAT + wire.block2_option(0, False, 0, previous=12),
                        FORMAT + wire.block2_option(1, False, 2, previous=12)):
            with self.subTest(options=options), self.assertRaises(wire.Mismatch):
                check(options=options)
        # A syntactically valid 64-byte non-final fragment cannot complete discovery.
        with self.assertRaisesRegex(wire.Mismatch, "incomplete discovery"):
            check(BODY.ljust(64), FORMAT + wire.block2_option(0, True, 2, previous=12))

    def test_missing_duplicate_or_malformed_links(self):
        for body in (b"", b"</test>,</large>", BODY + b",</large>", BODY + b",",
                     BODY + b",</other>", BODY[:-1], BODY + b"\x00", BODY + b"\xff",
                     BODY.replace(b",", b", "), BODY.replace(b"/large", b"/large?x"),
                     BODY.replace(b"/test>", b"/test/>"),
                     BODY.replace(b"</large>", b"<coap://example.org/large>")):
            with self.subTest(body=body), self.assertRaises(wire.Mismatch):
                check(body)

    def test_attributes_cannot_substitute_targets(self):
        for body in (b'</test>;title="</nested/test>,</large>"',
                     b'</test>,</large>,</other>;title="</nested/test>"',
                     BODY + b';anchor="/elsewhere"', BODY + b';rel="alternate"',
                     BODY + b";ct=40", BODY + b",</.well-known/core>",
                     BODY + b",</.well-known/core>;ct=42",
                     BODY + b",</.well-known/core>;ct=40;ct=40",
                     BODY + b',</.well-known/core>;ct="40 42"',
                     BODY + b',</.well-known/core>;ct=40,</.well-known/core>;ct="40"'):
            with self.subTest(body=body), self.assertRaises(wire.Mismatch):
                check(body)


if __name__ == "__main__":
    unittest.main()
