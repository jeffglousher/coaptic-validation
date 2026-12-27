"""Adversarial datagrams for the independent UDP wire oracle."""

import unittest

import wire


class WireTests(unittest.TestCase):
    def test_control_messages(self):
        for kind in (wire.ACK, wire.CON, wire.RST):
            raw = wire.header(kind, 0, wire.REQUEST_MID)
            self.assertEqual(wire.decode(raw).code, 0)
        for encoded in ("5100124200", "50001242", "6000124200", "70011242",
                        "60011242", "40201242", "40e11242"):
            with self.subTest(encoded=encoded), self.assertRaises(wire.Mismatch):
                wire.decode(bytes.fromhex(encoded))

    def test_invalid_options_cannot_hide_behind_correct_payload(self):
        for options in (
            b"\xc0\x00",           # duplicate Content-Format
            b"\xc3\x00\x00\x00",   # overlong Content-Format
            b"\x40",               # zero-length ETag
            b"\x41x\x01y",         # two ETags on a response
            b"\xd0\x06",           # critical option 19 outside the profile
            b"\xe0\xff\xff",       # option number overflows the registry
            b"\xb4test",           # Uri-Path in response
        ):
            raw = wire.response(wire.ACK, 69, wire.REQUEST_MID, wire.REQUEST_TOKEN,
                                b"qualification", options=options)
            with self.subTest(options=options), self.assertRaises(wire.Mismatch):
                wire.decode(raw)

    def test_repeated_path_and_unknown_elective(self):
        raw = wire.request("nested/test", extra_options=b"\x70")
        self.assertEqual(wire.decode(raw).options, [(11, b"nested"), (11, b"test"), (18, b"")])

    def test_request_tags_and_block2_reduction(self):
        options = wire.block2_option(0, False, 6, previous=11) + b"\xe1\0\0a\x01b"
        request = wire.decode(wire.request("large", extra_options=options))
        self.assertEqual(request.options[-2:], [(292, b"a"), (292, b"b")])
        self.assertEqual(wire.block2(request), (0, False, 6))
        reply = wire.response(wire.ACK, 69, request.mid, request.token,
                              b"x" * 64, options=wire.block2_option(0, True, 2))
        self.assertEqual(wire.block2(wire.decode(reply)), (0, True, 2))

    def test_block_size_examples(self):
        # RFC 7959 section 3, erratum 7523. Figures use byte counts in
        # the third field. The wire carries the exponent (low three bits).
        reply = wire.response(wire.ACK, 69, wire.REQUEST_MID, wire.REQUEST_TOKEN,
                              b"x" * 32, options=bytes.fromhex("d10a21"))
        self.assertEqual(wire.block2(wire.decode(reply)), (2, False, 1))
        self.assertEqual(wire.block2_option(2, False, 1), bytes.fromhex("d10a21"))
        for exponent, size in enumerate((16, 32, 64, 128, 256, 512, 1024)):
            option = bytes([0xd1, 10, 8 + exponent])
            for length in (size - 1, size, size + 1):
                packet = wire.response(wire.ACK, 69, wire.REQUEST_MID, wire.REQUEST_TOKEN,
                                       b"x" * length, options=option)
                with self.subTest(exponent=exponent, length=length):
                    if length == size:
                        self.assertEqual(wire.block2(wire.decode(packet)), (0, True, exponent))
                    else:
                        with self.assertRaises(wire.Mismatch):
                            wire.decode(packet)

    def test_block2_outside_block_case(self):
        for option in (b"\xc1\x08", b"\xc1\x07", b"\xc0\x00", b"\xc4\0\0\0\0"):
            with self.subTest(option=option), self.assertRaises(wire.Mismatch):
                wire.decode(wire.request("test", extra_options=option))
        option = wire.block2_option(0, True, 0)
        for length in (0, 13, 17):
            with self.subTest(length=length), self.assertRaises(wire.Mismatch):
                wire.decode(wire.response(wire.ACK, 69, wire.REQUEST_MID, wire.REQUEST_TOKEN,
                                          b"x" * length, options=option))
        raw = wire.response(wire.ACK, 69, wire.REQUEST_MID, wire.REQUEST_TOKEN,
                            b"x" * 16, options=option)
        self.assertEqual(wire.block2(wire.decode(raw)), (0, True, 0))


if __name__ == "__main__":
    unittest.main()
