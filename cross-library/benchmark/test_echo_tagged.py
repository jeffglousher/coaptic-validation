"""Boundary tests using opaque values that contain tag-like suffixes."""
import unittest

import echo_tagged as tagged
from test_echo import trial


class TagTests(unittest.TestCase):
    def test_all_tag_lengths_before_and_after_echo(self):
        cases = [c for c in tagged.modes.schedule() if c["round"] == 1]
        for case in cases:
            row = trial(case)
            for i,e in enumerate(row["events"]):
                base = bytes.fromhex(e["rx"])
                self.assertEqual(tagged.separate(base),(base,None))
                for n in range(9):
                    header = bytes([0xd0+n,27]) if i else bytes([0xe0+n,0,12])
                    value = bytes(range(n))
                    packet = base+header+value
                    self.assertEqual(tagged.separate(packet),(base,value.hex()))
                    self.assertIsNotNone(tagged.accepted(packet,row,i,set()))
                    for extra in (b"\x00",b"\xffdata",b"\x01x"):
                        self.assertIsNone(tagged.separate(packet+extra)[1])
                        self.assertIsNone(tagged.accepted(packet+extra,row,i,set()))

    def test_suffix_inside_echo_and_reserved_length(self):
        prefix = bytes.fromhex("4102123401b6637265617465")
        tail = b"\xd4\x1btest"
        for data in (b"\xd8\xe4ab"+tail,b"\xdd\xe4\x00abcdefg"+tail,b"\xdf\xe4"+tail,
                     b"\xe9\0\x0c123456789",b"\xd8\xe4"+tail):
            self.assertEqual(tagged.separate(prefix+data),(prefix+data,None))

    def test_same_policy_for_both_modes(self):
        rows = [trial(c) for c in tagged.modes.schedule()]
        for row in rows:
            for i,e in enumerate(row["events"]):
                e["rx"] += ("d11b" if i else "e1000c")+"fe"
        results = tagged.grades(rows,{"rows":[]},{"rows":[]})
        self.assertTrue(all(r["status"]=="PASS" and set(r["tags"])=={"fe"} for r in results))
        rows[-1]["events"][1]["rx"] += "00"
        with self.assertRaises(ValueError):
            tagged.grades(rows,{"rows":[]},{"rows":[]})
