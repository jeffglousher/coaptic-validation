"""Offline tests of Block1 response grading. No binary launches."""
from copy import deepcopy
import unittest

from block1_server import grade, schedule, LIMIT_NS
from wire import Mismatch


def ideal(mode):
    events = []
    for i, (raw, code, counts, block) in enumerate(schedule(mode)):
        n = raw[0] & 15
        ack = bytes([0x60+n, code]) + raw[2:4+n]
        if counts:
            ack += b"\xff" + counts
        elif code == 95:
            ack += b"\xd1\x0e" + bytes([block])
        events.append(dict(start=i * 3_000_000_000, sent=raw.hex(), timeout=False,
                           replies=[dict(ns=900, data=ack.hex())], elapsed=1000, ack=None))
    return events


class AtomicServer(unittest.TestCase):
    def test_reference(self):
        for mode, count in (("gap", 13), ("reduce", 17)):
            events = ideal(mode)
            self.assertEqual(len(events), count)
            self.assertEqual(grade(mode, events)["status"], "PASS")
        post = bytes.fromhex(ideal("reduce")[2]["sent"])
        self.assertTrue(post.endswith(bytes(i % 251 for i in range(256, 384))))
        self.assertIn(bytes.fromhex("d1022b"), post)

    def test_observed_failures(self):
        original = ideal("gap")
        for index, offset in ((0, -1), (1, 3), (1, 4), (1, -1), (2, 1), (3, -1), (11, 1), (12, -1)):
            events = deepcopy(original)
            packet = events[index]["replies"][0]
            data = bytearray.fromhex(packet["data"])
            data[offset] ^= 8
            packet["data"] = data.hex()
            self.assertEqual(grade("gap", events)["status"], "FAIL")
        events = ideal("reduce")
        events[2]["replies"][0]["data"] = events[2]["replies"][0]["data"][:-2]+"23"
        self.assertEqual(grade("reduce", events)["issues"][0][0], 2)

    def test_reserved_block1_on_gap_error(self):
        # 4.08 need not echo our requested block. Any Block1 it does carry
        # must still use a valid UDP SZX, including on a separate reply.
        for separate in (False, True):
            for option in ("d10e77", "d20e0077", "d30e000077", "d10e7f"):
                with self.subTest(separate=separate, option=option):
                    events = ideal("gap")
                    gap = events[2]
                    if separate:
                        gap["replies"] = [dict(ns=10, data="60000193"),
                                          dict(ns=100, data="4188123431")]
                        gap["ack"] = "60001234"
                    reply = gap["replies"][-1]
                    original = reply["data"]
                    reply["data"] = original + "d10e74"
                    self.assertEqual(grade("gap", events)["status"], "PASS")
                    reply["data"] = original + option
                    result = grade("gap", events)
                    self.assertEqual(result["status"], "FAIL")
                    self.assertEqual(result["issues"], [[2, "unexpected Block1 size exponent for UDP"]])
                    self.assertEqual(result["counts"], ["0:0", "0:0", "1:1"])

    def test_separate(self):
        events = ideal("gap")
        gap = events[2]
        gap["replies"] = [dict(ns=10, data="60000193")]
        gap.update(timeout=True, elapsed=LIMIT_NS)
        result = grade("gap", events)
        self.assertEqual(result["issues"], [[2, "no separate reply"]])
        self.assertEqual(result["counts"], ["0:0", "0:0", "1:1"])
        gap.update(timeout=False, ack="60001234")
        gap["replies"].append(dict(ns=100, data="4188123431"))
        self.assertEqual(grade("gap", events)["status"], "PASS")
        gap["ack"] = "60001235"
        with self.assertRaises(Mismatch):
            grade("gap", events)

    def test_counter_requires_correlated_content(self):
        events = ideal("gap")
        read = events[3]["replies"][0]
        read["data"] = "624501940194ff303a31"
        result = grade("gap", events)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["counts"], ["0:0", "0:1", "1:1"])
        for header in ("624501950194", "624501940195", "624401940194",
                       "62450194019460", "624501940194c12a", "624501940194d10a04"):
            read["data"] = header + "ff303a31"
            result = grade("gap", events)
            self.assertEqual(result["status"], "FAIL")
            self.assertEqual(result["counts"][1], "unavailable", header)

    def test_reject_unsolicited_observe(self):
        events = ideal("reduce")
        response = events[2]["replies"][0]
        self.assertTrue(response["data"].endswith("d10e2b"))
        response["data"] = response["data"][:-6] + "60d1082b"
        self.assertEqual(grade("reduce", events)["issues"], [[2, "unexpected Observe"]])

    def test_clock_and_evidence(self):
        for edit in (
            lambda e: e.pop(),
            lambda e: e[2].update(start=0),
            lambda e: e[2].update(timeout=1),
            lambda e: e[2].update(elapsed=899),
            lambda e: e[2].update(replies=[], timeout=True),
            lambda e: e[2].update(sent=e[1]["sent"]),
            lambda e: e[2]["replies"].append(e[2]["replies"][0]),
        ):
            events = ideal("gap")
            edit(events)
            with self.assertRaises(Mismatch):
                grade("gap", events)


if __name__ == "__main__":
    unittest.main()
