"""Independent transcripts for the repair capacity schedule."""
from pathlib import Path
import unittest

import q1_cancel as driver
import q1_capacity as probe


class CapacityTests(unittest.TestCase):
    def test_plan(self):
        image = Path(__file__)
        plan = driver.plan([image], repair_capacity=True)
        self.assertEqual(plan["profile"], "unprotected-app-q1-repair-capacity/1")
        self.assertIn("9177/5", plan["references"])
        self.assertIn("9177/6", plan["references"])
        first = [[0, role, "capacity-" + case]
                 for case in ("single", "prefix", "fill", "overlap", "full", "partial", "delayed",
                              "hold-full", "hold-partial")
                 for role in ("continue", "continue-distinct")]
        self.assertEqual(plan["order"], first + first[::-1])
        with self.assertRaises(ValueError):
            driver.plan([image], repair_feedback=True, repair_capacity=True)
        with self.assertRaises(ValueError):
            driver.plan([image, image], repair_capacity=True)

    def run_case(self, case, distinct, fault=None):
        role = "continue-distinct" if distinct else "continue"
        serial = 0
        seen = []
        inputs = {}
        emissions = {0: list(range(10)), 2625: list(range(10, 20)), 5250: list(range(20, 24))}
        initial = list(range(9, 19)) if case != "single" else list(range(10, 20))
        inputs[9250] = (0x5640, initial, 24)
        emissions[9250] = [9] if case != "single" else initial
        if case != "single":
            fit = case in ("fill", "overlap", "full", "hold-full")
            emissions[11875] = list(range(10, 20 if fit else 19))
            if fit:
                inputs[11873] = (0x5641, [18, 19] if case == "overlap" else [19], 25)
        end = 11875
        if case in ("full", "partial"):
            inputs[11874] = inputs[14501] = (0x5642, [4] if case == "full" else [19, 20], 25)
            emissions[14501] = [4] if case == "full" else [19]
            end = 14501
            if case == "partial":
                emissions[17126] = [20]
                end = 17126
        if case in ("hold-full", "hold-partial"):
            inputs[11874] = (0x5642, [4] if case == "hold-full" else [19, 20], 25)
            end = 14501 if case == "hold-full" else 17126
            if fault == "coincidence":
                emissions[end] = [4] if case == "hold-full" else [20]
        if case == "delayed":
            inputs[14501] = (0x5641, [19], 34)
            emissions[14501] = [19]
            end = 14501
        if fault in ("evict", "short-poll"):
            emissions[11875].pop(0)
        if fault in ("earlier", "early-poll"):
            emissions[11874] = emissions.pop(11875)
        if fault == "partial":
            emissions[11875].append(19)
        if fault == "consumed":
            emissions.pop(14501)
        if fault == "unsolicited":
            emissions[14500] = [20]
        if fault == "prefix":
            emissions[9250] = initial
        if fault in ("repeat", "repeated-poll"):
            emissions[11875].append(18)
        if fault == "tail":
            emissions[17126] = []
        if fault == "late":
            emissions[11875] = []

        def token(n):
            return n.to_bytes(8, "big") if distinct else b"q1tokens"

        def step(action, tick, packet=None):
            nonlocal serial
            seen.append((action, tick))
            if action == "take":
                stored = tick == end + 1 and fault != "caller"
                return [], ["STORED" if stored else "PENDING"]
            self.assertEqual(action, "poll" if tick else "start")
            if tick in inputs:
                mid, nums, source = inputs[tick]
                expected = b"\x58\x88" + mid.to_bytes(2, "big") + token(source)
                self.assertEqual(packet, expected + b"\xc2\x01\x10\xff" + bytes(nums))
            elif tick == end + 1:
                self.assertEqual(packet, b"\x58\x44\x56\x43" + token(serial) + b"\xffstored")
            else:
                self.assertIsNone(packet)
            frames = []
            for n in emissions.get(tick, []):
                serial += 1
                data = bytes(i % 251 for i in range(n*1024, min((n+1)*1024, 24213)))
                block = (16*n + (6 if n == 23 else 14)).to_bytes(1 + int(n >= 16), "big")
                opts = [(11, b"sink"), (19, block), (60, b"\x5e\x95"), (292, b"A")]
                tok, mid = token(serial), serial
                if tick == 11875:
                    if fault == "mid":
                        mid = 1
                    if fault == "token":
                        tok = token(1) if distinct else b"notright"
                    if fault == "body":
                        data = bytes(len(data))
                    if fault == "tag":
                        opts.pop()
                frames.append(driver.wire.coap_message(3, mid, tok, opts, data, non=True))
            if fault in ("short-poll", "repeated-poll") and tick == 11875:
                return frames, ["POLL_ERROR"]
            if fault == "peer" and tick == 9250:
                return frames, ["WRONG_PEER"]
            if fault == "error" and tick == 2625:
                return frames, ["BLOCK_ERROR Overflow"]
            if fault in ("poll", "early-poll", "bad-poll") and tick == 11874:
                return ([b"\x40\x01\x00\x01"] if fault == "bad-poll" else frames), ["POLL_ERROR"]
            return frames, []

        status, marks = driver.judge(dict(role=role, case="capacity-" + case), step)
        if not fault:
            self.assertTrue(set(inputs) <= {tick for action, tick in seen if action == "poll"})
            self.assertEqual(seen[-2:], [("take", end + 1), ("poll", end + 4001)])
            self.assertIn(("poll", 11874), seen)
            self.assertIn(("poll", 11875), seen)
            if case in ("partial", "hold-partial"):
                self.assertIn(("poll", 17125), seen)
            self.assertEqual(marks["terminal"], ["STORED"])
        return status

    def test_controls(self):
        for case in probe.CASES:
            for distinct in (False, True):
                with self.subTest(case=case, distinct=distinct):
                    self.assertEqual(self.run_case(case, distinct), "PASS")

    def test_bad_repairs(self):
        for case, faults in (("full", ("earlier", "evict", "consumed", "unsolicited", "caller")),
                             ("fill", ("mid", "body", "tag", "token", "late")),
                             ("hold-full", ("coincidence",)), ("hold-partial", ("coincidence",)),
                             ("overlap", ("repeat",)), ("partial", ("partial", "tail"))):
            for fault in faults:
                for distinct in (False, True):
                    with self.subTest(case=case, fault=fault, distinct=distinct):
                        self.assertEqual(self.run_case(case, distinct, fault), "FAIL")

    def test_eligibility(self):
        self.assertEqual(self.run_case("prefix", False, "prefix"), "FAIL")
        self.assertEqual(self.run_case("full", False, "prefix"), "INCOMPLETE")
        self.assertEqual(self.run_case("full", True, "peer"), "FAIL")
        self.assertEqual(self.run_case("fill", False, "error"), "FAIL")
        self.assertEqual(self.run_case("partial", True, "poll"), "INCOMPLETE")
        self.assertEqual(self.run_case("full", True, "early-poll"), "FAIL")
        self.assertEqual(self.run_case("full", True, "bad-poll"), "FAIL")
        self.assertEqual(self.run_case("fill", False, "short-poll"), "INCOMPLETE")
        self.assertEqual(self.run_case("fill", False, "repeated-poll"), "FAIL")
        with self.assertRaises(ValueError):
            probe.judge(dict(role="continue", case="capacity-missing"), None)
