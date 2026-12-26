"""Model the sender independently of the feedback oracle. No live sockets."""
from pathlib import Path
import unittest

import q1_cancel as driver
import q1_continue as probe


def train(start, fault):
    packets = []
    for n in range(start, min(24, start + 10)):
        token = b"unlinked" if n == 11 and fault == "bad-token" else b"q1tokens"
        mid = (0 if n == 12 and fault == "repeat" else n) + 300
        block = (n * 16 + (6 if n == 23 else 14)).to_bytes(1 if n < 16 else 2, "big")
        options = [(11, b"sink"), (19, block), (60, b"\x5e\x95"),
                   (292, b"B" if fault == "bad-tag" and n == 12 else b"A")]
        data = bytes(i % 251 for i in range(n * 1024, min(n * 1024 + 1024, 24213)))
        if fault == "corrupt" and n == 20:
            data = b"!" + data[1:]
        packets.append(driver.wire.coap_message(3, mid, token, options, data, non=True))
    if (fault == "missing" and start == 20) or (fault == "prefix" and start == 0):
        packets.pop()
    return packets


# Literal feedback bytes catch accidental changes to the driver stimulus.
GOOD = "585f51007131746f6b656e73d1069e"
NEXT = "585f51017131746f6b656e73d206013e"
BAD = "585f52017131746f6b656e73"
INPUTS = {
    "prior": BAD + "d1068e", "future": BAD + "d206013e", "absent": BAD,
    "more-clear": BAD + "d10696", "wrong-size": BAD + "d1069d",
    "wrong-token": "585f5201756e6c696e6b6564d1069e", "other-peer": BAD + "d1069e",
    "duplicate": GOOD, "old-new-mid": BAD + "d1069e", "next-future": BAD + "d20601de",
    "invalid-then-timeout": BAD + "d1069e",
}


class FeedbackTests(unittest.TestCase):
    def simulate(self, case, fault=""):
        delays = (2625 if case in ("lose-first", "lose-both") else 50,
                  2625 if case in ("lose-both", "lose-second", "invalid-then-timeout") else 50)
        first, second = delays[0], sum(delays)
        delivered = cancelled = False
        quiet, probes = [], []

        def step(cmd, time, packet=None, channel=0):
            nonlocal delivered, cancelled
            if cmd == "start":
                return train(0, fault), []
            if cmd == "cancel":
                cancelled = True
                return [], ["CANCEL true"]
            if cmd == "take":
                if cancelled:
                    return [], ["CANCELLED"]
                if delivered:
                    return [], ["UNEXPECTED" if fault == "lost-completion" else "STORED"]
                if (fault == "early" and time == 0) or (fault == "retire" and time % 50 == 25):
                    return [], ["UNEXPECTED"]
                return [], ["PENDING"]
            self.assertEqual(cmd, "poll")
            if cancelled or delivered:
                return (train(20, "") if fault == "repeat-final" else []), []
            if packet and packet[1] == 68:
                self.assertEqual((time, channel, packet.hex()),
                                 (second + 1, 0, "584451027131746f6b656e73ff73746f726564"))
                delivered = True
            elif time in (first, second):
                i = int(time == second)
                if fault == "block-io" and i == 1:
                    return [], ["POLL_ERROR"]
                if delays[i] == 2625:
                    self.assertIsNone(packet)
                    if fault == "stall":
                        return [], []
                else:
                    self.assertEqual((channel, packet.hex()), (0, (GOOD, NEXT)[i]))
                return train(10 if i == 0 else 20, fault), []
            elif packet:
                probes.append((time, channel, packet.hex()))
                if fault == "extra":
                    return train(10, ""), []
                if fault in ("block", "block-io"):
                    return [], ["BLOCK_ERROR Duplicate"]
                if fault == "io":
                    return [], ["POLL_ERROR"]
                if fault in ("misdirected", "misdirected-reset"):
                    # Real parsing must retain proven output to the primary peer
                    # in response to feedback from a different endpoint.
                    reply = train(10, "")[0] if fault == "misdirected" else b"\x70\x00" + packet[2:4]
                    entry = {"cmd": [cmd, time], "in": [1, packet.hex()], "out": [[0, reply.hex()]],
                             "lines": ["RX 8801 " + packet.hex(), "TX 8800 " + reply.hex()]}
                    row = {"ports": [8800, 8801], "role": "continue"}
                    return driver.parse(row, entry, cmd, time, packet, channel)
                if fault == "reset":
                    return [b"\x70\x00" + packet[2:4]], []
            else:
                quiet.append(time)
                if fault == "early-timer" and time in (2000, 2050):
                    return train(10, ""), []
            return [], []

        status, marks = driver.judge(dict(role="continue", case=case), step)
        if not fault and case in INPUTS:
            tick = 75 if case in ("duplicate", "old-new-mid", "next-future", "invalid-then-timeout") else 25
            self.assertEqual(probes, [(tick, int(case == "other-peer"), INPUTS[case])])
        if status == "PASS" and not cancelled:
            self.assertEqual(quiet, [t + d for t, delta in zip((0, first), delays)
                                     if delta == 2625 for d in (1999, 2000, 2624)])
            self.assertEqual(marks["windows"], [0, first, second])
            self.assertTrue(delivered)
        return status, marks

    def test_schedule_and_receipt(self):
        plan = driver.plan([Path(__file__)], continue_recovery=True)
        self.assertEqual(plan["profile"], probe.PROFILE)
        self.assertIn(driver.source_digest(Path(probe.__file__)), plan["helpers"])
        cases = {"valid", "cancel-wait", "cancel-after-continue",
                 "lose-first", "lose-second", "lose-both", *INPUTS}
        self.assertEqual(len(plan["order"]), 34)
        self.assertEqual({tuple(row) for row in plan["order"][:17]},
                         {(0, "continue", case) for case in cases})
        self.assertEqual(plan["order"][:17], plan["order"][17:][::-1])
        with self.assertRaises(ValueError):
            driver.plan([Path(__file__)], reply_recovery=True, continue_recovery=True)
        with self.assertRaises(ValueError):
            driver.plan([Path(__file__), Path(driver.__file__)], continue_recovery=True)

    def test_all_cases(self):
        for case in probe.CASES:
            with self.subTest(case=case):
                self.assertEqual(self.simulate(case)[0], "PASS")
                self.assertEqual(self.simulate(case, "prefix")[0], "INCOMPLETE")

    def test_service_misses(self):
        for case in probe.CASES:
            faults = ["early", "repeat-final"]
            if not case.startswith("cancel"):
                faults.extend(["corrupt", "missing", "repeat", "bad-token", "bad-tag", "lost-completion"])
            if case.startswith("lose") or case == "invalid-then-timeout":
                faults.extend(["stall", "early-timer"])
            if case in INPUTS:
                faults.extend(["extra", "retire", "block"])
            for fault in faults:
                with self.subTest(case=case, fault=fault):
                    self.assertEqual(self.simulate(case, fault)[0], "FAIL")

    def test_observe_after_block_error(self):
        status, marks = self.simulate("duplicate", "block")
        self.assertEqual(status, "FAIL")
        self.assertEqual(marks["terminal"], "stored")
        self.assertEqual(marks["block_errors"], [[75, "BLOCK_ERROR Duplicate"]])
        self.assertEqual(self.simulate("prior", "io")[0], "INCOMPLETE")
        status, marks = self.simulate("duplicate", "block-io")
        self.assertEqual(status, "FAIL")
        self.assertEqual(marks["incomplete_poll"], 100)
        self.assertEqual(marks["block_errors"], [[75, "BLOCK_ERROR Duplicate"]])

    def test_observed_wrong_destination(self):
        for fault in ("misdirected", "misdirected-reset"):
            status, marks = self.simulate("other-peer", fault)
            self.assertEqual(status, "FAIL")
            self.assertEqual(marks["wrong_peer"], 25)

    def test_reset_only_for_unrelated_feedback(self):
        for case in ("wrong-token", "other-peer"):
            self.assertEqual(self.simulate(case, "reset")[0], "PASS")
        self.assertEqual(self.simulate("prior", "reset")[0], "FAIL")


class RepairSpacing(unittest.TestCase):
    def model(self, case, *, delay=2625, fault=""):
        serial = 0
        queue = []
        complete = False
        requests = []

        def step(action, tick, packet=None, channel=0):
            nonlocal serial, complete
            self.assertEqual(channel, 0)
            if action == "take":
                return [], ["STORED" if complete else "PENDING"]
            if tick == 9251 and fault == "burst-unknown":
                return [], ["POLL_ERROR"]
            if packet and packet[1] == 68:
                self.assertEqual(packet, b"\x58\x44\x56\x41q1tokens\xffstored")
                complete = fault != "lost"
                return [], []
            if packet:
                self.assertEqual(tick, 9250)
                self.assertEqual(packet[:16], b"\x58\x88\x56\x40q1tokens\xc2\x01\x10\xff")
                requests.extend(packet[16:])
                self.assertEqual(requests, sorted(set(requests)))
                self.assertTrue(all(n < 24 for n in requests))
                for start in (0, 10, 20):
                    group = [n for n in requests if start <= n < start+10]
                    if group:
                        queue.append(group)
                if fault in ("burst", "burst-unknown", "burst-poll"):
                    queue[:] = [requests]
            if tick == 0 and fault == "prefix":
                return [], []
            if tick == 0 and fault == "other-peer":
                return [], ["WRONG_PEER"]
            if tick == 9250 and fault in ("poll", "block"):
                return [], ["POLL_ERROR" if fault == "poll" else "BLOCK_ERROR test"]
            nums = {0: range(10), 2625: range(10, 20), 5250: range(20, 24)}.get(tick, [])
            if tick >= 9250 and (tick-9250) % delay == 0 and queue:
                nums = queue.pop(0)
                if fault == "reverse":
                    nums = nums[::-1]
                if fault == "duplicate":
                    nums = nums + nums
                if fault == "wrong":
                    nums = [22]
            out = []
            for n in nums:
                serial += 1
                data = bytes(i % 251 for i in range(n*1024, min(24213, n*1024+1024)))
                if tick >= 9250 and fault == "corrupt":
                    data = b"!" + data[1:]
                mid = 1 if tick >= 9250 and fault == "mid" else serial
                opts = [(11, b"sink"), (19, (n*16+(6 if n == 23 else 14)).to_bytes(1+int(n >= 16), "big")),
                        (60, b"\x5e\x95"), (292, b"A")]
                out.append(driver.wire.coap_message(3, mid, b"q1tokens", opts, data, non=True))
            if out and ((fault == "burst-poll" and tick == 9250)
                        or (fault == "second-poll" and tick > 9250)):
                return out, ["POLL_ERROR"]
            return out, []

        result, marks = driver.judge({"role": "continue", "case": "spacing-"+case}, step)
        return result, marks, requests

    def test_spacing_schedule(self):
        plan = driver.plan([Path(__file__)], repair_spacing=True)
        self.assertEqual(plan["profile"], probe.SPACING_PROFILE)
        self.assertEqual(len(plan["order"]), 24)
        self.assertEqual(plan["order"][:12], plan["order"][12:][::-1])
        seen = set()
        for side, role, case in plan["order"]:
            self.assertEqual((side, role), (0, "continue"))
            result, marks, requests = self.model(case.removeprefix("spacing-"), fault="reverse")
            self.assertEqual(result, "PASS", marks)
            self.assertEqual(marks["terminal"], ["STORED"])
            seen.add(tuple(requests))
        self.assertEqual(len(seen), 12)
        with self.assertRaises(ValueError):
            driver.plan([Path(__file__)], repair_spacing=True, continue_recovery=True)

    def test_spacing_reuses_original_timeout(self):
        for delay in (1999, 2000, 2624, 2625, 2999, 3000):
            for case, nums in probe.REPAIRS.items():
                grade, marks, _ = self.model(case, delay=delay)
                one = nums[0]//10 == nums[-1]//10
                self.assertEqual(grade, "PASS" if one or delay == 2625 else "FAIL", (delay, case, marks))

    def test_burst_completion_still_fails(self):
        for case in ("first-edge", "second-edge", "four", "six", "skip", "max-ten"):
            result, marks, nums = self.model(case, fault="burst")
            self.assertEqual(result, "FAIL")
            self.assertEqual(marks["emissions"], [[9250, nums]])
            self.assertEqual(marks["terminal"], ["STORED"])
        self.assertEqual(self.model("within-last", fault="burst")[0], "PASS")

    def test_error_after_observed_emission(self):
        for fault in ("burst-poll", "burst-unknown"):
            result, marks, _ = self.model("first-edge", fault=fault)
            self.assertEqual(result, "FAIL")
            self.assertIn("blocked", marks)
            self.assertEqual(marks["emissions"], [[9250, [9, 10]]])
            self.assertNotEqual(marks["terminal"], ["STORED"])
        for delta in (2000, 2625, 2999):
            result, marks, _ = self.model("first-edge", delay=delta, fault="second-poll")
            self.assertEqual(result, "INCOMPLETE" if delta == 2625 else "FAIL")
            self.assertIn("blocked", marks)
            self.assertEqual(marks["emissions"], [[9250, [9]], [9250+delta, [10]]])

    def test_repair_validation(self):
        for fault in ("duplicate", "corrupt", "wrong", "mid", "lost", "other-peer", "block", "burst-unknown"):
            self.assertEqual(self.model("first-edge", fault=fault)[0], "FAIL", fault)
        for fault in ("prefix", "poll"):
            self.assertEqual(self.model("first-edge", fault=fault)[0], "INCOMPLETE", fault)
