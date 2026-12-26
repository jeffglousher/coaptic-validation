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
