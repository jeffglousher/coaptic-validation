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


class RepairBoundary(unittest.TestCase):
    def model(self, case, fault=""):
        tick, lost = probe.BOUNDARY_CASES[case]
        initial = {0: list(range(10)), 2000: list(range(10, 20))}
        emissions = {}
        serial = 0
        reported = stored = False

        def step(action, now, packet=None, channel=0):
            nonlocal serial, reported, stored
            self.assertEqual(channel, 0)
            if action == "take":
                return [], ["STORED" if stored and fault != "caller" else "PENDING"]
            self.assertEqual(action, "boundary" if now == 0 else "poll")
            if packet is not None:
                if reported:
                    self.assertEqual(packet, bytes.fromhex("584456417131746f6b656e73ff73746f726564"))
                    stored = True
                    return [], []
                self.assertEqual(now, tick)
                self.assertEqual(packet, bytes.fromhex("588856407131746f6b656e73c20110ff") + bytes(lost))
                reported = True
                # Model a queue of losses followed by the unsent tail.
                for n in lost:
                    base = n - n % 10
                    emissions.setdefault(base, []).append(n)
                if fault == "burst":
                    emissions.clear()
                    emissions[0] = list(lost)
                if tick < 4000 and fault != "omit-tail":
                    emissions[20] = [20, 21, 22, 23]
            nums = initial.get(now, [])
            if now == 4000 and (tick > now or fault == "stale-deadline"):
                nums = [20, 21, 22, 23]
            if reported:
                delay = {"early": 1999, "late": 2001}.get(fault, 2000)
                for i, group in enumerate(emissions.values()):
                    if now == tick + i * delay:
                        nums = group[::-1] if fault == "reverse" else group
            packets = []
            for n in nums:
                serial += 1
                mid = 1 if reported and fault == "mid" else serial
                block = (16*n + (6 if n == 23 else 14)).to_bytes(1 + int(n >= 16), "big")
                opts = [(11, b"sink"), (19, block), (60, b"\x5c\x01"), (292, b"A")]
                data = bytes(i % 251 for i in range(1024*n, min(23553, 1024*(n+1))))
                if n == 23 and fault == "tail":
                    data = b""
                packets.append(driver.wire.coap_message(3, mid, b"q1tokens", opts, data, non=True))
            return packets, ["POLL_ERROR"] if fault == "poll" and now == tick else []

        return driver.judge({"role": "continue", "case": "boundary-" + case}, step)

    def test_schedule(self):
        plan = driver.plan([Path(__file__)], repair_boundary=True)
        self.assertEqual(plan["profile"], probe.BOUNDARY_PROFILE)
        self.assertIn("9177/5", plan["references"])
        first, reverse = plan["order"][:15], plan["order"][15:]
        self.assertEqual(first, reverse[::-1])
        inputs = set()
        for side, role, case in first:
            self.assertEqual((side, role), (0, "continue"))
            name = case.removeprefix("boundary-")
            tick, numbers = probe.BOUNDARY_CASES[name]
            self.assertEqual(numbers, sorted(set(numbers)))
            self.assertTrue(all(0 <= n < (20 if tick == 2100 else 24) for n in numbers))
            inputs.add((tick, tuple(numbers)))
            grade, marks = self.model(name)
            self.assertEqual(grade, "PASS", (name, marks))
            self.assertEqual(marks["terminal"], ["STORED"])
        self.assertEqual(len(inputs), 15)
        with self.assertRaises(ValueError):
            driver.plan([Path(__file__)], repair_spacing=True, repair_boundary=True)

    def test_boundary_and_unsent_tail(self):
        for case, expected in (
            ("open-mixed", [[2100, [8, 9]], [4100, [10, 12]], [6100, [20, 21, 22, 23]]]),
            ("sent-mixed", [[4100, [8, 9]], [6100, [10, 12]], [8100, [20, 23]]]),
            ("sent-skip", [[4100, [0]], [6100, [23]]]),
        ):
            self.assertEqual(self.model(case)[1]["emissions"], expected)
            result, marks = self.model(case, "burst")
            self.assertEqual(result, "FAIL")
            self.assertEqual(marks["terminal"], ["STORED"])
        for case in ("open-four", "sent-six"):
            self.assertEqual(self.model(case, "burst")[0], "PASS")

    def test_reject_bad_schedule_or_delivery(self):
        for fault in ("early", "late", "stale-deadline", "omit-tail", "reverse", "mid", "caller", "tail"):
            self.assertEqual(self.model("open-mixed", fault)[0], "FAIL", fault)
        self.assertEqual(self.model("open-mixed", "poll")[0], "INCOMPLETE")


class RepairFeedback(unittest.TestCase):
    def run_case(self, slot, kind, fault=""):
        at = (11249, 13874)[slot-1]
        due = (11875, 14500)[slot-1]
        called = []
        outcome = "PENDING"

        def repair(nums):
            return [bytes([0x58, 3, 2, n]) + train(n, "")[0][4:] for n in nums]

        def step(action, tick, packet=None, channel=0):
            nonlocal outcome
            if action == "take":
                return [], [outcome]
            if action == "cancel":
                self.assertEqual((kind, tick), ("cancel", at))
                outcome = "CANCELLED"
                return [], ["CANCEL false" if fault == "refused" else "CANCEL true"]
            self.assertEqual(action, "poll" if tick else "start")
            if tick in (0, 2625, 5250):
                return train((tick//2625)*10, ""), []
            if tick == 9250:
                if fault == "prefix-result":
                    outcome = "UNEXPECTED"
                self.assertEqual(packet, b"\x58\x88\x56\x40q1tokens\xc2\x01\x10\xff\x09\x0a\x14")
                return repair([9, 10, 20] if fault == "prefix" else [9]), []
            if tick == at + int(kind == "cancel"):
                called.append(tick)
                rest = [10, 20] if slot == 1 else [20]
                extra = slot*10 + 2
                report = {"repeat": [9, 10, 20], "expand": sorted(rest+[extra]),
                          "duplicate": [extra, extra], "descending": [extra, rest[0]],
                          "other-port": [extra], "other-token": [extra]}.get(kind, rest)
                token = b"unlinked" if kind == "other-token" else b"q1tokens"
                mid = b"\x56\x40" if kind == "repeat" else b"\x56\x41"
                self.assertEqual(channel, int(kind == "other-port"))
                self.assertEqual(packet, b"\x58\x88"+mid+token+b"\xc2\x01\x10\xff"+bytes(report))
                if fault == "early-result":
                    outcome = "UNEXPECTED"
                if fault in ("burst", "burst-poll"):
                    return repair(rest), ["POLL_ERROR"] if fault == "burst-poll" else []
                if fault in ("rst", "bad-rst"):
                    return [b"\x70\x00"+(mid if fault == "rst" else b"!!")], []
                if fault in ("error", "peer", "block"):
                    return [], [{"error": "POLL_ERROR", "peer": "WRONG_PEER",
                                 "block": "BLOCK_ERROR bad"}[fault]]
                return [], []
            self.assertEqual(channel, 0)
            if tick == 14501:
                self.assertEqual(packet, b"\x58\x44\x56\x42q1tokens\xffstored")
                if fault != "lost":
                    outcome = "STORED"
                return [], []
            self.assertIsNone(packet)
            if tick == 11250 and fault in ("prefix-send", "prefix-peer", "prefix-block"):
                return repair([10]), {"prefix-peer": ["WRONG_PEER"],
                                      "prefix-block": ["BLOCK_ERROR bad"]}.get(fault, [])
            if tick == due-1 and fault == "early":
                return repair([slot*10]), []
            if tick == 18501 and fault == "late":
                return repair([20]), []
            if tick not in (11875, 14500):
                return [], []
            if outcome == "CANCELLED" and fault != "leak":
                if fault == "leak-last" and tick == 14500:
                    return repair([20]), []
                return [], []
            n = 10 if tick == 11875 else 20
            nums = [n]
            if tick == due:
                if kind == "expand" and fault != "ignore":
                    nums.insert(0, n+2)
                if fault == "extra":
                    nums.append(n+2)
                if fault == "drop":
                    nums.clear()
                if fault == "repeat":
                    nums.append(n)
                if fault == "mid":
                    return train(n, "")[:1], []
                if fault == "corrupt":
                    return [repair([n])[0][:-1]+b"!"], []
            return repair(nums), []

        result, marks = driver.judge({"role": "continue", "case": f"queued-{slot}-{kind}"}, step)
        no_probe = fault == "refused" or fault.startswith("prefix")
        self.assertEqual(called, [] if no_probe else [at+int(kind == "cancel")])
        return result, marks

    def test_queued_schedule(self):
        plan = driver.plan([Path(__file__)], repair_feedback=True)
        self.assertEqual(plan["profile"], probe.QUEUED_PROFILE)
        self.assertEqual(len(plan["order"]), 32)
        self.assertEqual(plan["order"][:16], plan["order"][16:][::-1])
        self.assertEqual(len(set(map(tuple, plan["order"]))), 16)
        for side, role, case in plan["order"][:16]:
            self.assertEqual((side, role), (0, "continue"))
            _, slot, kind = case.split("-", 2)
            status, marks = self.run_case(int(slot), kind)
            self.assertEqual(status, "PASS", marks)
            self.assertEqual(marks["terminal"], ["CANCELLED" if kind == "cancel" else "STORED"])
        with self.assertRaises(ValueError):
            driver.plan([Path(__file__)], repair_spacing=True, repair_feedback=True)

    def test_queued_effects(self):
        for slot in (1, 2):
            for fault in ("burst", "burst-poll", "early", "late", "early-result", "drop",
                          "repeat", "lost", "extra", "mid", "corrupt", "block", "peer"):
                self.assertEqual(self.run_case(slot, "remaining", fault)[0], "FAIL", (slot, fault))
            self.assertEqual(self.run_case(slot, "expand", "ignore")[0], "FAIL")
            for fault in ("error", "prefix"):
                self.assertEqual(self.run_case(slot, "remaining", fault)[0], "INCOMPLETE")
            for fault in ("refused", "leak", "leak-last"):
                self.assertEqual(self.run_case(slot, "cancel", fault)[0], "FAIL")
            for kind in ("descending", "duplicate", "other-token", "other-port"):
                self.assertEqual(self.run_case(slot, kind, "extra")[0], "FAIL")

    def test_queued_eligibility(self):
        for fault in ("prefix", "prefix-result", "prefix-send", "prefix-peer", "prefix-block"):
            status, marks = self.run_case(2, "remaining", fault)
            expected = "FAIL" if fault in ("prefix-peer", "prefix-block") else "INCOMPLETE"
            self.assertEqual(status, expected, marks)
            self.assertNotIn("feedback", marks)
            self.assertIn("repair prefix", marks["blocked"])
            if fault == "prefix-result":
                self.assertEqual(marks["terminal"], ["UNEXPECTED"])
            if fault == "prefix-send":
                self.assertEqual(marks["emissions"][-1], [11250, [10]])

    def test_queued_resets(self):
        for kind in probe.QUEUED_CASES:
            valid = kind in ("other-port", "other-token", "repeat", "cancel")
            result, _ = self.run_case(1, kind, "rst")
            self.assertEqual(result, "PASS" if valid else "FAIL")
            self.assertEqual(self.run_case(2, kind, "bad-rst")[0], "FAIL")
