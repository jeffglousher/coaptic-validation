"""Independent scheduled responses for the long GET service checks."""
from pathlib import Path
import queue
import unittest

import q1_cancel as driver
import q2_spacing as suite


class ResponseGroups(unittest.TestCase):
    def simulate(self, case, fault="", delay=2625):
        state, _, kind = case.split("-")
        complete = state in ("completed", "late")
        start = 4100 if complete else 4050
        first = b"orig"
        repair = b"next" if kind == "fresh" else first
        reads = 0
        serial = 0
        queue = []
        requested = []
        seen = []
        due = 0

        def emit(nums, token, damaged=False):
            nonlocal serial
            out = []
            for n in nums:
                serial += 1
                off = n*16
                data = bytes(i % 251 for i in range(off, min(373, off+16)))
                field = off + (0 if n == 23 else 8)
                opts = [(4, b"v1"), (12, b"*"), (14, b"%"), (28, b"\x01\x75"),
                        (31, field.to_bytes(1+int(field > 255), "big"))]
                if damaged:
                    if fault == "corrupt":
                        data = data[:-1]+b"!"
                    if fault == "tag":
                        opts[0] = (4, b"v2")
                    if fault == "age":
                        opts[2] = (14, b"\x01")
                    if fault == "token":
                        token = b"oops"
                mid = 1 if damaged and fault == "mid" else serial
                out.append(driver.wire.coap_message(69, mid, token, opts, data, non=True))
            return out

        def step(action, tick, packet=None, channel=0):
            nonlocal reads, due
            self.assertEqual(action, "poll")
            if channel:
                self.assertEqual(channel, 1)
                self.assertEqual(packet[6:], b"\xb4sink")
                value = reads + int(fault in ("count", "wrong-count-poll") and tick > start)
                events = ["POLL_ERROR"] if fault.endswith("count-poll") and tick > start else []
                return [b"\x62\x45"+packet[2:6]+b"\xff"+value.to_bytes(4, "big")], events
            if packet is not None and tick != start:
                if fault in ("auto", "auto-late") and tick > start:
                    self.fail("unnecessary final Continue")
                num = {0: 0, 50: 10}.get(tick, 20)
                self.assertEqual(packet[:2], b"\x54\x01")
                self.assertEqual(packet[4:], b"orig\xb5large"+{
                    0: b"\xd1\x07\x08", 10: b"\xd1\x07\xa8", 20: b"\xd2\x07\x01\x48"}[num])
                self.assertEqual(int.from_bytes(packet[2:4], "big"), 0x4200+num if num else 0x4100)
                if fault == "prefix" and num == 10:
                    return [], []
                if fault == "tail" and tick > start:
                    return [], []
                if not num:
                    reads += 1
                frames = emit(range(num, min(num+10, 24)), first)
                if fault == "prefix-duplicate" and num == 0:
                    frames.extend(emit([0], first))
                if fault == "prefix-read" and num == 10:
                    reads += 1
                    return frames, ["READ 2"]
                return frames, ["READ 1"] if not num else []
            events = []
            if packet is not None:
                self.assertEqual(packet[:4], b"\x54\x01\x41\x01")
                self.assertEqual(packet[4:8], repair)
                self.assertEqual(packet[8:14], b"\xb5large")
                rest = packet[14:]
                while rest:
                    size = rest[0] & 15
                    self.assertEqual(rest[0] >> 4, 0 if requested else 13)
                    if not requested:
                        self.assertEqual(rest[1], 7)
                        rest = rest[1:]
                    value = int.from_bytes(rest[1:1+size], "big")
                    self.assertEqual(value & 15, 0)
                    requested.append(value >> 4)
                    rest = rest[1+size:]
                self.assertEqual(requested, sorted(set(requested)))
                self.assertTrue(all(0 < x < (24 if complete else 20) for x in requested))
                if (complete and fault != "retained") or fault == "reread":
                    reads += 1
                    events.append(f"READ {reads}")
                for lo in (0, 10, 20):
                    group = [n for n in requested if lo <= n < lo+10]
                    if group:
                        queue.append(group[::-1])
                if fault in ("burst", "burst-error"):
                    queue[:] = [requested]
                due = tick
            if fault == "extra" and not queue:
                return emit([10], repair), events
            if queue and tick >= due:
                seen.append(tick)
                group = queue.pop(0)
                due = tick+(3000 if fault == "drift" and len(seen) == 2 else delay)
                if len(seen) == 2:
                    if fault == "catch-up":
                        group.extend(queue.pop(0))
                    if fault == "overdue":
                        due = tick
                if fault == "missing" and tick > start:
                    return [], []
                if fault in ("poll", "burst-error"):
                    events.append("POLL_ERROR")
                if fault == "peer":
                    events.append("WRONG_PEER")
                if fault == "block":
                    events.append("BLOCK_ERROR test")
                if fault == "duplicate":
                    group += group[:1]
                frames = emit(group, repair, True)
                if fault == "auto" and tick == start:
                    frames += emit(range(20, 24), first)
                if fault == "auto-wrong" and tick == start:
                    frames += emit(range(20, 24), repair)
                return frames, events
            if fault == "auto-late" and not queue:
                return emit(range(20, 24), first), events
            return [], events

        verdict, marks = driver.judge({"role": "q2spacing", "case": case}, step)
        return verdict, marks, (state, tuple(requested), repair), seen

    def test_schedule(self):
        plan = driver.plan([Path(__file__)], reply_spacing=True)
        self.assertEqual(plan["profile"], suite.PROFILE)
        self.assertEqual(len(plan["order"]), 48)
        self.assertEqual(plan["order"][:24], plan["order"][24:][::-1])
        inputs = set()
        for side, role, case in plan["order"][:24]:
            self.assertEqual((side, role), (0, "q2spacing"))
            verdict, marks, key, _ = self.simulate(case)
            self.assertEqual(verdict, "PASS", marks)
            self.assertEqual(marks["counts"], [1, 1 if key[0] == "live" else 2])
            inputs.add(key)
        self.assertEqual(len(inputs), 24)
        with self.assertRaises(ValueError):
            driver.plan([Path(__file__)], reply_spacing=True, repair_spacing=True)

    def test_late_repair_poll(self):
        for case in ("late-three-same", "late-three-fresh"):
            for delay in (2000, 2625, 3000):
                result, marks, _, ticks = self.simulate(case, delay=delay)
                self.assertEqual(result, "PASS", marks)
                self.assertEqual(ticks, [4100, 12100, 12100+delay])
                self.assertEqual(marks["offsets"], [8000, delay])
            for fault in ("catch-up", "overdue", "missing", "token", "burst"):
                self.assertEqual(self.simulate(case, fault)[0], "FAIL", fault)
            for delay in (1999, 3001):
                self.assertEqual(self.simulate(case, delay=delay)[0], "FAIL")

    def test_repair_timing(self):
        for delay in (1999, 2000, 2624, 2625, 2999, 3000, 3001):
            status, marks, _, sent = self.simulate("completed-three-fresh", delay=delay)
            self.assertEqual(status, "PASS" if 2000 <= delay <= 3000 else "FAIL", (delay, marks))
            if status == "PASS":
                self.assertEqual(sent, [4100, 4100+delay, 4100+2*delay])
        for _, _, case in suite.schedule()[:24]:
            status, marks, (_, nums, _), _ = self.simulate(case, "burst")
            self.assertEqual(status, "FAIL" if nums[0]//10 != nums[-1]//10 else "PASS")
            self.assertEqual(marks["repairs"], [[marks["repairs"][0][0], list(nums)]])

    def test_independent_tail_and_reuse(self):
        for kind in ("same", "fresh"):
            for fault in ("auto", "auto-late"):
                status, marks, _, _ = self.simulate("live-edge-"+kind, fault)
                self.assertEqual(status, "PASS", marks)
                self.assertEqual(marks["tail"][0][1], list(range(20, 24)))
                self.assertEqual(marks["repairs"], [[4050, [9]], [6675, [10]]])
        self.assertEqual(self.simulate("live-edge-fresh", "auto-wrong")[0], "FAIL")
        status, marks, _, _ = self.simulate("completed-three-same", "drift", 2000)
        self.assertEqual(status, "FAIL")
        self.assertEqual(marks["offsets"], [2000, 3000])

    def test_burst_record(self):
        row = dict(role="q2spacing", ports=[12345, 12346])
        packet = b"\x54\x01\x41\x00orig\xb5large\xd1\x07\x08"
        replies = [b"\x54\x45\x00"+bytes([n])+b"orig" for n in range(24)]
        lines = [f"RX 12345 {packet.hex()}", "READ 1"]
        lines.extend(f"TX 12345 {frame.hex()}" for frame in replies)
        stream = queue.Queue()
        for line in [*lines, "DONE poll 0", "DONE poll 1"]:
            stream.put(line)
        entry = {"cmd": ["poll", 0], "in": [0, packet.hex()],
                 "out": [[0, frame.hex()] for frame in replies], "lines": []}
        driver.read_step(stream, row["role"], entry)
        self.assertEqual(stream.get_nowait(), "DONE poll 1")
        self.assertEqual(entry["lines"], lines)
        self.assertEqual(driver.parse(row, entry, "poll", 0, packet), (replies, ["READ 1"]))
        for role, limit in (("q2spacing", 32), ("client", 20)):
            entry["lines"] = []
            for line in ["POLL_ERROR"] * limit + ["DONE poll 0"]:
                stream.put(line)
            with self.assertRaisesRegex(ValueError, "unfinished step"):
                driver.read_step(stream, role, entry)
            self.assertEqual(stream.get_nowait(), "DONE poll 0")
            with self.assertRaisesRegex(ValueError, "unrecordable step"):
                driver.parse(dict(row, role=role), entry, "poll", 0, packet)

    def test_handler_chronology(self):
        ports = [12345, 12346]
        row = dict(role="q2spacing", ports=ports)
        for tick, event in ((0, "READ 1"), (4100, "READ 2")):
            packet = b"\x51\x01\x00\x01a"
            reply = b"\x51\x45\x00\x03a"
            rx = f"RX {ports[0]} {packet.hex()}"
            tx = f"TX {ports[0]} {reply.hex()}"
            step = {"cmd": ["poll", tick], "in": [0, packet.hex()],
                    "out": [[0, reply.hex()]], "lines": [rx, event, tx]}
            self.assertEqual(driver.parse(row, step, "poll", tick, packet), ([reply], [event]))
            step["lines"] = [rx, tx, event]
            with self.assertRaisesRegex(ValueError, "handler observation"):
                driver.parse(row, step, "poll", tick, packet)
        for fault in ("prefix-duplicate", "prefix-read"):
            status, marks, _, _ = self.simulate("live-pair-same", fault)
            self.assertEqual(status, "FAIL")
            self.assertNotIn("blocked", marks)

    def test_wire_and_effects(self):
        self.assertEqual(self.simulate("live-edge-fresh", "count-poll")[0], "INCOMPLETE")
        self.assertEqual(self.simulate("live-edge-fresh", "wrong-count-poll")[0], "FAIL")
        for case in ("live-pair-fresh", "completed-edge2-same"):
            for fault in ("corrupt", "tag", "age", "token", "mid", "extra", "duplicate",
                          "missing", "count", "peer", "block", "burst-error"):
                self.assertEqual(self.simulate(case, fault)[0], "FAIL", (case, fault))
            for fault in ("prefix", "poll"):
                self.assertEqual(self.simulate(case, fault)[0], "INCOMPLETE", (case, fault))
        self.assertEqual(self.simulate("live-pair-fresh", "tail")[0], "FAIL")
        self.assertEqual(self.simulate("live-pair-fresh", "reread")[0], "FAIL")
        self.assertEqual(self.simulate("completed-three-same", "retained")[0], "PASS")


class ResponseProgress(unittest.TestCase):
    def simulate(self, case, *, due=2625, fault=""):
        original = b"orig"
        number = 0
        last = 0
        requests = []
        attempts = []

        def step(action, tick, packet=None, channel=0):
            nonlocal last, number
            self.assertEqual(action, "poll")
            attempts.append(tick)
            if channel:
                self.assertEqual(packet, b"\x42\x01\x62\x01q\x01\xb4sink")
                if fault == "counter-error":
                    return [], ["POLL_ERROR"]
                value = 2 if fault in ("count", "wrong-count-poll") else 1
                events = ["POLL_ERROR"] if fault.endswith("count-poll") else []
                return [b"\x62\x45\x62\x01q\x01\xff\x00\x00\x00"+bytes([value])], events
            token = original
            if packet:
                self.assertEqual(packet[8:14], b"\xb5large")
                self.assertEqual(packet[14:], {0: b"\xd1\x07\x08", 10: b"\xd1\x07\xa8",
                                               20: b"\xd2\x07\x01\x48"}[number])
                expected = original
                if number and case.endswith("fresh"):
                    expected = b"c-10" if number == 10 else b"c-20"
                self.assertEqual(packet[4:8], expected)
                requests.append([tick, number])
                if fault == "control-token":
                    token = expected
            elif number >= 24:
                return ([b"bad"] if fault == "extra" else []), []
            elif tick-last < due:
                if fault == "unknown":
                    return [], ["POLL_ERROR"]
                return [], []
            if fault == "no-prefix" and not number:
                return [], []
            effects = ["READ 1"] if not number else (["READ 2"] if fault == "reread" else [])
            burst = (fault == "all" and number == 0) or (fault == "catch-up" and number == 10)
            nums = list(range(number, 24 if burst else min(number+10, 24)))
            number += len(nums)
            frames = []
            for n in nums:
                data = bytes(i % 251 for i in range(n*16, min(n*16+16, 373)))
                value = n*16 + (0 if n == 23 else 8)
                opts = [(4, b"v1"), (12, b"*"), (14, b"%"), (28, b"\x01\x75"),
                        (31, value.to_bytes(1+int(n >= 16), "big"))]
                frames.append(driver.wire.coap_message(69, 100+n, token, opts, data, non=True))
            if fault == "duplicate-prefix" and number == 10:
                frames.append(frames[0][:2]+b"!!"+frames[0][4:])
            if fault == "partial" and number == 20:
                frames.pop()
            if fault == "late-error" and number == 20:
                effects.append("POLL_ERROR")
            last = 0 if fault == "overdue" and number == 20 else tick
            return frames, effects

        verdict, marks = driver.judge({"role": "q2spacing", "case": "progress-"+case}, step)
        return verdict, marks, requests, attempts

    def test_late_poll_schedule(self):
        plan = driver.plan([Path(__file__)], reply_late_poll=True)
        self.assertEqual(plan["profile"], suite.LATE_PROFILE)
        expected = [[0, "q2spacing", case] for case in
                    ("late-three-same", "late-three-fresh", "progress-late-same")]
        self.assertEqual(plan["order"], expected + expected[::-1])
        for conflict in ("reply_spacing", "reply_progress"):
            with self.assertRaises(ValueError):
                driver.plan([Path(__file__)], reply_late_poll=True, **{conflict: True})

    def test_late_original_poll(self):
        for delay in (1999, 2000, 2625, 3000, 3001, 9000):
            result, marks, sent, ticks = self.simulate("late-same", due=delay)
            self.assertEqual(result, "PASS" if 2000 <= delay <= 3000 else "FAIL", marks)
            self.assertEqual(sent, [[0, 0]])
            if delay <= 3000:
                self.assertEqual(ticks[:5], [0, 8000, 8000, 8001, 9999])
            if result == "PASS":
                self.assertEqual(marks["automatic"], [[10, 8000], [20, delay]])
                self.assertEqual(marks["count"], 1)
        for fault in ("overdue", "extra", "reread", "count", "partial"):
            self.assertEqual(self.simulate("late-same", fault=fault)[0], "FAIL", fault)
        self.assertEqual(self.simulate("late-same", fault="late-error")[0], "INCOMPLETE")
        for fault, due, end in (("all", 2000, 0), ("catch-up", 2000, 8000),
                                ("overdue", 2000, 8000), ("", 1999, 9999)):
            result, marks, _, ticks = self.simulate("late-same", fault=fault, due=due)
            self.assertEqual(result, "FAIL", marks)
            self.assertEqual(ticks[-2:], [end+4000, end+4001])
            self.assertEqual(marks["count"], 1)
        self.assertNotIn("count", self.simulate("late-same", fault="partial")[1])

    def test_progress_schedule(self):
        plan = driver.plan([Path(__file__)], reply_progress=True)
        self.assertEqual(plan["profile"], suite.PROGRESS_PROFILE)
        self.assertEqual(len(plan["order"]), 16)
        self.assertEqual(plan["order"][:8], plan["order"][8:][::-1])
        self.assertEqual(len(set(map(tuple, plan["order"]))), 8)
        with self.assertRaises(ValueError):
            driver.plan([Path(__file__)], reply_progress=True, reply_spacing=True)
        for _, role, case in plan["order"]:
            self.assertEqual(role, "q2spacing")
            result, marks, sent, _ = self.simulate(case.removeprefix("progress-"))
            self.assertEqual(result, "PASS", marks)
            count = {"timely": 0, "first": 1, "second": 1, "both": 2}[case.split("-")[1]]
            self.assertEqual(len(marks["automatic"]), count)
            self.assertEqual(len(sent), 3-count)
            self.assertEqual(marks["count"], 1)

    def test_withholding_and_late_recovery(self):
        for due in (1999, 2000, 2625, 3000, 4000, 8001):
            result, marks, sent, ticks = self.simulate("both-fresh", due=due)
            self.assertEqual(result, "PASS" if 2000 <= due <= 3000 else "FAIL", marks)
            if due > 3000:
                self.assertEqual(marks["missed"], [10, 20])
                self.assertEqual(marks["count"], 1)
                self.assertEqual(marks["delayed"], [[10, 8000], [20, 16000]] if due > 7999 else [])
            if due == 8001:
                self.assertEqual(sent, [[0, 0], [8000, 10], [16000, 20]])
                self.assertTrue({1999, 3000, 7999, 11000, 15999}.issubset(ticks))

    def test_progress_limits(self):
        self.assertNotIn("blocked", self.simulate("timely-same", fault="duplicate-prefix")[1])
        self.assertEqual(self.simulate("timely-same", fault="count-poll")[0], "INCOMPLETE")
        self.assertEqual(self.simulate("timely-same", fault="wrong-count-poll")[0], "FAIL")
        self.assertEqual(self.simulate("both-same", fault="count-poll", due=8001)[0], "FAIL")
        for fault in ("extra", "control-token", "count", "partial", "reread", "duplicate-prefix"):
            self.assertEqual(self.simulate("timely-fresh", fault=fault)[0], "FAIL", fault)
        for fault in ("no-prefix", "unknown", "late-error", "counter-error"):
            self.assertEqual(self.simulate("both-same", fault=fault)[0], "INCOMPLETE", fault)
        self.assertEqual(self.simulate("both-fresh", fault="late-error", due=8001)[0], "FAIL")
