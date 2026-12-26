"""Scripted client responses for the 32 KiB Q-Block1 history controls."""
from pathlib import Path
import unittest

import q1_cancel as driver
import q1_history as suite


class History(unittest.TestCase):
    def run_case(self, case, fault="", *, report_log=None):
        body = (bytes(range(251))*131)[:32768]
        next_num = 0
        due = 0
        mid = 0
        pending = "PENDING"
        reports = {}
        times = []
        repairs = []
        fresh = False

        def emit(nums, corrupt=False):
            nonlocal mid
            data = b"\xa5"*3000 if fresh else body
            tag = b"B" if fresh else b"A"
            token = b"newtoken" if fresh else b"q1tokens"
            out = []
            for n in nums:
                mid += 1
                more = n < (2 if fresh else 31)
                num = n*16 + (14 if more else 6)
                field = num.to_bytes(1 if num < 256 else 2, "big")
                opts = [(11, b"sink"), (19, field), (60, len(data).to_bytes(2, "big")), (292, tag)]
                payload = data[n*1024:n*1024+1024]
                if corrupt and fault == "changed":
                    payload = payload[:-1]+b"\xff"
                if fresh and fault == "old-token":
                    token = b"q1tokens"
                number = 1 if corrupt and fault == "same-mid" else mid
                out.append(driver.wire.coap_message(3, number, token, opts, payload, non=True))
            return out, []

        def step(action, tick, packet=None, channel=0):
            nonlocal next_num, due, pending, fresh
            times.append(tick)
            self.assertEqual(channel, 0)
            if action == "take":
                return [], [pending]
            if action == "cancel":
                pending = "CANCELLED"
                return [], ["CANCEL true"]
            if action == "fresh":
                self.assertIn(pending, ("STORED", "CANCELLED"))
                fresh = True
                pending = "PENDING"
                return emit(range(3))
            if action == "full":
                self.assertEqual(tick, 0)
            else:
                self.assertEqual(action, "poll")
                if tick in (151, 4151, 4153, 8153) and fault == "unknown-"+str(tick):
                    return [], ["POLL_ERROR"]
                if pending != "PENDING":
                    return (emit([1]) if fault == "after" else ([], []))
                if packet:
                    self.assertEqual(packet[:1]+packet[4:12], b"\x58"+(b"newtoken" if fresh else b"q1tokens"))
                    if packet[1] == 68:
                        self.assertEqual(packet[12:], b"\xffsecond" if fresh else b"\xffstored")
                        pending = "SECOND" if fresh and fault != "stale-result" else "STORED"
                        return [], []
                    if packet[1] == 136:
                        self.assertEqual(packet[12:16], b"\xc2\x01\x10\xff")
                        name = packet[2:4]
                        n = packet[-1]
                        self.assertEqual(packet[16:], bytes([n]) if n < 24 else bytes([24, n]))
                        self.assertLess(n, next_num)
                        if report_log is not None:
                            report_log.append(packet)
                        if fault == "low-byte" and any(r[1] == name[1] for r in reports):
                            return [], []
                        if fault == "high-byte" and any(r[0] == name[0] for r in reports):
                            return [], []
                        if fault == "unaligned" and name in b"".join(reports):
                            return [], []
                        if fault == "block-only" and n in repairs:
                            return [], []
                        if name in reports:
                            self.assertEqual(packet, reports[name])
                            if fault == "forget":
                                return emit([n])
                            if fault == "shift":
                                due = tick+2625
                            if fault == "unknown":
                                return [], ["POLL_ERROR"]
                            if fault == "block":
                                return [], ["BLOCK_ERROR Duplicate"]
                            return [], []
                        reports[name] = packet
                        repairs.append(n)
                        if fault == "drop-second" and len(repairs) == 2:
                            return [], []
                        due = tick+2625
                        frames, _ = emit([n], True)
                        return frames, ["WRONG_PEER"] if fault == "peer" else []
                    self.assertEqual(packet[1], 95)
                    self.assertIn(packet[12:], [b"\xd1\x06\x9e", b"\xd2\x06\x01\x3e", b"\xd2\x06\x01\xde"])
                    n = int.from_bytes(packet[14:], "big") >> 4
                    if n != next_num-1 and fault != "stale-advance":
                        return [], []
                elif tick < due - int(fault == "early"):
                    return [], []
            due = tick+2625
            start = next_num
            next_num = min(32, start+10)
            return emit(range(start, next_num))

        result, marks = driver.judge({"role": "continue", "case": "history-"+case}, step)
        self.assertEqual(times, sorted(times))
        self.assertLess(len(times), 64)
        return result, marks, repairs

    def test_roster(self):
        plan = driver.plan([Path(__file__)], upload_history=True)
        cases = ("valid no-continue stale stale-new future stale-future single immediate five five-repeat "
                 "cross cross-repeat lost-repair lost-duplicate cancel tail-repeat").split()
        order = [[0, "continue", "history-"+name] for name in cases]
        self.assertEqual(plan["order"], order+order[::-1])
        self.assertEqual(plan["profile"], suite.PROFILE)
        with self.assertRaises(ValueError):
            driver.plan([Path(__file__)], upload_history=True, repair_feedback=True)
        for case in cases:
            result, marks, repairs = self.run_case(case)
            self.assertEqual(result, "PASS", (case, marks))
            self.assertEqual(marks["peer_writes"], ["B"] if case in ("cancel", "lost-duplicate") else ["A", "B"])
            self.assertEqual(marks["fresh"], "stored")
            if case == "no-continue":
                self.assertEqual(marks["due"], [2625, 5250, 7875])
            if case == "lost-repair":
                self.assertEqual(repairs, [30, 30])
                self.assertEqual(marks["probes"], [[4150, "report", 30, 0], [12150, "report", 30, 1]])
            if case == "lost-duplicate":
                self.assertEqual(repairs, [30])
                self.assertEqual(marks["probes"], [[4150, "report", 30, 0], [12150, "duplicate", "5300"]])

    def test_history_and_pacing(self):
        for base, scheduled in (("single", [1]), ("five", [1, 2, 3, 4, 5, 6]),
                                ("cross", [1, 11, 12, 13, 14, 15])):
            case = "immediate" if base == "single" else base+"-repeat"
            control = self.run_case(base)
            actual = self.run_case(case)
            self.assertEqual(actual[2], scheduled)
            self.assertEqual(actual[1]["due"], control[1]["due"])
            self.assertEqual(len(actual[1]["probes"]), 1+len(scheduled))
            for fault in ("forget", "shift", "changed", "same-mid", "block"):
                self.assertEqual(self.run_case(case, fault)[0], "FAIL", (case, fault))
            self.assertEqual(self.run_case(case, "unknown")[0], "INCOMPLETE")

    def test_loss_and_recovery(self):
        for fault in ("stale-result", "unknown-4153"):
            self.assertEqual(self.run_case("valid", fault)[1]["fresh"], "attempted")
        self.assertEqual(self.run_case("single", "peer")[1]["fresh"], "unstarted")
        for t in (151, 4151, 4153, 8153):
            self.assertEqual(self.run_case("valid", "unknown-"+str(t))[0], "INCOMPLETE")
        verdict, marks, _ = self.run_case("single", "peer")
        self.assertEqual(verdict, "FAIL")
        self.assertEqual(marks["peer_writes"], [])
        for case, fault in (("lost-duplicate", "forget"), ("stale-new", "stale-advance"),
                            ("valid", "stale-result"), ("lost-repair", "drop-second"), ("future", "stale-advance"),
                            ("stale", "stale-advance"), ("no-continue", "early"),
                            ("tail-repeat", "forget"), ("cancel", "old-token"), ("valid", "after")):
            self.assertEqual(self.run_case(case, fault)[0], "FAIL", (case, fault))

    def test_report_id_positions(self):
        plan = driver.plan([Path(__file__)], report_ids=True)
        self.assertEqual(plan["profile"], "unprotected-app-q1-report-ids/1")
        ids = [65534, 65535, 0, 1, 65279, 65280]
        cases = [[0, "continue", f"history-ids-{group}-{slot}"]
                 for group in ("five", "cross") for slot in ("none", 0, 1, 2, 3, 4, 5)]
        self.assertEqual(plan["order"], cases + cases[::-1])
        with self.assertRaises(ValueError):
            driver.plan([Path(__file__)], report_ids=True, upload_history=True)
        for group, nums, due in (("five", [1, 2, 3, 4, 5, 6], [2975]),
                                 ("cross", [1, 11, 12, 13, 14, 15], [2725, 5600])):
            for slot in ("none", 0, 1, 2, 3, 4, 5):
                case = f"ids-{group}-{slot}"
                packets = []
                grade, marks, repairs = self.run_case(case, report_log=packets)
                self.assertEqual(grade, "PASS", (case, marks))
                self.assertEqual([int.from_bytes(p[2:4], "big") for p in packets[:6]], ids)
                self.assertEqual(repairs, nums)
                self.assertEqual(marks["due"], due)
                self.assertEqual(marks["peer_writes"], ["A", "B"])
                self.assertEqual(packets[6:], [] if slot == "none" else [packets[slot]])
                if slot != "none":
                    for fault in ("forget", "shift"):
                        self.assertEqual(self.run_case(case, fault)[0], "FAIL")

    def test_report_match(self):
        plan = driver.plan([Path(__file__)], report_match=True)
        self.assertEqual(plan["profile"], "unprotected-app-q1-report-match/1")
        mids = {"exact": "ffff", "upper": "00ff", "lower": "ff00", "both": "0000"}
        cases = [[0, "continue", "history-match-"+name] for name in mids]
        self.assertEqual(plan["order"], cases + cases[::-1])
        with self.assertRaises(ValueError):
            driver.plan([Path(__file__)], report_match=True, report_ids=True)
        first = bytes.fromhex("5888ffff7131746f6b656e73c20110ff181e")
        for name, mid in mids.items():
            case = "match-"+name
            packets = []
            grade, marks, repairs = self.run_case(case, report_log=packets)
            self.assertEqual(grade, "PASS", (case, marks))
            self.assertEqual(packets, [first, first[:2]+bytes.fromhex(mid)+first[4:]])
            self.assertEqual([p[0] for p in marks["probes"]], [4150, 12150])
            exact = name == "exact"
            self.assertEqual(repairs, [30] if exact else [30, 30])
            self.assertEqual(marks["peer_writes"], ["B"] if exact else ["A", "B"])
            self.assertEqual(marks["terminal"], "cancelled" if exact else "stored")
            self.assertEqual(marks["fresh"], "stored")

    def test_report_match_faults(self):
        for name, fault in (("exact", "forget"), ("upper", "low-byte"), ("lower", "high-byte"),
                            ("both", "block-only"), ("both", "drop-second"), ("both", "changed")):
            grade, marks, _ = self.run_case("match-"+name, fault)
            self.assertEqual(grade, "FAIL", (name, fault))
            self.assertFalse(marks["peer_writes"])
        self.assertEqual(self.run_case("match-exact", "unknown")[0], "INCOMPLETE")

    def test_report_id_partial_matches(self):
        for group in ("five", "cross"):
            for fault in ("low-byte", "high-byte", "unaligned"):
                grade, marks, _ = self.run_case(f"ids-{group}-none", fault)
                self.assertEqual(grade, "FAIL")
                self.assertEqual(marks["fresh"], "unstarted")
                self.assertFalse(marks["peer_writes"])
