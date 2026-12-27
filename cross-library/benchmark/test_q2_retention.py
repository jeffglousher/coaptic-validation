"""Independent model for the one-slot GET service profile."""
import copy
from pathlib import Path
import unittest

import q1_cancel as driver
import q2_retention as profile


def model(case):
    kind, age, at = case
    expires = 2 + (60 if age is None else age)*1000
    trace = []
    mid = 0

    def add(action, tick, raw=None, result=(), received=None, held=False, timer=None):
        nonlocal mid
        command = [action, tick]
        lines = list(result)
        if received:
            lines.insert(0, "RX 101 "+received.hex())
        out = []
        if raw:
            data = raw[:2]+mid.to_bytes(2, "big")+raw[4:]
            mid += 1
            lines.append("TX 101 "+data.hex())
            out.append([0, data.hex()])
        wake = "None" if timer is None else f"Some({timer})"
        lines.append(f"SLOT {int(held)} NEXT {wake}")
        trace.append({"cmd": command, "start": len(trace)+1, "end": len(trace)+2,
                      "in": [0, received.hex()] if received else None,
                      "out": out, "lines": lines})

    left = bytes.fromhex("580100007131746f6b656e73b464617461446c656674d1030e")
    right = bytes.fromhex("580100006e6577746f6b656eb464617461457269676874d1030e")
    add("bound" if kind == "bound" else "first", 0, left,
        timer=1002 if kind == "bound" else 145000)
    first = bytes((1+7*i) % 251 for i in range(2819))
    second = bytes((73+7*i) % 251 for i in range(1529))

    def fragment(i, other=False):
        data = second if other else first
        options = [(4, b"two" if other else b"one"), (12, b"\x2a")]
        if other or age is not None:
            options.append((14, bytes([60 if other else age])))
        num = (14, 22)[i] if other else (14, 30, 38)[i]
        options.extend([(28, len(data).to_bytes(2, "big")), (31, bytes([num]))])
        return driver.wire.coap_message(69, (24576 if other else 20480)+i,
                                        b"newtoken" if other else b"q1tokens",
                                        options, data[i*1024:(i+1)*1024], non=True)

    def collected(other):
        data = second if other else first
        age_text = "Some(60)" if other else ("None" if age is None else f"Some({age})")
        return ["CODE Code(69)", "CALL "+(b"newtoken" if other else b"q1tokens").hex(),
                "PEER true Some(NonConfirmable)", f"MID Some({24576 if other else 20480})",
                "META Some(42) "+age_text, "ETAG "+("74776f" if other else "6f6e65"),
                "PAYLOAD 1024 true true", f"AT Some({at+2 if other else 2})",
                "DATA "+data[:128].hex(), "BODY "+data.hex()]

    timer = min(4002, expires)
    for i in (0, 2):
        add("poll", 2, received=fragment(i), held=True, timer=timer)
    times = [4002, 12002, 28002, 60002, 124002]
    for tick in sorted(set(times[:4]+[expires, at])):
        if tick > at or tick == at and kind == "finish":
            break
        raw = None
        if tick == timer and tick < expires:
            raw = left[:-1]+b"\x16"
            timer = min(expires, times[times.index(tick)+1])
        add("poll", tick, raw, held=tick < expires, timer=timer if tick < expires else None)
    if kind == "finish":
        add("poll", at, received=fragment(1), held=at < expires)
        add("read", at, result=collected(False) if at < expires else ["FAIL TimedOut"])
    else:
        if kind == "cancel":
            add("cancel", at, result=["CANCEL true" if at < expires else "CANCEL false"])
        occupied = kind != "cancel" and at < expires
        add("other", at, right, held=occupied, timer=timer if occupied else at+145000)
        full = kind == "slot" and at+2 < expires
        add("poll", at+2, received=fragment(0, True), held=True, timer=timer if full else at+4002)
        occupied = full and at+3 < expires
        add("poll", at+3, received=fragment(1, True), held=not full or occupied,
            timer=timer if occupied else None)
        add("check", at+3, result=["FAIL BlockTransfer(Saturated)"] if full else collected(True),
            held=occupied, timer=timer if occupied else None)
        if kind == "slot":
            add("cancel", at+4, result=["CANCEL true" if occupied else "CANCEL false"])
        cancelled = occupied or kind == "cancel" and at < expires
        reason = "DeadlineExceeded" if kind == "bound" else ("Cancelled" if cancelled else "TimedOut")
        add("read", at+4, result=["FAIL "+reason])
    return dict(case=case, role="retention", steps=trace, ports=[101, 102], start=0, end=99,
                worker=[1, 1, 100], after=[1, 1, 100], exit=0)


def run_model(row):
    events = iter(row["steps"])

    def step(action, tick, packet):
        return driver.parse(row, next(events), action, tick, packet)

    row["status"], row["marks"] = driver.judge(row, step)
    return driver.replay(row)


class Retention(unittest.TestCase):
    def test_boundaries(self):
        path = Path(__file__)
        plan = driver.plan([path], retention_boundary=True)
        self.assertEqual(plan["profile"], profile.BOUNDARY)
        self.assertNotEqual(plan["profile"], profile.PROFILE)
        order = plan["order"]
        self.assertEqual(len(order), 72)
        self.assertEqual(order[:36], order[:35:-1])
        self.assertTrue(all(row[:2] == [0, "retention"] for row in order))
        cases = {tuple(row[2]) for row in order}
        self.assertEqual(len(cases), 36)
        prior = {tuple(row[2]) for row in profile.schedule()}
        self.assertEqual(len(cases & prior), 7)
        for age, expiry in ((1, 1002), (4, 4002), (5, 5002), (12, 12002),
                            (28, 28002), (None, 60002)):
            for kind in ("finish", "slot"):
                for delta in (-1, 0, 1):
                    tick = expiry + delta
                    case = [kind, age, tick-(2 if kind == "slot" else 0)]
                    with self.subTest(case=case):
                        self.assertIn(tuple(case), cases)
                        incoming = [at for _, at, packet in profile.steps(case) if packet]
                        self.assertEqual(incoming[2], tick)
                        self.assertEqual(run_model(model(case)), "PASS")
        with self.assertRaises(ValueError):
            driver.plan([path], retention=True, retention_boundary=True)

    def test_tied_arrival(self):
        for kind, at, action in (("slot", 4000, "check"), ("finish", 4002, "read")):
            row = model([kind, 4, at])
            wrong = model([kind, 4, at-1])
            result = next(e for e in row["steps"] if e["cmd"][0] == action)
            early = next(e for e in wrong["steps"] if e["cmd"][0] == action)
            result["lines"][:-1] = early["lines"][:-1]
            self.assertEqual(run_model(row), "FAIL")
            failure = "second delivery" if kind == "slot" else "first call disposition"
            self.assertIn(failure, row["marks"]["faults"])

    def test_schedule(self):
        path = Path(__file__)
        plan = driver.plan([path], retention=True)
        self.assertEqual(plan["profile"], profile.PROFILE)
        cases = plan["order"]
        self.assertEqual(len(cases), 76)
        self.assertEqual(cases[:38], cases[:37:-1])
        self.assertEqual(len(set(tuple(v[2]) for v in cases)), 38)
        self.assertTrue(all(v[:2] == [0, "retention"] for v in cases))
        for _, _, case in cases[:38]:
            with self.subTest(case=case):
                self.assertEqual(run_model(model(case)), "PASS")
        with self.assertRaises(ValueError):
            driver.plan([path], retention=True, notify_age=True)

    def test_refusals(self):
        for at in (999, 1001, 1002, 1003):
            row = model(["slot", 1, at])
            result = next(e for e in row["steps"] if e["cmd"][0] == "check")
            self.assertEqual(run_model(row), "PASS")
            self.assertEqual(result["lines"][0].startswith("FAIL"), at == 999)
            result["lines"][:-1] = ["FAIL BlockTransfer(Saturated)" if at != 999 else "PENDING"]
            self.assertEqual(run_model(row), "FAIL")
            self.assertEqual(driver.replay(row), "FAIL")
            row["status"] = "PASS"
            with self.assertRaises(ValueError):
                driver.replay(row)

    def test_expiry(self):
        for fault in ("slot", "wake", "request", "outcome", "prefix", "body", "age", "timer"):
            with self.subTest(fault=fault):
                row = model(["finish", 1 if fault in ("slot", "wake", "request", "outcome") else 180, 4004])
                self.assertEqual(run_model(row), "PASS")
                events = row["steps"]
                if fault == "slot":
                    events[3]["lines"][-1] = "SLOT 1 NEXT Some(4002)"
                elif fault == "wake":
                    events[2]["lines"][-1] = "SLOT 1 NEXT Some(4002)"
                elif fault == "request":
                    event = next(v for v in events if v["cmd"][1] == 4002)
                    data = events[0]["out"][0][1].replace("58010000", "58010001")[:-2]+"16"
                    event["out"] = [[0, data]]
                    event["lines"].insert(0, "TX 101 "+data)
                elif fault == "outcome":
                    events[-1]["lines"][0] = "FAIL Reset"
                elif fault == "timer":
                    events[-1]["lines"][-1] = "SLOT 0 NEXT Some(124002)"
                else:
                    events[-1]["lines"][{"prefix": 8, "body": 9, "age": 4}[fault]] += "00"
                self.assertEqual(run_model(row), "FAIL")

    def test_late_poll(self):
        # If a poll crosses the nominal boundary, count the stale repair
        # without also claiming that the retransmission interval was short.
        row = model(["slot", None, 60001])
        trigger = next(e for e in row["steps"] if e["cmd"] == ["poll", 60003])
        data = "580100057131746f6b656e73b464617461446c656674d10316"
        trigger["out"] = [[0, data]]
        trigger["lines"].insert(1, "TX 101 "+data)
        self.assertEqual(run_model(row), "FAIL")
        self.assertEqual(row["marks"]["faults"], ["repair after retirement"])

    def test_evidence(self):
        row = model(["slot", None, 60002])
        self.assertEqual(run_model(row), "PASS")
        for fault in ("missing", "moved", "external", "clock", "marks"):
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                bad = copy.deepcopy(row)
                event = bad["steps"][0]
                if fault == "missing":
                    event["lines"].pop()
                elif fault == "moved":
                    event["lines"].reverse()
                elif fault == "external":
                    event["out"].clear()
                elif fault == "clock":
                    event["end"] = 100
                else:
                    bad["marks"]["limit_ms"] = 60000
                driver.replay(bad)
