"""Synthetic counterexamples for the expiry profile. No endpoint credit."""
from pathlib import Path
import unittest

import q1_cancel as harness
import q2_expiry as expiry


def reply(n, version, mid, token=b"orig"):
    options = [(4, b"v1" if version else b"v0"), (6, b"\x01" if version else b""),
               (14, b"\x02\x58"), (28, b"\x40"), (31, b"\x11" if n else b"\x09")]
    data = b"\xa5"*32 if version else bytes(range(32*n, 32*n+32))
    return harness.wire.coap_message(69, mid, token, options, data, non=True)


def simulate(case, edit=None):
    calls = []
    age, target = case.split("-", 1)

    def step(cmd, tick, packet, port):
        calls.append((cmd, tick, packet, port))
        frames, events = [], []
        if cmd == "register":
            events.append("OFFER true")
        if cmd == "complete":
            frames = [reply(0, 0, 65535), reply(1, 0, 0)]
        if cmd == "cycle":
            n = 4096 * (len(calls)-3)
            events.append(f"CYCLE 1 {n} {min(n+4096, 65534)}")
        if cmd == "poll" and packet and packet[:2] == b"\x54\x01":
            n = tick-247002
            frames = [b"\x54\x45" + ((65535+n) % 65536).to_bytes(2, "big")
                      + b"new" + bytes([n]) + b"\xffx"]
        if cmd == "signal" and not (age == "144999" and target.startswith("own-")):
            frames = [reply(0, 1, 1), reply(1, 1, 2)]
        events.append("NEXT None")
        if edit:
            edit(cmd, frames, events)
        return frames, events

    row = dict(role="expiry-unprotected", case=case)
    return harness.judge(row, step), calls


class Expiry(unittest.TestCase):
    def test_schedule(self):
        plan = harness.plan([Path(__file__)], notify_expiry=True)
        cases = plan["order"]
        self.assertEqual(plan["profile"], "app-q2-notify-expiry/1")
        self.assertEqual(len(cases), 108)
        self.assertEqual(cases, cases[::-1])
        self.assertEqual(len(set(map(tuple, cases))), 54)
        self.assertEqual(sum("reuse" in name for _, _, name in cases), 12)
        self.assertFalse(any("reuse" in name and role == "expiry-protected" for _, role, name in cases))
        with self.assertRaisesRegex(ValueError, "separate control"):
            harness.plan([Path(__file__)], notify_expiry=True, notify_age=True)

    def test_clock_starts_at_completion(self):
        for age in (144999, 145000, 145001, 247000):
            for target in ("own-0", "own-1", "foreign-0", "foreign-1", "silent", "unrelated"):
                (status, marks), calls = simulate(f"{age}-{target}")
                self.assertEqual(status, "PASS")
                self.assertEqual([c[1] for c in calls], [0, 1, age+1, age+5001, age+10001])
                expected = None
                if target != "silent":
                    mid = 1 if target == "unrelated" else (65535 if target.endswith("-0") else 0)
                    expected = b"\x70\x00" + mid.to_bytes(2, "big")
                self.assertEqual(calls[2][2:], (expected, int(target.startswith("foreign-"))))
                self.assertEqual(bool(marks["changed"]), not (age == 144999 and target.startswith("own-")))

    def test_observed_reuse(self):
        (status, marks), calls = simulate("reuse-own-1")
        self.assertEqual(status, "PASS")
        self.assertEqual(marks["reused"], [65535, 0])
        self.assertEqual(calls[2:18], [("cycle", 2, None, 0)]*16)
        self.assertEqual(calls[20], ("poll", 247004, b"\x70\x00\x00\x00", 0))
        for stage in ("cycle", "poll"):
            def change(cmd, frames, events):
                if stage == cmd == "cycle":
                    events[0] = "CYCLE 1 0 65534"
                if stage == cmd == "poll" and frames:
                    frames[0] = frames[0][:2] + b"\x00\x05" + frames[0][4:]
            (status, marks), _ = simulate("reuse-own-0", change)
            self.assertEqual(status, "INCOMPLETE")
            self.assertTrue(marks["unknown"] or marks.get("blocked"))

    def test_leaks_and_partial_delivery(self):
        for case, data in (("144999-own-0", [reply(0, 1, 1)]),
                           ("145000-own-1", [reply(0, 1, 1)]),
                           ("145000-own-1", [reply(0, 1, 1), reply(1, 1, 1)]),
                           ("145000-own-1", [reply(0, 1, 1), reply(1, 1, 2, b"else")]),
                           ("reuse-own-1", [reply(0, 1, 0), reply(1, 1, 2)]),
                           ("145000-foreign-1", [])):
            def leak(cmd, frames, events):
                if cmd == "signal":
                    frames[:] = data
            (status, marks), _ = simulate(case, leak)
            self.assertEqual(status, "FAIL")
            self.assertTrue(marks["fault"])

    def test_wrong_destination(self):
        raw = reply(0, 1, 1)
        row = dict(ports=[7777, 7778], role="expiry-protected")
        entry = {"cmd": ["signal", 150001], "in": None, "out": [[1, raw.hex()]],
                 "lines": ["TX 7778 " + raw.hex(), "NEXT None"]}
        _, events = harness.parse(row, entry, "signal", 150001)
        self.assertEqual(events[-1], "WRONG_PEER")

        def misroute(cmd, frames, effects):
            if cmd == "signal":
                effects.extend(events[-1:])
        (status, marks), _ = simulate("145000-own-1", misroute)
        self.assertEqual((status, marks["fault"]), ("FAIL", "wrong peer"))
        entry["lines"].reverse()
        with self.assertRaisesRegex(ValueError, "scheduler"):
            harness.parse(row, entry, "signal", 150001)

    def test_bad_clock(self):
        for digits in ("18446744073709551616", "1\u0665", "00", "-1"):
            def invalid(cmd, frames, events):
                events[-1] = f"NEXT Some({digits})"
            (status, marks), _ = simulate("144999-own-0", invalid)
            self.assertEqual(status, "INCOMPLETE")
            self.assertTrue(marks["unknown"])

    def test_bad_clock_cannot_hide_delivery(self):
        for case in ("144999-own-0", "145000-own-1"):
            def invalid(cmd, frames, events):
                if cmd == "signal":
                    events[-1] = "NEXT Some(18446744073709551616)"
                    if frames:
                        events.append("WRONG_PEER")
                    else:
                        frames.append(reply(0, 1, 1))
            (status, marks), _ = simulate(case, invalid)
            self.assertEqual(status, "FAIL")
            self.assertIn(marks["fault"], ("wrong peer", "unexpected delivery"))
            self.assertEqual(len(marks["unknown"]), 1)

    def test_missing_control_never_crosses_order_age_image_or_mode(self):
        rows = [dict(binary="a", role=role, case=name, status="PASS")
                for _, role, name in expiry.schedule()]
        for change in (dict(binary="b"), dict(status="INCOMPLETE"), dict(status="FAIL")):
            trial = rows[:]
            trial[0] = dict(trial[0], **change)
            results = expiry.assess(trial)
            for index, result in enumerate(results):
                if "-own-" in result["case"]:
                    missing = index < 54 and result["role"] == "expiry-unprotected"
                    self.assertEqual(result["status"], "INCOMPLETE" if missing else "PASS")
            trial = rows[:]
            trial[4] = dict(trial[4], **change)
            results = expiry.assess(trial)
            self.assertEqual(results[16]["status"], "INCOMPLETE")
            self.assertEqual(results[17]["status"], "PASS")
