"""Counterexamples for immediate selection, refusal and recovery."""
from pathlib import Path
import unittest

import q1_cancel as harness
import q2_single as s


def trial(case, change=None, early_refusal=False, *, details=False):
    calls = 0
    mid = 200
    sequence = iter(s.probes(case))
    packets = {k: packet for packet, k in s.expected().items()}

    def step(action, tick, packet):
        nonlocal calls, mid
        events, out = [], []
        if tick == 11001:
            out = [b"\x62\x45\x02\x2bcc\xff"+calls.to_bytes(4, "big")]
        else:
            p = next(sequence)
            assert (action, tick, packet) == ("poll", p.tick, p.request or None)
            route = p.handler
            if route == "optional":
                route = "" if early_refusal else "other"
            if route:
                calls += 1
                events = [f"READ {calls} {route}"]
            if packet and packet[0] == 68:
                out.append(b"\x60\x00"+packet[2:4])
            for item in p.wanted:
                f = packets[item]
                out.append(f[:2]+mid.to_bytes(2, "big")+f[4:])
                mid += 1
        if change:
            change(tick, out, events)
        return out, events

    result = s.judge(dict(case=case), step)
    return result if details else result[0]


class Immediate(unittest.TestCase):
    def test_roster(self):
        plan = harness.plan([Path(__file__)], immediate_reply=True)
        self.assertEqual(plan["order"], s.schedule())
        self.assertEqual(len(set(s.CASES)), 11)
        self.assertEqual(s.schedule()[11:], s.schedule()[10::-1])
        with self.assertRaises(ValueError):
            harness.plan([Path(__file__)], immediate_reply=True, deferred_reply=True)
        for case in s.CASES:
            ticks = [p.tick for p in s.probes(case)]
            self.assertEqual(ticks, sorted(ticks))
            self.assertEqual(trial(case), "PASS", case)
            self.assertEqual(trial(case, early_refusal=True), "PASS", case)

    def test_wire(self):
        packet = next(s.probes("con")).request
        self.assertEqual(packet, b"\x44\x01\x00\x6eorig\xb5large\xd1\x07\x80\x01\xa0")
        self.assertEqual(s.expected()[b"\x54\x45\0\0orig\x42v1\x81\x2a\xd1\x03\xb8\x31\xb0\xff"
                                      +bytes(range(176, 184))], "11")
        for tick in (0, 2625, 5300, 11001):
            def corrupt(t, frames, events):
                if t == tick and frames:
                    frames[-1] = frames[-1][:-1]
            self.assertEqual(trial("classic", corrupt), "FAIL")
        self.assertEqual(trial("duplicate", lambda t, f, e: f.clear() if t == 50 else None), "FAIL")
        self.assertEqual(trial("con", lambda t, f, e: f.reverse() if t == 0 else None), "FAIL")

    def test_pressure(self):
        for case in ("classic", "queue"):
            for index in (0, 1):
                def omit(t, frames, events):
                    if t == 2625 and frames:
                        del frames[index]
                self.assertEqual(trial(case, omit), "FAIL")
            self.assertEqual(trial(case, lambda t, f, e: f.clear() if t == 5300 else None), "FAIL")
        self.assertEqual(trial("busy", lambda t, f, e: e.append("READ 2 large") if t == 50 else None), "FAIL")

    def test_clock(self):
        def burst(t, frames, events):
            if t == 0:
                f = next(frame for frame, name in s.expected().items() if name == "10")
                frames.append(f)
            if t == 2625:
                frames.clear()
        self.assertEqual(trial("con", burst), "FAIL")
        self.assertEqual(trial("con", lambda t, f, e: e.append("POLL_ERROR") if t == 0 else None),
                         "INCOMPLETE")
        self.assertEqual(trial("con", lambda t, f, e: e.append("WRONG_PEER") if t == 0 else None),
                         "FAIL")
        self.assertEqual(trial("tail", lambda t, f, e: f.append(f[0]) if t == 2625 and f else None), "FAIL")

    def test_independent_order(self):
        row = dict(role="q2single", ports=[10, 11])
        probe = next(p for p in s.probes("classic") if p.tick == 2625)
        packets = {name: p for p, name in s.expected().items()}
        due = packets["10"]
        busy = packets["busy"]
        request = probe.request

        def parse(req, before, after):
            lines = ["RX 10 "+req.hex()] + ["TX 10 "+p.hex() for p in before]
            lines += ["READ 2 other"] + ["TX 10 "+p.hex() for p in after]
            entry = {"cmd": ["poll", 2625], "in": [0, req.hex()], "lines": lines,
                     "out": [[0, p.hex()] for p in before+after]}
            return harness.parse(row, entry, "poll", 2625, req)

        self.assertEqual(parse(request, [due], [busy])[0], [due, busy])
        con = next(s.probes("con")).request
        ack = b"\x60\x00"+con[2:4]
        self.assertEqual(parse(con, [ack], [packets["8"]])[0][0], ack)
        with self.assertRaises(ValueError):
            parse(request, [busy], [due])
        with self.assertRaises(ValueError):
            parse(con, [ack, packets["8"]], [])

    def test_released_before_pressure(self):
        packets = {name: p for p, name in s.expected().items()}

        def serve(t, frames, events):
            if t == 0:
                frames.append(packets["10"])
            if t == 2625 and frames:
                original = frames[0]
                replacement = packets["served-classic"]
                frames[:] = [replacement[:2]+original[2:4]+replacement[4:]]

        status, marks = trial("classic", serve, details=True)
        self.assertEqual(status, "FAIL")
        self.assertEqual(marks["pressure"], "unavailable after early delivery")
        self.assertEqual(marks["errors"], [[0, "selection", ["8"], ["8", "10"]]])
        self.assertTrue(any("served-classic" in row[2] for row in marks["timeline"]))
        self.assertEqual(trial("classic", lambda t, f, e: serve(t, f, e) if t else None), "FAIL")
