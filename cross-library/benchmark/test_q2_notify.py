"""Synthetic counterexamples for the notification oracle. No endpoint credit."""
from pathlib import Path
import unittest

import q1_cancel as harness
import q2_notify as notify


def reply(n, mid, v=0, *, token=b"orig", observe=True, size=704, serial=None):
    options = [(4, b"v1" if v else b"v0")]
    if observe:
        options.append((6, (b"\x01" if v else b"") if serial is None else serial))
    value = n*16 + (1 if n == 21 else 9)
    options.extend([(28, size.to_bytes(2, "big")), (31, value.to_bytes(2 if n >= 16 else 1, "big"))])
    payload = b"\xa5"*32 if v else bytes(i % 251 for i in range(n*32, n*32+32))
    return harness.wire.coap_message(69, mid, token, options, payload, non=True)


def simulate(case, edit=None):
    kind, variant = case.split("-")
    reset = variant.isdigit()
    mid = 0
    change = kind == "change"
    start = 5000 if change else 0

    def step(cmd, tick, packet, channel):
        nonlocal mid
        frames = []
        due = None
        elapsed = tick - start
        events = ["READ 1"] if not tick else []
        ranges = {}
        if change and tick < start:
            ranges = {0: (0, 10), 100: (10, 20), 200: (20, 22)}
            elapsed = tick
        else:
            ranges[0] = (0, 10)
            if variant in ("second", "explicit"):
                ranges[100] = (10, 20)
                ranges[2100 if variant == "second" else 200] = (20, 22)
                if 100 <= elapsed < 2100 and variant == "second":
                    due = start + 2100
            else:
                ranges[2000] = (10, 20)
                if not reset:
                    ranges[4000] = (20, 22)
                if elapsed < 4000 and (not reset or elapsed < 2050):
                    due = start + (2000 if elapsed < 2000 else 4000)
        if tick == 2050 + start and variant not in ("explicit", "both", "second", "repair"):
            target = 1 + int(variant) + 22*int(change) if reset else 55555
            expected = None if variant == "silent" else b"\x70\x00" + target.to_bytes(2, "big")
            if variant == "foreign":
                expected = b"\x70\x00" + (20 + 22*int(change)).to_bytes(2, "big")
            if packet != expected or channel != int(variant == "foreign"):
                raise ValueError("wrong reset target")
        if not change and variant in ("silent", "unrelated", "foreign"):
            ranges.update({8100: (0, 10), 10100: (10, 20), 12100: (20, 22)})
        if tick in (5000, 8100) and variant != "repair" and not (change and tick != 5000):
            if cmd != "signal":
                raise ValueError("missing signal")
        v = int(tick >= (5000 if change else 8100))
        for n in range(*ranges.get(elapsed, (0, 0))):
            mid += 1
            frames.append(reply(n, mid, v, observe=kind != "plain"))
        if variant == "repair" and tick == start + 8100:
            if packet[4:8] != b"fix1" or packet[-1] != 177:
                raise ValueError("invalid repair request")
            frames.append(reply(11, mid+1, int(change), token=b"fix1", observe=False))
        events.append(f"NEXT Some({due})" if due else "NEXT None")
        if edit:
            edit(tick, frames, events)
        return frames, events

    return notify.judge(dict(role="unprotected", case=case), step)


class Notifications(unittest.TestCase):
    def test_schedule(self):
        order = notify.schedule()
        self.assertEqual(len(order), 148)
        self.assertEqual(len(set(map(tuple, order[:74]))), 74)
        self.assertEqual(order[:74], order[74:][::-1])
        for side, role, case in order[:74]:
            self.assertEqual(side, 0)
            if role == "unprotected":
                self.assertEqual(simulate(case)[0], "PASS", case)
        with self.assertRaises(ValueError):
            harness.plan([Path(__file__)], notify=True, immediate_reply=True)

    def test_reset(self):
        for num in range(10, 20):
            for kind, when in (("registration", 4000), ("change", 9000)):
                def tail(t, frames, events):
                    if t == when:
                        frames.append(reply(20, 100, int(kind == "change")))
                self.assertEqual(simulate(f"{kind}-{num}", tail)[0], "FAIL")

        def stray(t, frames, events):
            if t == 8100:
                frames.append(reply(0, 100, 1))
        self.assertEqual(simulate("registration-19", stray)[0], "FAIL")

    def test_missing_and_late(self):
        def late(t, frames, events):
            if t in (2000, 4000):
                frames.clear()
            if t == 4100:
                frames.extend(reply(n, n+60) for n in range(10, 20))
            if t == 4200:
                frames.extend(reply(n, n+60) for n in (20, 21))
        status, marks = simulate("registration-both", late)
        self.assertEqual((status, marks["before_recovery"], marks["complete"]), ("FAIL", 10, [0]))
        status, marks = simulate("registration-12", late)
        self.assertEqual((status, marks["blocked"]), ("FAIL", "timer-driven second set"))

    def test_metadata_and_duplicates(self):
        for wrong in (reply(10, 11, size=703), reply(10, 11, token=b"no"),
                      reply(10, 11, serial=b"\x01"), reply(10, 11, observe=False),
                      reply(10, 1), reply(10, 11)[:-1], reply(11, 50)):
            def edit(t, frames, events):
                if t == 2000:
                    frames[0] = wrong
            self.assertEqual(simulate("registration-both", edit)[0], "FAIL")

    def test_repair(self):
        for wrong in (reply(11, 23, token=b"fix1"), reply(11, 23, observe=False)):
            def edit(t, frames, events):
                if t == 8100:
                    frames[0] = wrong
            self.assertEqual(simulate("registration-repair", edit)[0], "FAIL")

    def test_wake(self):
        def later(t, frames, events):
            if t == 0:
                events[-1] = "NEXT Some(60000)"
        self.assertEqual(simulate("registration-both", later)[0], "FAIL")

        for case in ("silent", "foreign", "unrelated", "repair"):
            for tick in ((3999,) if case == "repair" else (2050, 3999)):
                def lost(t, frames, events):
                    if t == tick:
                        events[-1] = "NEXT None"
                self.assertEqual(simulate("registration-"+case, lost)[0], "FAIL")

    def test_unknown(self):
        def broken(t, frames, events):
            if t == 2000:
                frames[0] = b"?"
        self.assertEqual(simulate("registration-both", broken)[0], "INCOMPLETE")
        self.assertEqual(simulate("plain-both", broken)[0], "INCOMPLETE")

        def swap(t, frames, events):
            if t == 3000:
                events.insert(0, "ERROR Unknown")
            if t == 4000:
                frames.reverse()

        def extra(t, frames, events):
            if t == 3000:
                events[:0] = ["ERROR Unknown", "READ 2"]
        for edit in (swap, extra):
            self.assertEqual(simulate("registration-both", edit)[0], "FAIL")

    def test_receive_order(self):
        entry = dict(cmd=["poll", 0], lines=["RX 100 40010000", "TX 100 60450000", "READ 1"],
                     out=[[0, "60450000"]])
        entry["in"] = [0, "40010000"]
        for role in ("protected", "unprotected"):
            with self.assertRaisesRegex(ValueError, "handler"):
                harness.parse(dict(role=role, ports=[100, 101]), entry, "poll", 0,
                              bytes.fromhex("40010000"))

        def leak(t, frames, events):
            if t == 2050:
                packet = bytes.fromhex("70000014")
                entry = {"cmd": ["poll", t], "in": [1, packet.hex()], "out": [[0, "60450000"]],
                         "lines": ["RX 101 70000014", "TX 100 60450000", *events]}
                frames[:], events[:] = harness.parse(dict(role="protected", ports=[100, 101]),
                                                      entry, "poll", t, packet, 1)
        status, marks = simulate("registration-foreign", leak)
        self.assertEqual(status, "FAIL")
        self.assertIn([2050, "wrong peer"], marks["faults"])
