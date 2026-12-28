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

    def test_poll_receipt_follows_all_sends(self):
        tx = ["TX 100 50450001", "TX 100 50450002"]
        wake = "NEXT Some(4000)"
        error = "ERROR Unknown"
        for role in ("protected", "unprotected"):
            row = dict(role=role, ports=[100, 101])

            def parse(lines):
                entry = {"cmd": ["poll", 2000], "in": None, "lines": lines,
                         "out": [[0, "50450001"], [0, "50450002"]]}
                return harness.parse(row, entry, "poll", 2000)[1]

            self.assertEqual(parse([*tx, wake]), [wake])
            self.assertEqual(parse([*tx, error, wake]), [error, wake])
            for lines in ([wake, *tx], [tx[0], wake, tx[1]], [*tx, wake, error],
                          [*tx, wake, wake], [error, *tx, wake], [*tx, error, error, wake]):
                with self.subTest(role=role, lines=lines), self.assertRaisesRegex(ValueError, "poll"):
                    parse(lines)

    def test_scheduler_values_without_a_required_deadline(self):
        # Even an idle poll must have a possible next_timeout() observation.
        def check(value, extra=False):
            def edit(t, frames, events):
                if t == 4300:
                    events.pop()
                    if value is not None:
                        events.append(value)
                    if extra:
                        frames.append(reply(21, 99))
            return simulate("registration-explicit", edit)

        for value in ("NEXT None", "NEXT Some(0)", "NEXT Some(18446744073709551615)"):
            with self.subTest(value=value):
                self.assertEqual(check(value)[0], "PASS")
        for value in (None, "NEXT", "NEXT Some(01)", "NEXT Some(18446744073709551616)"):
            with self.subTest(value=value):
                grade, marks = check(value)
                self.assertEqual((grade, marks["faults"]), ("INCOMPLETE", []))
                self.assertEqual(check(value, extra=True)[0], "FAIL")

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


def completed(case, edit=None, *, reset_at=None):
    # Check the outgoing stimulus at each tick independently of the driver.
    kind, target = case.split("-", 1)
    label = "continue-" if reset_at is None else f"continue-{reset_at}-"
    reset_at = 250 if reset_at is None else reset_at
    repair = target == "repair"
    foreign = target.startswith("foreign-")
    changes = kind == "change" or target in ("silent", "unrelated") or foreign
    ticks = [0, 100, 200]
    if repair:
        if changes:
            ticks.extend([4000, 5000, 5100, 5200])
        start = 5000 if changes else 0
        ticks.extend([start+4299, start+4300, start+6300])
    else:
        ticks.extend([reset_at, 4999, 5000])
        if changes:
            ticks.extend([5100, 5200])
        ticks.extend([9000, 15000])

    def step(cmd, tick, packet, channel):
        if tick != ticks.pop(0) or cmd != ("signal" if tick == 5000 else "poll"):
            raise ValueError("wrong clock or signal")
        expected = None
        frames = []
        events = ["READ 1", "NEXT None"] if tick == 0 else ["NEXT None"]
        if tick == reset_at:
            if target != "silent":
                mid = 55555 if target == "unrelated" else int(target.split("-")[-1])+1
                expected = b"\x70\x00" + mid.to_bytes(2, "big")
        elif repair and tick == start+4300:
            expected = harness.wire.coap_message(1, 600, b"fix1",
                                                 [(11, b"series"), (31, b"\x01\x51")], non=True)
            frames = [reply(21, 60, int(changes), token=b"fix1", observe=False)]
        elif tick in (0, 100, 200) or (changes and tick in (5000, 5100, 5200)):
            v = int(tick >= 5000)
            n = (tick - 5000*v) // 10
            if tick == 0:
                expected = harness.wire.coap_message(1, 101, b"orig",
                                                     [(6, b""), (11, b"series"), (31, b"\x09")], non=True)
            elif n:
                options = [(11, b"series"), (31, b"\xa9" if n == 10 else b"\x01\x49")]
                expected = harness.wire.coap_message(1, 101+tick, bytes((118, 48+v, n)), options, non=True)
            frames = [reply(i, 22*v+i+1, v) for i in range(n, min(22, n+10))]
        if packet != expected or channel != int(tick == reset_at and foreign):
            raise ValueError("unexpected request or Reset")
        if edit:
            edit(tick, frames, events)
        return frames, events

    verdict, marks = notify.judge(dict(role="unprotected", case=label+case), step)
    if ticks and not marks.get("blocked"):
        raise ValueError("unfinished exchange")
    return verdict, marks


class ExplicitContinue(unittest.TestCase):
    def test_roster(self):
        plan = harness.plan([Path(__file__)], notify_continue=True)
        self.assertEqual(plan["profile"], "app-q2-notify-continue/2")
        order = plan["order"]
        self.assertEqual(len(order), 192)
        self.assertEqual(order[:96], order[96:][::-1])
        variants = set(map(str, range(22))) | {"silent", "unrelated", "repair"}
        variants.update(f"foreign-{n}" for n in range(22))
        expected = {"continue-registration-"+v for v in variants} | {"continue-change-repair"}
        self.assertEqual({tuple(e) for e in order[:96]},
                         {(0, role, case) for role in ("protected", "unprotected") for case in expected})
        with self.assertRaisesRegex(ValueError, "separate"):
            harness.plan([Path(__file__)], notify=True, notify_continue=True)
        for case in expected:
            verdict, marks = completed(case.removeprefix("continue-"))
            self.assertEqual(verdict, "PASS", case)
            if case.endswith("repair"):
                self.assertEqual(marks["discarded"][-1], 21)
                self.assertEqual(marks["complete"], [0, 1] if "change" in case else [0])

    def test_equal_age(self):
        plan = harness.plan([Path(__file__)], notify_age=True)
        self.assertEqual(plan["profile"], "app-q2-notify-age/1")
        with self.assertRaisesRegex(ValueError, "separate"):
            harness.plan([Path(__file__)], notify_age=True, notify_continue=True)
        order = plan["order"]
        self.assertEqual(len(order), 200)
        self.assertEqual(order[:100], order[100:][::-1])
        expected = set()
        for tick, positions in ((250, range(10)), (350, range(10, 20)), (450, range(20, 22))):
            names = {str(n) for n in positions} | {f"foreign-{n}" for n in positions}
            for variant in names | {"silent", "unrelated"}:
                case = "registration-"+variant
                for role in ("protected", "unprotected"):
                    expected.add((0, role, f"continue-{tick}-{case}"))
                self.assertEqual(completed(case, reset_at=tick)[0], "PASS")
        self.assertEqual(set(map(tuple, order[:100])), expected)

        rows = [dict(case=case, role=role, binary="image", status="PASS") for _, role, case in order]
        trial = next(r for r in rows if r["case"] == "continue-350-registration-silent"
                     and r["role"] == "protected")
        trial["status"] = "INCOMPLETE"
        blocked = [i for i, r in enumerate(notify.assess_resets(rows)) if r.get("missing_controls")]
        self.assertEqual([rows[i]["case"] for i in blocked],
                         [f"continue-350-registration-{n}" for n in range(10, 20)])
        self.assertTrue(all(i < 100 and rows[i]["role"] == "protected" for i in blocked))

    def test_silence_requires_controls(self):
        for schedule in (notify.continue_schedule, notify.schedule):
            rows = [dict(role=role, binary="image", case=case, status="PASS")
                    for _, role, case in schedule()]
            half = len(rows) // 2
            self.assertEqual(notify.assess_resets(rows), rows)
            foreign = "foreign-9" if schedule is notify.continue_schedule else "foreign"
            for control in ("silent", "unrelated", foreign):
                trial = next(r for r in rows if r["case"].endswith("registration-"+control)
                             and r["role"] == "protected")
                trial["status"] = "FAIL"
                affected = [r for r in rows[:half] if r["role"] == "protected"
                            and "registration-" in r["case"] and "-foreign-" not in r["case"]
                            and r["case"].split("-")[-1].isdigit()]
                failed = affected[0]
                failed["status"] = "FAIL"
                if control == "foreign-9":
                    affected = [failed, next(r for r in affected if r["case"].endswith("-9"))]
                for before, after in zip(rows, notify.assess_resets(rows), strict=True):
                    if any(before is r for r in affected[1:]):
                        self.assertEqual(before["status"], "PASS")
                        self.assertEqual((after["status"], after["missing_controls"]),
                                         ("INCOMPLETE", [control]))
                    else:
                        self.assertEqual(before, after)
                affected[0]["status"] = trial["status"] = "PASS"

    def test_missed_registration(self):
        def incomplete(t, frames, events):
            if t == 200:
                frames.pop()
        verdict, marks = completed("registration-21", incomplete)
        self.assertEqual((verdict, marks["blocked"]), ("FAIL", "complete registration"))
        self.assertNotIn("reset_mid", marks)

    def test_late_leak_and_lost_controls(self):
        for tick in (250, 4999, 5000, 9000, 15000):
            def extra(t, frames, events):
                if t == tick:
                    frames.append(reply(0, 50, 1))
            self.assertEqual(completed("registration-0", extra)[0], "FAIL")

        def lost(t, frames, events):
            if t == 5000:
                frames.clear()
        for variant in ("silent", "unrelated", "foreign-0", "foreign-21"):
            self.assertEqual(completed("registration-"+variant, lost)[0], "FAIL")

    def test_final_repair(self):
        for wrong in (reply(21, 60, 1), reply(21, 60, 0, token=b"fix1", observe=False),
                      reply(21, 60, 1, token=b"fix1"), reply(20, 60, 1, token=b"fix1", observe=False)):
            def corrupt(t, frames, events):
                if t == 9300:
                    frames[0] = wrong
            self.assertEqual(completed("change-repair", corrupt)[0], "FAIL")

        def broken(t, frames, events):
            if t == 4300:
                frames[0] = b"?"
        self.assertEqual(completed("registration-repair", broken)[0], "INCOMPLETE")


def repaired(case, edit=None):
    """Use nonconsecutive MIDs so neither target can be inferred from the other."""
    mids = [17 + 3*n for n in range(22)]
    target = {"silent": None, "unrelated": 55555, "response": 0, "other": 0,
              "0": mids[0], "foreign-0": mids[0], "21": mids[21], "foreign-21": mids[21]}[case]
    ticks = [0, 100, 200, 4399, 4400, 4450, 11999, 12000, 14000, 16000,
             20000, 25000, 35000, 45000, 55000, 59999]

    def step(cmd, tick, packet, channel):
        if tick != ticks.pop(0) or cmd != ("signal" if tick == 12000 else "poll"):
            raise ValueError("changed schedule")
        foreign = case.startswith("foreign-") or case == "other"
        if channel != int(tick == 4450 and foreign):
            raise ValueError("wrong port")
        frames = []
        events = ["READ 1", "NEXT None"] if not tick else ["NEXT None"]
        if tick in (0, 100, 200):
            start = tick // 10
            frames = [reply(i, mids[i]) for i in range(start, min(22, start+10))]
        elif tick == 4400:
            expected = harness.wire.coap_message(1, 600, b"fix1", [(11, b"series"), (31, b"\x01Q")], non=True)
            if packet != expected:
                raise ValueError("wrong repair request")
            frames = [reply(21, 0, token=b"fix1", observe=False)]
        elif tick == 4450:
            expected = None if target is None else b"\x70\x00" + target.to_bytes(2, "big")
            if packet != expected:
                raise ValueError("wrong Reset")
        elif packet is not None:
            raise ValueError("unexpected request")
        elif tick in (12000, 14000, 16000) and not case.isdigit():
            start = (tick-12000)//200
            frames = [reply(i, 100+i, 1) for i in range(start, min(22, start+10))]
        if edit:
            edit(tick, frames, events)
        return frames, events

    status, marks = notify.judge(dict(role="unprotected", case="continue-repaired-"+case), step)
    if ticks and "blocked" not in marks:
        raise ValueError("short schedule")
    return status, marks


class RepairReset(unittest.TestCase):
    def test_schedule(self):
        plan = harness.plan([Path(__file__)], notify_repair=True)
        self.assertEqual(plan["profile"], "app-q2-notify-repair/1")
        order = plan["order"]
        self.assertEqual(len(order), 32)
        self.assertEqual(order[:16], order[16:][::-1])
        cases = {"silent", "unrelated", "foreign-0", "0", "foreign-21", "21", "response", "other"}
        self.assertEqual({tuple(x) for x in order[:16]},
                         {(0, role, "continue-repaired-"+c) for role in ("unprotected", "protected") for c in cases})
        for case in cases:
            status, marks = repaired(case)
            self.assertEqual(status, "PASS", case)
            self.assertEqual(marks["complete"], [0] if case.isdigit() else [0, 1])
            self.assertEqual(marks["repair_mid"], 0)
        with self.assertRaises(ValueError):
            harness.plan([Path(__file__)], notify_repair=True, notify_continue=True)

    def test_repair_prerequisites(self):
        for bad, grade in ((reply(21, 0, token=b"fix1"), "FAIL"),
                           (reply(21, 17, token=b"fix1", observe=False), "FAIL"),
                           (reply(21, 0, token=b"orig", observe=False), "FAIL"),
                           (b"?", "INCOMPLETE")):
            def corrupt(t, frames, events):
                if t == 4400:
                    frames[0] = bad
            status, marks = repaired("response", corrupt)
            self.assertEqual(status, grade)
            self.assertEqual(marks["blocked"], "repair prerequisite")
            self.assertNotIn("reset_mid", marks)

    def test_termination_and_progress(self):
        def lost(t, frames, events):
            if t >= 12000:
                frames.clear()

        def leak(t, frames, events):
            if t == 59999:
                frames.append(reply(0, 100, 1))

        for case in ("response", "other", "silent", "unrelated", "foreign-0", "foreign-21"):
            self.assertEqual(repaired(case, lost)[0], "FAIL")
        for case in ("0", "21"):
            self.assertEqual(repaired(case, leak)[0], "FAIL")

    def test_diagnostics(self):
        base = dict(role="protected", case="continue-repaired-response", status="INCOMPLETE")
        rows = [dict(base, index=0, error="interrupted"),
                dict(base, index=1, marks={"blocked": "repair prerequisite", "unknown": [[4400, "decode"]]}),
                dict(base, index=2, raw_status="FAIL", missing_controls=["other"], marks={"faults": [[12000, "blocks"]]}),
                dict(base, index=3, status="PASS")]
        interrupted, blocked, unassessed = notify.repair_diagnostics(rows)
        self.assertTrue(interrupted["interrupted"])
        self.assertFalse(blocked["interrupted"])
        self.assertEqual(blocked["unknown"], [[4400, "decode"]])
        self.assertEqual(blocked["blocked"], "repair prerequisite")
        self.assertEqual(unassessed["trial"], "trial-002.json")
        self.assertEqual((unassessed["raw"], unassessed["assessed"]), ("FAIL", "INCOMPLETE"))
        self.assertEqual(unassessed["missing_controls"], ["other"])
        self.assertEqual(unassessed["faults"], [[12000, "blocks"]])

    def test_control_scope(self):
        rows = [dict(binary="b", case=case, role=role, status="PASS", marks={"reset_mid": 0})
                for _, role, case in notify.repair_schedule()]
        self.assertEqual(notify.assess_resets(rows), rows)
        for control in ("silent", "unrelated", "other", "foreign-0", "foreign-21"):
            for raw in ("PASS", "FAIL"):
                trial = [r.copy() for r in rows]
                for r in trial[:16]:
                    if r["role"] == "protected":
                        if r["case"] == "continue-repaired-"+control:
                            r["status"] = "FAIL"
                        if r["case"] == "continue-repaired-response":
                            r["status"] = raw
                results = [r for r in notify.assess_resets(trial) if r["case"] == "continue-repaired-response"]
                self.assertEqual([r["status"] for r in results], ["PASS", "INCOMPLETE", "PASS", "PASS"])
                self.assertEqual(results[1]["raw_status"], raw)
                self.assertEqual(results[1]["missing_controls"], [control])
