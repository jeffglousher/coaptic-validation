"""Independent packet and service model for Observe repair ordering."""
from copy import deepcopy
from itertools import product
from pathlib import Path
import unittest

import q1_cancel as driver
from test_q2_watch import check


TOKEN = "7131746f6b656e73"
OTHER = "6e65787400000001"


def model(case, *, follow=OTHER, destination=0, repair_token=TOKEN):
    _, fmt, t, first, repair, queued = case
    trace = []

    def add(cmd, now, held, timer, rx=None, tx=None, result=(), peer=0):
        lines = ["RX 101 "+rx] if rx else []
        if tx:
            lines.append(f"TX {101+peer} "+tx)
        lines.extend(result)
        due = "None" if timer is None else f"Some({timer})"
        lines.append(f"SLOT {held} NEXT {due}")
        trace.append({"cmd": [cmd, now], "in": [0, rx] if rx else None,
                      "out": [[peer, tx]] if tx else [], "lines": lines,
                      "start": len(trace)+1, "end": len(trace)+2})

    def response(mid, age_from, seq, payload, body=b""):
        full = "true" if body else "false"
        return ["CODE Code(69)", "CALL "+TOKEN, "PEER true Some(NonConfirmable)",
                f"MID Some({mid})", "META Some(42) Some(5)", "ETAG 4"+str(seq),
                f"PAYLOAD {len(payload)} false {full}", f"AT Some({age_from})",
                f"SERIAL Some({seq})", "DATA "+payload.hex(), "BODY "+body.hex()]

    a = bytes(range(48))
    head = "5845032"
    parts = {0: head+"a"+TOKEN+"41412101612a2105d101303108ff"+a[:16].hex(),
             2: head+"c"+TOKEN+"41412101612a2105d101303120ff"+a[32:].hex()}
    prefix = f"5{len(repair_token)//2:x}"
    missing = prefix+"45032b"+repair_token+"4141812a2105d101303118ff"+a[16:32].hex()
    add("first", 0, 0, 145000, tx="58010000"+TOKEN+"605464617461d1070e")
    add("poll", 2, 1, 4002, parts[first])
    add("poll", 3, 1, 4003, parts[2-first])
    add("poll", 4003, 1, 5002, tx=prefix+"010001"+repair_token+"b464617461d10710")
    if repair == "timely":
        add("poll", 4004, 1, 5002, missing)
        add("read", 4004, 0, 5002, result=response(810+first, 2, 1, a[16*first:16*first+16], a))
        add("read", 4004, 0, 5002, result=["PENDING"])
    if t == 5003 and fmt != "continue":
        add("poll", 5002, 0, None)

    due = t+5000
    data = b"newer plain B" if fmt == "short" else bytes(range(48, 96))
    options = {"short": "", "plain": "d10130", "block": "91025130",
               "qblock": "d101303102", "continue": "91085120"}
    hdr = "58450336"+TOKEN+"41422102612a2105"+options[fmt]+"ff"
    if fmt == "continue":
        classic = f"5{len(follow)//2:x}" if follow else None
        request = classic+"010002"+follow+"b464617461c110" if follow else None
        add("poll", t, 1, due, hdr+data[:16].hex(), request, peer=destination)
        add("read", t, 1, due, result=["PENDING"])
        add("poll", t+1, 1, due, missing if repair == "during" else None)
        add("read", t+1, 1, due, result=["PENDING"])
        final = (classic+"450338"+follow+"4142812a210591105120ff"+data[16:32].hex()
                 if follow and follow not in (TOKEN, repair_token) and not destination else None)
        add("poll", t+2, 1, due, final)
        result = response(822, t, 2, data[:16], data[:32]) if final else ["PENDING"]
        now = t+2
        late = repair == "after"
        stored = 1
    else:
        stored = int(fmt in ("block", "qblock"))
        add("poll", t, stored, due, hdr+data.hex())
        result = response(822, t, 2, data, data if stored else b"")
        now = t
        late = repair == "during"
    if fmt == "continue" and not final:
        add("read", now, 0, None, result=["PENDING"])
        add("poll", now+1, 0, None, missing if late else None)
        add("read", now+1, 0, None, result=["PENDING"])
    else:
        if not queued:
            add("read", now, 0, due, result=result)
            add("read", now, 0, due, result=["PENDING"])
        add("poll", now+1, stored if queued else 0, due, missing if late else None)
        if queued:
            add("read", now+1, 0, due, result=result)
            add("read", now+1, 0, due, result=["PENDING"])
        add("read", now+2, 0, due, result=["PENDING"])
    tail = now+3
    add("poll", tail, 0, tail+5000, "58450337"+TOKEN+"41432103612a2105ff6e6578742043")
    add("read", tail, 0, tail+5000, result=response(823, tail, 3, b"next C"))
    add("read", tail+1, 0, tail+5000, result=["PENDING"])
    add("cancel", tail+2, 0, None, result=["CANCEL true"])
    return dict(role="watch", case=case, steps=trace, start=0, end=99, exit=0,
                ports=[101, 102], worker=[1, 2, 100], after=[1, 2, 100])


class ObserveRepair(unittest.TestCase):
    CASE = ["repair", "continue", 5002, 2, "during", True]

    def test_roster(self):
        images = [Path(__file__)]
        plan = driver.plan(images, observe_repair=True)
        self.assertEqual(plan["profile"], "unprotected-app-observe-repair/2")
        expected = set(product(["short", "plain", "block", "qblock"], [4004, 5003],
                               [0, 2], ["during", "omit"], [False, True]))
        expected.update(product(["continue"], [4004, 5002, 5003], [0, 2],
                                ["omit", "during", "after"], [False, True]))
        expected.update(("short", 4005, n, "timely", False) for n in [0, 2])
        order = plan["order"]
        self.assertEqual(len(order), 204)
        self.assertEqual(order[:102], order[102:][::-1])
        self.assertEqual({tuple(case[1:]) for _, _, case in order}, expected)
        for side, role, case in order[:102]:
            with self.subTest(case=case):
                self.assertEqual([side, role, case[0]], [0, "watch", "repair"])
                self.assertEqual(check(model(case)), "PASS")
                self.assertEqual(check(model(case, repair_token="01")), "PASS")
        with self.assertRaises(ValueError):
            driver.plan(images, observe_repair=True, observe_replacement=True)

    def test_request_binding(self):
        for index, request in [
            (0, "58010000"+OTHER+"605464617461d1070e"),
            (3, "50010001b464617461d10710"),  # Empty token outside the service profile.
            (3, "59010001"+OTHER+"00b464617461d10710"),
            (3, "58010001"+OTHER+"605464617461d10710"),  # Unexpected Observe.
            (3, "58010001"+OTHER+"b464617461d10720"),  # Wrong block.
            (3, "58010000"+OTHER+"b464617461d10710"),  # Repeated MID.
        ]:
            with self.subTest(request=request):
                row = model(self.CASE)
                row["steps"] = row["steps"][:4]
                event = row["steps"][index]
                event["out"][0][1] = request
                event["lines"][0] = "TX 101 "+request
                self.assertEqual(check(row), "FAIL")
                reason = "invalid repair" if index else "invalid registration"
                self.assertEqual(row["marks"]["faults"], [[index, reason]])
                self.assertIn("blocked", row["marks"])

    def test_repair_token(self):
        for token in ("00", "7131746f6b656e72"):
            with self.subTest(token=token):
                self.assertEqual(check(model(self.CASE, repair_token=token)), "PASS")

        for follow in ("6e65787400000002", "00"):
            with self.subTest(follow=follow):
                row = model(self.CASE, repair_token=OTHER, follow=follow)
                self.assertEqual(check(row), "PASS")
                self.assertTrue(row["marks"]["follow_up"])
                self.assertEqual(row["steps"][8]["in"][1][8:8+len(follow)], follow)

    def test_repair_binding(self):
        row = model(self.CASE, repair_token="7131746f6b656e72")
        self.assertEqual(check(row), "PASS")
        # Substitute the registration token in both the datagram and its RX log.
        packet = row["steps"][6]
        packet["in"][1] = model(self.CASE)["steps"][6]["in"][1]
        packet["lines"][0] = "RX 101 "+packet["in"][1]
        with self.assertRaisesRegex(ValueError, "changed stimulus"):
            driver.replay(row)

    def test_repair_overlap(self):
        for when in ("during", "after", "omit"):
            with self.subTest(when=when):
                row = model(["repair", "continue", 4004, 0, when, False], repair_token=OTHER)
                self.assertEqual(check(row), "FAIL")
                self.assertFalse(row["marks"]["follow_up"])
                self.assertIn([4, "invalid classic"], row["marks"]["faults"])
                self.assertIsNone(row["steps"][8]["in"])

    def test_follow_up(self):
        for token, peer in [(None, 0), (TOKEN, 0), (OTHER, 1)]:
            with self.subTest(token=token, peer=peer):
                row = model(self.CASE, follow=token, destination=peer)
                self.assertEqual(check(row), "FAIL")
                self.assertFalse(row["marks"]["follow_up"])
                self.assertIsNone(row["steps"][8]["in"])
                self.assertIn("blocked", row["marks"])
                self.assertEqual({i for i, _ in row["marks"]["faults"]}, {4})
                row["steps"][9]["lines"][0] = "CODE Code(69)"
                self.assertEqual(check(row), "FAIL")
                self.assertIn([9, "application"], row["marks"]["faults"])

    def test_duplicate(self):
        for fmt in ("short", "plain", "block", "qblock", "continue"):
            for queued in (False, True):
                with self.subTest(fmt=fmt, queued=queued):
                    row = model(["repair", fmt, 4004, 0, "during", queued])
                    events = row["steps"]
                    i = next(i for i, e in enumerate(events) if "SERIAL Some(2)" in e["lines"])
                    self.assertEqual(events[i]["cmd"], events[i+1]["cmd"])
                    events[i+1]["lines"] = list(events[i]["lines"])
                    self.assertEqual(check(row), "FAIL")

    def test_application(self):
        for step, field in [(5, 0), (7, 0), (10, 3), (10, 5), (10, 7), (10, 8),
                            (10, 10), (10, 11), (11, 0), (14, 8), (16, 0)]:
            with self.subTest(step=step, field=field):
                row = model(self.CASE)
                lines = row["steps"][step]["lines"]
                if field == 11:
                    lines[field] = "SLOT 1 NEXT Some(10002)"
                else:
                    lines[field] += "ff"
                self.assertEqual(check(row), "FAIL")

    def test_receipt_integrity(self):
        original = model(self.CASE)
        self.assertEqual(check(original), "PASS")
        for edit in ("step", "time", "socket", "wire", "copy", "claim", "early"):
            with self.subTest(edit=edit), self.assertRaises(ValueError):
                row = deepcopy(original)
                trace = row["steps"]
                if edit == "step":
                    trace.pop()
                elif edit == "time":
                    trace[2]["start"] = 0
                elif edit == "socket":
                    trace[4]["out"][0][0] = 1
                elif edit == "wire":
                    trace[8]["in"][1] += "ff"
                elif edit == "copy":
                    trace[6] = deepcopy(trace[2])
                elif edit == "early":
                    trace[4]["lines"].reverse()
                else:
                    row["status"] = "FAIL"
                driver.replay(row)
