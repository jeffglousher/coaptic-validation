"""Independent wire examples and application receipts for Observe renewal."""
from copy import deepcopy
from itertools import product
from pathlib import Path
import unittest

import q1_cancel as driver
from test_q2_watch import check


WATCH = "7131746f6b656e73"
REGISTER = "605464617461d1070e"


def model(case, repair="aa", fresh="00ff"):
    _, base, op, gap, when = case
    trace = []
    current = WATCH if op == "renew" else fresh

    def add(cmd, time, held, rx=None, tx=None, effect=()):
        lines = (["RX 101 "+rx] if rx else []) + (["TX 101 "+tx] if tx else [])
        lines.extend(effect)
        lines.append(f"SLOT {held} NEXT None")
        trace.append(dict(cmd=[cmd, base+time], start=len(trace)+1, end=len(trace)+2,
                          lines=lines, out=[[0, tx]] if tx else [], **{"in": [0, rx] if rx else None}))

    def packet(mid, key, options, payload=None):
        raw = f"5{len(key)//2:x}" + ("01" if payload is None else "45") + f"{mid:04x}"
        return raw+key+options+("" if payload is None else "ff"+payload.hex())

    def part(mid, key, label, index, value):
        opts = {"A": "414120612a2101", "B": "41422101612a213c",
                "C": "41432102612a213c", "ordinary": "4142812a213c"}
        suffix = "d1013031"+("08", "18", "20")[index]
        return packet(mid, key, opts[label]+suffix, value[16*index:16*index+16])

    def read(time, mid, key, label, sequence, first, value):
        long = label != "D"
        result = ["CODE Code(69)", "CALL "+key, "PEER true Some(NonConfirmable)",
                  f"MID Some({mid})", f"META Some(42) Some({1 if label == 'A' else 60})",
                  "ETAG "+label.encode().hex(), f"PAYLOAD {len(value[:16])} false {str(long).lower()}",
                  f"AT Some({base+first})", "SERIAL "+sequence, "DATA "+value[:16].hex(),
                  "BODY "+(value.hex() if long else "")]
        add("read", time, 0, effect=result)

    a, b, c = bytes(range(48)), bytes(range(48, 96)), bytes(range(96, 144))
    add("first", 0, 0, tx=packet(0, WATCH, REGISTER))
    for i in range(3):
        add("poll", 2, 1, part(4000+i, WATCH, "A", i, a))
        if i < 2:
            add("read", 2, 1, effect=["PENDING"])
    read(2, 4000, WATCH, "A", "Some(0)", 2, a)
    add("read", 2, 0, effect=["PENDING"])
    for i in ((1, 2) if gap == 0 else (0, 2)):
        add("poll", 7020, 1, part(4010+i, WATCH, "B", i, b))
        add("read", 7020, 1, effect=["PENDING"])
    add("poll", 11020, 1, tx=packet(1, repair, "b464617461"+("d007", "d10710")[gap]))
    add("read", 11020, 1, effect=["PENDING"])
    add(op, 11502, 0, tx=packet(2, current, REGISTER))

    add("read", 11502, 0, effect=["PENDING"])

    def delayed(tick, held):
        add("poll", tick, held, part(4010+gap, repair, "ordinary", gap, b))
        add("read", tick, held, effect=["PENDING"])

    if when == "before":
        delayed(11503, 0)
    decline = when == "decline"
    for i, t in enumerate([11504, 11506, 11507]):
        add("poll", t, 1, part(4200+i, current, "ordinary" if decline else "C", i, b if decline else c))
        if i < 2:
            add("read", t, 1, effect=["PENDING"])
        if when == "during" and i == 0:
            delayed(11505, 1)
    if decline:
        read(11507, 4200, current, "B", "None", 11504, b)
    else:
        read(11507, 4200, current, "C", "Some(2)", 11504, c)
    add("read", 11507, 0, effect=["PENDING"])
    if not decline:
        if when == "after":
            delayed(11508, 0)
        add("poll", 11510, 0, packet(4300, current, "41442103612a213c", b"next"))
        read(11510, 4300, current, "D", "Some(3)", 11510, b"next")
        add("read", 11510, 0, effect=["PENDING"])
    add("poll", 15512, 0)
    add("read", 15512, 0, effect=["PENDING"])
    return dict(case=case, role="watch", steps=trace, start=0, end=100,
                ports=[101, 102], worker=[1, 2, 100], after=[1, 2, 100], exit=0)


class ObserveRenewal(unittest.TestCase):
    CASE = ["renewal", 0, "renew", 1, "before"]

    def test_schedule(self):
        image = [Path(__file__)]
        plan = driver.plan(image, observe_renewal=True)
        self.assertEqual(plan["profile"], "unprotected-app-observe-renewal/1")
        expected = set(product(("renewal",), (0, 589000), ("renew", "replace"), (0, 1),
                               ("before", "during", "after", "decline", "absent")))
        order = plan["order"]
        self.assertEqual(len(order), 80)
        self.assertEqual(order, order[::-1])
        self.assertEqual({tuple(c) for _, _, c in order[:40]}, expected)
        for side, role, case in order[:40]:
            self.assertEqual([side, role], [0, "watch"])
            for repair in (WATCH, "01"):
                with self.subTest(case=case, repair=repair):
                    ambiguous = repair == WATCH and case[2] == "renew" and case[4] in ("before", "decline")
                    self.assertEqual(check(model(case, repair)), "INCONCLUSIVE" if ambiguous else "PASS")
        with self.assertRaises(ValueError):
            driver.plan(image, observe_renewal=True, observe_repair=True)

    def test_requests(self):
        for i, op, old, new in [
            (0, "renew", WATCH, "00"*8),
            (12, "renew", "d10710", "d007"),
            (12, "renew", "010001", "010000"),
            (14, "renew", WATCH, "00"*8),
            (14, "renew", REGISTER, "b464617461d1070e"),
            (14, "replace", "5201000200ff", "51010002aa"),
            (14, "replace", "5201000200ff", "58010002"+WATCH),
        ]:
            with self.subTest(step=i, op=op, new=new):
                row = model(["renewal", 0, op, 1, "during"])
                row["steps"] = row["steps"][:i+1]
                step = row["steps"][i]
                frame = step["out"][0][1].replace(old, new)
                step["out"][0][1] = frame
                step["lines"][0] = "TX 101 "+frame
                self.assertEqual(check(row), "FAIL")
                self.assertIn("blocked", row["marks"])
                self.assertEqual(row["marks"]["faults"][0][0], i)

    def test_delivery(self):
        for when in ("before", "during", "after", "decline"):
            case = ["renewal", 589000, "renew", 0, when]
            original = model(case)
            for i, event in enumerate(original["steps"]):
                if event["cmd"][0] != "read":
                    continue
                for j in range(len(event["lines"])-1):
                    with self.subTest(when=when, step=i, field=j):
                        row = deepcopy(original)
                        row["steps"][i]["lines"][j] += "!"
                        self.assertEqual(check(row), "FAIL")
                        self.assertIn([i, "application"], row["marks"]["faults"])

    def test_delayed_slot(self):
        row = model(self.CASE)
        row["steps"][16]["lines"][-1] = "SLOT 1 NEXT None"
        self.assertEqual(check(row), "FAIL")
        self.assertEqual(row["marks"]["faults"], [[16, "slot"]])
        row["steps"][-4]["lines"] = ["PENDING", "SLOT 0 NEXT None"]
        self.assertEqual(check(row), "FAIL")
        self.assertIn([len(row["steps"])-4, "application"], row["marks"]["faults"])

    def test_refusal(self):
        for action in ("first", "cancel", "renew", "replace"):
            row = model(["renewal", 0, "renew" if action == "renew" else "replace", 0, "absent"])
            index = 0 if action == "first" else 14
            row["steps"] = row["steps"][:index+1]
            step = row["steps"][index]
            step["out"] = []
            step["lines"] = ["REFUSED "+action, "SLOT 0 NEXT None"]
            self.assertEqual(check(row), "FAIL")
            self.assertIn([index, "REFUSED "+action], row["marks"]["faults"])
            self.assertIn("blocked", row["marks"])

    def test_ambiguous(self):
        before, decline = [model(["renewal", 0, "renew", 0, when], WATCH)
                           for when in ("before", "decline")]
        self.assertEqual(before["steps"][16]["in"][1][8:], decline["steps"][16]["in"][1][8:])
        for row in (before, decline):
            self.assertEqual(check(row), "INCONCLUSIVE")
            self.assertIn("ambiguity", row["marks"])
            row["steps"][6]["lines"][0] = "PENDING"
            self.assertEqual(check(row), "FAIL")

    def test_ambiguous_send(self):
        for peer in (0, 1):
            row = model(["renewal", 0, "renew", 0, "before"], WATCH)
            step = row["steps"][-2]
            step["out"].append([peer, "5101abcdaa"])
            step["lines"].insert(0, f"TX {101+peer} 5101abcdaa")
            self.assertEqual(check(row), "FAIL")
            self.assertIn("ambiguity", row["marks"])
            reason = "wrong peer" if peer else "unexpected send"
            self.assertIn([len(row["steps"])-2, reason], row["marks"]["faults"])

    def test_integrity(self):
        example = model(self.CASE)
        self.assertEqual(check(example), "PASS")
        for edit in ("reply", "missing", "copy", "tick", "receipt", "verdict"):
            row = deepcopy(example)
            steps = row["steps"]
            if edit == "reply":
                event = steps[16]
                packet = event["in"][1].replace("51450fabaa", "58450fab"+WATCH)
                event["in"][1] = packet
                event["lines"][0] = "RX 101 "+packet
            elif edit == "missing":
                steps.pop()
            elif edit == "copy":
                steps[20] = deepcopy(steps[18])
            elif edit == "tick":
                steps[14]["cmd"][1] -= 1
            elif edit == "receipt":
                steps[16]["lines"].pop()
            else:
                row["status"] = "FAIL"
            with self.subTest(edit=edit), self.assertRaises(ValueError):
                driver.replay(row)
