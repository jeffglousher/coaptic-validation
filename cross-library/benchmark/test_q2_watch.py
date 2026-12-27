"""One-slot Observe service model, independent wire bytes and evidence edits."""
import copy
from itertools import permutations, product
from pathlib import Path
import unittest

import q1_cancel as driver


def record(case):
    arm, initial, order = case
    old_age, age = (2, 1) if arm in ("short", "retire") else (1, 2)
    until = 900 + 1000*age
    tag = 8 if arm == "changed" else 7
    serial = 0 if arm == "wrap" else 2
    a, b, c = order
    trace = []

    def payload(tag):
        return bytes((tag+n) % 251 for n in range(0, 528, 11))

    def fragment(i, fresh):
        mid = (220 if fresh else 200)+i
        etag = tag if fresh else 7
        opt = ("20" if fresh else "23ffffff") if arm == "wrap" else ("2102" if fresh else "2101")
        header = f"5845{mid:04x}7131746f6b656e7341{etag:02x}{opt}612a21{age if fresh else old_age:02x}"
        block = ("08", "18", "20")[i]
        return header+"d1013031"+block+"ff"+payload(etag)[16*i:16*i+16].hex()

    def add(action, tick, occupied, wake, packet=None, effects=()):
        lines, outgoing = [], []
        if action == "first":
            data = "580100007131746f6b656e73605464617461d1070e"
            lines.append("TX 101 "+data)
            outgoing.append([0, data])
        if packet:
            lines.append("RX 101 "+packet)
        lines.extend(effects)
        timer = f"Some({wake})" if wake else "None"
        lines.append(f"SLOT {occupied} NEXT {timer}")
        trace.append({"cmd": [action, tick], "in": [0, packet] if packet else None,
                      "out": outgoing, "lines": lines, "start": len(trace)+1, "end": len(trace)+2})

    add("first", 0, 0, 145000)
    add("poll", 2, 1, 2+old_age*1000, fragment(initial, False))
    add("poll", 900, 1, until, fragment(a, True))
    add("poll", 925, 1, until, fragment((initial+1) % 3, False))
    add("poll", 975, 1, until, fragment(a, True))
    add("read", 976, 1, until, effects=["PENDING"])
    if old_age == 1:
        add("poll", 1002, 1, until)
    add("poll", 1100, 1, until, fragment(b, True))
    add("read", 1101, 1, until, effects=["PENDING"])
    add("poll", until-2, 1, until)
    add("read", until-2, 1, until, effects=["PENDING"])
    if arm != "retire":
        add("poll", until-1, 1, until, fragment(c, True))
        content = payload(tag)
        add("read", until-1, 0, until, effects=[
            "CODE Code(69)", "CALL 7131746f6b656e73", "PEER true Some(NonConfirmable)",
            f"MID Some({220+a})", f"META Some(42) Some({age})", f"ETAG {tag:02x}",
            "PAYLOAD 16 false true", "AT Some(900)", f"SERIAL Some({serial})",
            "DATA "+content[16*a:16*a+16].hex(), "BODY "+content.hex()])
        add("read", until-1, 0, until, effects=["PENDING"])
    add("poll", until, 0, None)
    add("read", until+1, 0, None, effects=["PENDING"])
    add("cancel", until+2, 0, None, effects=["CANCEL true"])
    return dict(role="watch", case=case, steps=trace, start=0, end=99, exit=0,
                ports=[101, 102], worker=[1, 2, 100], after=[1, 2, 100])


def check(row):
    events = iter(row["steps"])

    def step(*args):
        return driver.parse(row, next(events), *args)

    row["status"], row["marks"] = driver.judge(row, step)
    return driver.replay(row)


class ObserveReplacement(unittest.TestCase):
    def test_schedule(self):
        files = [Path(__file__)]
        plan = driver.plan(files, observe_replacement=True)
        self.assertEqual(plan["profile"], "unprotected-app-q2-observe-replacement/1")
        arms = ("refresh", "wrap", "changed", "short", "retire")
        cases = [[0, "watch", [k, i, list(order)]] for k, i, order in
                 product(arms, range(3), permutations(range(3)))]
        self.assertEqual(len(cases), 90)
        self.assertEqual(plan["order"], cases+cases[::-1])
        for _, _, case in cases:
            with self.subTest(case=case):
                self.assertEqual(check(record(case)), "PASS")
        with self.assertRaises(ValueError):
            driver.plan(files, observe_replacement=True, retention=True)

    def test_metadata(self):
        for line in range(11):
            with self.subTest(line=line):
                row = record(["short", 2, [1, 0, 2]])
                row["steps"][-5]["lines"][line] += "0"
                self.assertEqual(check(row), "FAIL")

    def test_deadline(self):
        for index in (2, 3, 4, 5, 6, 7, 8, 9, 10):
            with self.subTest(index=index):
                row = record(["refresh", 0, [2, 1, 0]])
                row["steps"][index]["lines"][-1] = "SLOT 1 NEXT Some(1002)"
                self.assertEqual(check(row), "FAIL")
        for index in (-3, -2, -1):
            row = record(["retire", 2, [0, 2, 1]])
            row["steps"][index]["lines"][-1] = "SLOT 1 NEXT Some(2002)"
            self.assertEqual(check(row), "FAIL")
        row = record(["changed", 1, [0, 1, 2]])
        row["steps"][5]["lines"][0] = "CODE Code(69)"
        self.assertEqual(check(row), "FAIL")

    def test_collection(self):
        for index in (-7, -4):
            with self.subTest(index=index):
                row = record(["refresh", 1, [1, 2, 0]])
                read = row["steps"][index]
                self.assertEqual(read["lines"][0], "PENDING")
                read["lines"][:-1] = row["steps"][-5]["lines"][:-1]
                self.assertEqual(check(row), "FAIL")

    def test_destination(self):
        row = record(["refresh", 0, [0, 1, 2]])
        sent = row["steps"][0]
        sent["out"][0][0] = 1
        sent["lines"][0] = sent["lines"][0].replace("TX 101 ", "TX 102 ")
        self.assertEqual(check(row), "FAIL")
        self.assertEqual(row["marks"]["faults"], ["wrong peer at 0"])
        sent["out"][0][0] = 0
        with self.assertRaises(ValueError):
            driver.replay(row)

    def test_receipts(self):
        original = record(["wrap", 2, [0, 1, 2]])
        self.assertEqual(check(original), "PASS")
        for edit in ("removed", "order", "wire", "delivery", "clock", "copy", "claim"):
            row = copy.deepcopy(original)
            events = row["steps"]
            with self.subTest(edit=edit), self.assertRaises(ValueError):
                if edit == "removed":
                    events[3]["lines"].pop()
                elif edit == "order":
                    events[0]["lines"].reverse()
                elif edit == "wire":
                    events[0]["out"].clear()
                elif edit == "delivery":
                    events[2]["lines"].pop(0)
                elif edit == "clock":
                    events[1]["start"] = 0
                elif edit == "copy":
                    events[3] = copy.deepcopy(events[2])
                else:
                    row["status"] = "FAIL"
                driver.replay(row)
