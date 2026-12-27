"""Independent Observe notification and repair-reply wire examples."""
from copy import deepcopy
from itertools import product
from pathlib import Path
import unittest

import q1_cancel as driver
from test_q2_watch import check


WATCH = "7131746f6b656e73"


def model(gap, kind, token="ab", resets=False):
    trace = []

    def add(action, tick, rx=None, tx=None, effect=()):
        lines = (["RX 101 "+rx] if rx else []) + (["TX 101 "+tx] if tx else [])
        trace.append({"cmd": [action, tick], "lines": lines+list(effect)+["SLOT 0 NEXT None"],
                      "in": [0, rx] if rx else None, "out": [[0, tx]] if tx else [],
                      "start": len(trace)+1, "end": len(trace)+2})

    def pending(tick):
        add("read", tick, effect=["PENDING"])

    def deliver(tick, mid, tag, payload, body=b""):
        error = tag is None
        meta = "None None" if error else "Some(42) Some(60)"
        sequence = "None" if error else f"Some({tag-65})"
        etag = "absent" if error else f"{tag:02x}"
        add("read", tick, effect=[f"CODE Code({132 if error else 69})", "CALL "+WATCH,
                                  "PEER true Some(NonConfirmable)", f"MID Some({mid})", "META "+meta,
                                  "ETAG "+etag, f"PAYLOAD {len(payload)} false {str(bool(body)).lower()}",
                                  f"AT Some({7020 if body else tick})", "SERIAL "+sequence,
                                  "DATA "+payload.hex(), "BODY "+body.hex()])
        pending(tick)

    def frame(key, code, mid):
        return f"5{len(key)//2:x}{code:02x}{mid:04x}"+key

    data = bytes(range(48, 96))
    tails = [v+"ff"+data[i*16:i*16+16].hex() for i, v in enumerate(("08", "18", "20"))]
    add("first", 0, tx="58010000"+WATCH+"605464617461d1070e")
    add("poll", 2, "58450fa0"+WATCH+"414120612a213cff696e6974")
    deliver(2, 4000, 65, b"init")
    for part in ((1, 2) if gap == 0 else (0, 2)):
        add("poll", 7020, frame(WATCH, 69, 4010+part)+"41422101612a213cd1013031"+tails[part])
        pending(7020)
    add("poll", 11020, tx=frame(token, 1, 1)+"b464617461"+("d007", "d10710")[gap])
    pending(11020)
    if token != WATCH or kind in ("absent", "repair"):
        terminal = kind == "registration-error"
        packet = {"absent": None,
                  "repair": frame(token, 69, 4010+gap)+"4142812a213cd1013031"+tails[gap],
                  "ordinary-content": frame(token, 69, 4100)+"c12aff706c61696e",
                  "ordinary-error": frame(token, 132, 4100),
                  "registration-error": "58841004"+WATCH}[kind]
        add("poll", 11021, packet)
        if terminal:
            deliver(11021, 4100, None, b"")
        elif kind == "repair":
            i = 1-gap
            deliver(11021, 4010+i, 66, data[16*i:16*i+16], data)
        else:
            pending(11021)
        pending(11022)
        for i, tag in enumerate((67, 68)):
            tick = 11023+i
            payload = bytes([tag])*4
            msg = frame(WATCH, 69, 4202+i)+("41432102", "41442103")[i]+"612a213cff"+payload.hex()
            add("poll", tick, msg, ("7000106a", "7000106b")[i] if resets else None)
            if terminal:
                pending(tick)
                pending(tick)
            else:
                deliver(tick, 4202+i, tag, payload)
        add("cancel", 11025, effect=["CANCEL false" if terminal else "CANCEL true"])
    return dict(role="watch", case=["repair-reply", gap, kind], steps=trace, start=0, end=100,
                ports=[101, 102], worker=[1, 2, 100], after=[1, 2, 100], exit=0)


class ObserveReplies(unittest.TestCase):
    def test_schedule(self):
        image = [Path(__file__)]
        plan = driver.plan(image, observe_replies=True)
        self.assertEqual(plan["profile"], "unprotected-app-observe-repair-replies/1")
        order = plan["order"]
        self.assertEqual(len(order), 20)
        self.assertEqual(order, order[::-1])
        expected = set(product(("repair-reply",), (0, 1),
                               ("absent", "repair", "ordinary-content", "ordinary-error", "registration-error")))
        self.assertEqual({tuple(case) for _, _, case in order[:10]}, expected)
        for side, role, (_, gap, kind) in order[:10]:
            self.assertEqual((side, role), (0, "watch"))
            for token in ("00", "6e65787400000001", WATCH):
                with self.subTest(kind=kind, gap=gap, token=token):
                    row = model(gap, kind, token)
                    shared = token == WATCH and kind not in ("absent", "repair")
                    self.assertEqual(check(row), "INCONCLUSIVE" if shared else "PASS")
                    if shared:
                        self.assertIn("blocked", row["marks"])
                        self.assertEqual(len(row["steps"]), 10)
                        row["steps"][9]["lines"][0] = "CODE Code(69)"
                        self.assertEqual(check(row), "FAIL")
        with self.assertRaises(ValueError):
            driver.plan(image, observe_renewal=True, observe_replies=True)

    def test_terminal(self):
        row = model(1, "registration-error", resets=True)
        self.assertEqual(check(row), "PASS")
        for frame, peer in (("7000106b", 0), ("7000106a", 1), ("6000106a", 0)):
            bad = deepcopy(row)
            event = bad["steps"][14]
            event["out"][0] = [peer, frame]
            event["lines"][1] = f"TX {101+peer} "+frame
            self.assertEqual(check(bad), "FAIL")
        self.assertEqual(check(model(1, "ordinary-error", resets=True)), "FAIL")

    def test_application(self):
        for kind in ("ordinary-content", "ordinary-error", "repair", "registration-error"):
            original = model(0, kind)
            for i, event in enumerate(original["steps"]):
                if event["cmd"][0] not in ("read", "cancel"):
                    continue
                row = deepcopy(original)
                row["steps"][i]["lines"][0] = "PENDING" if event["lines"][0] != "PENDING" else "CODE Code(69)"
                self.assertEqual(check(row), "FAIL")
                self.assertIn([i, "application"], row["marks"]["faults"])

    def test_prerequisite(self):
        for i, frame in ((0, None), (8, None), (8, "51010001abb464617461d10710"),
                         (8, "51010000abb464617461d007")):
            row = model(0, "repair")
            row["steps"] = row["steps"][:i+1]
            event = row["steps"][-1]
            event["out"] = [[0, frame]] if frame else []
            event["lines"] = (["TX 101 "+frame] if frame else [])+["SLOT 0 NEXT None"]
            self.assertEqual(check(row), "FAIL")
            self.assertIn("blocked", row["marks"])

    def test_evidence(self):
        original = model(1, "ordinary-error")
        self.assertEqual(check(original), "PASS")
        for change in ("token", "copy", "missing", "command", "clock", "grade"):
            row = deepcopy(original)
            events = row["steps"]
            if change == "token":
                other = model(1, "registration-error")["steps"][10]
                events[10] = other
            elif change == "copy":
                events[11] = deepcopy(events[9])
            elif change == "missing":
                events.pop()
            elif change == "command":
                events[-1]["cmd"][0] = "poll"
            elif change == "clock":
                events[3]["start"] = 0
            else:
                row["status"] = "FAIL"
            with self.subTest(change=change), self.assertRaises(ValueError):
                driver.replay(row)
