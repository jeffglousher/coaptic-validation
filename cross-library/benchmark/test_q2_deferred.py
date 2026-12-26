"""Adversarial replay controls for deferred Q-Block2."""
from pathlib import Path
import unittest

import q1_cancel as harness
import q2_deferred as d


def valid(case):
    data = {}
    mid = 300
    offers = 0
    for p in d.probes(case):
        out, events = [], []
        if p.offer:
            offers = p.offer
            events.append(f"OFFER {offers} {str(p.token == b'peer').lower()} true")
        if p.packet and p.packet[0] == 0x44:
            out.append(b"\x60\x00" + p.packet[2:4])
        for n in p.nums:
            size = 1024 if p.szx == 6 else 512
            other = p.token == b"peer"
            body = b"\xa5"*size if other else bytes(i % 251 for i in range(n*size, n*size+size))
            block = n*16 + (0 if n == 21 else 8) + p.szx
            opts = [(4, b"d2" if other else b"d1"), (12, b"*"), (28, b"\x2c\x00"),
                    (31, block.to_bytes(2 if block >= 256 else 1, "big"))]
            out.append(d.wire.coap_message(69, mid, p.token, opts, payload=body, non=True))
            mid += 1
        data.setdefault(p.tick, []).append((out, events))
    data.update({14000: [([], [])], 16000: [([], [])],
                 16001: [([b"\x62\x45\x02\x2bcc\xff"+offers.to_bytes(4, "big")], [])]})
    return data


def direct(case, tick):
    data = valid(case)
    del data[tick]
    for t in sorted(data):
        if tick < t < 14000:
            data[t-1] = data.pop(t)
    data[16001] = valid("non")[16001]
    return data


def grade(case, data):
    return d.judge(dict(case=case), lambda action, t, packet=None: data[t].pop(0))[0]


class Deferred(unittest.TestCase):
    def test_schedule(self):
        plan = harness.plan([Path(__file__)], deferred_reply=True)
        self.assertEqual(plan["order"], d.schedule())
        self.assertEqual(len(set(d.CASES)), 14)
        self.assertEqual(d.schedule()[14:], d.schedule()[13::-1])
        with self.assertRaises(ValueError):
            harness.plan([Path(__file__)], deferred_reply=True, upload_history=True)
        for case in d.CASES:
            ticks = [p.tick for p in d.probes(case)]
            self.assertEqual(ticks, sorted(ticks))
            self.assertLess(len(ticks)+3, 64)
            self.assertEqual(grade(case, valid(case)), "PASS", case)
        self.assertEqual(list(d.probes("non"))[2].packet.hex(),
                         "540100716f726967b56c61726765d1078d01b5020145020155")

    def test_direct_repair(self):
        for case, tick in (("fresh", 20), ("fresh-after-stream", 4300)):
            data = valid(case)
            self.assertEqual(d.judge(dict(case=case), lambda _, t, packet=None: data[t].pop(0))[1]
                             ["repair_path"], "offered")
            data = direct(case, tick)
            status, marks = d.judge(dict(case=case), lambda _, t, packet=None: data[t].pop(0))
            self.assertEqual((status, marks["repair_path"], marks["expected_offers"]), ("PASS", "direct", 1))
            self.assertFalse(any(data.values()))

    def test_invalid_repair(self):
        case = "fresh-after-stream"
        for bad in ("missing", "silent", "token", "counter", "early", "mixed"):
            data = direct(case, 4300)
            first = data[4300][0][0]
            if bad == "missing":
                first.pop()
            elif bad == "silent":
                first.clear()
            elif bad == "token":
                first[0] = first[0][:4]+b"orig"+first[0][8:]
            elif bad == "counter":
                data[16001] = valid(case)[16001]
            elif bad == "early":
                data[6924][0][0].extend(data[6925][0][0])
                data[6925][0][0].clear()
            else:
                data = valid(case)
                data[4300][0][0].extend(first)
            self.assertEqual(grade(case, data), "FAIL", bad)
        data = direct(case, 4300)
        data[4300][0][1].append("POLL_ERROR")
        self.assertEqual(grade(case, data), "INCOMPLETE")

    def test_pacing(self):
        for src, dst in ((2645, 20), (2645, 2644), (5270, 2645)):
            data = valid("non")
            data[dst][0][0].extend(data[src][0][0])
            data[src][0][0].clear()
            self.assertEqual(grade("non", data), "FAIL")
        data = valid("late")
        data[8020][1][0].extend(data[10645][0][0])
        data[10645][0][0].clear()
        self.assertEqual(grade("late", data), "FAIL")

    def test_metadata(self):
        for index in (0, 1, 4, 9, 12, 15, 17, -1):
            data = valid("non")
            frames = data[20][0][0]
            bad = bytearray(frames[0])
            bad[index] ^= 1
            frames[0] = bytes(bad)
            self.assertEqual(grade("non", data), "FAIL", index)
        data = valid("parallel")
        data[40][0][0][0] = data[20][0][0][0]
        self.assertEqual(grade("parallel", data), "FAIL")
        data = valid("overlap")
        a, b = data[20][0][0]
        data[20][0][0][1] = a[:4]+b[4:]
        self.assertEqual(grade("overlap", data), "FAIL")

    def test_dispatch(self):
        for tick in (0, 20, 50, 16001):
            data = valid("repeat-con")
            data[tick][0][0].reverse()
            if tick != 20:
                data[tick][0][0].clear()
            self.assertEqual(grade("repeat-con", data), "FAIL")
        data = valid("fresh")
        data[0][0][1].clear()
        self.assertEqual(grade("fresh", data), "FAIL")
        data = valid("expired")
        data[11000][0][1].append("OFFER 2 false true")
        self.assertEqual(grade("expired", data), "FAIL")
        data = valid("expire-queued")
        data[13625][0][0].extend(valid("non")[5270][0][0])
        self.assertEqual(grade("expire-queued", data), "FAIL")

    def test_unknown_and_destination(self):
        data = valid("one-set")
        data[20][0] = ([], ["POLL_ERROR"])
        self.assertEqual(grade("one-set", data), "INCOMPLETE")
        for event in ("WRONG_PEER", "COMPLETE_ERROR", "BLOCK_ERROR NoSpace", "OFFER 2 false true"):
            data = valid("one-set")
            data[20][0][1].append(event)
            self.assertEqual(grade("one-set", data), "FAIL", event)
        row = dict(ports=[10, 11], role="q2defer")
        entry = {"cmd": ["poll", 0], "in": [0, "40010000"], "out": [[0, "60000000"]],
                 "lines": ["RX 10 40010000", "TX 10 60000000", "OFFER 1 false true"]}
        with self.assertRaises(ValueError):
            harness.parse(row, entry, "poll", 0, bytes.fromhex("40010000"))

    def test_mixed_events(self):
        for tick in (0, 20, 14000, 16001):
            data = valid("non")
            data[tick][0][1].append("POLL_ERROR")
            self.assertEqual(grade("non", data), "INCOMPLETE")
        for tick in (0, 20, 14000, 16001):
            data = valid("non")
            data[tick][0][1].append("POLL_ERROR")
            data[tick][0][0].extend(valid("non")[2645][0][0])
            self.assertEqual(grade("non", data), "FAIL")
        data = valid("non")
        data[20][0][1].append("POLL_ERROR")
        data[20][0][0][0] = data[20][0][0][0][:-1]
        self.assertEqual(grade("non", data), "FAIL")

    def test_progress(self):
        plan = harness.plan([Path(__file__)], deferred_progress=True)
        self.assertEqual(plan["order"], d.progress_schedule())
        self.assertEqual(len(plan["order"]), 16)
        self.assertEqual(plan["order"][:8], plan["order"][15:7:-1])
        self.assertEqual(len({x[2] for x in plan["order"]}), 8)
        for _, _, case in plan["order"][:8]:
            for recover in (True, False):
                gen = d.progress(case)
                p = next(gen)
                sample = valid("stream-timeout")
                steps = {}
                while True:
                    expected = p.nums
                    if recover and p.action == "poll" and not p.packet:
                        expected = ()
                    src = {0: 1, 10: 2626, 20: 5251}
                    if not p.tick:
                        steps[0] = sample[0]
                        if "-non-" in case:
                            steps[0][0][0].clear()
                    else:
                        steps[p.tick] = sample[src[expected[0]]] if expected else [([], [])]
                    try:
                        p = gen.send(expected)
                    except StopIteration:
                        break
                if case.endswith("-both") and recover:
                    self.assertEqual([t for t in steps if t > 1 and steps[t][0][0]], [4001, 8001])
                for t in (14000, 16000, 16001):
                    steps[t] = sample[t]
                missed = recover and not case.endswith("-explicit")
                self.assertEqual(grade(case, steps), "FAIL" if missed else "PASS", case)
                self.assertEqual(sum(map(len, steps.values())), 0)
