"""Offline counterexamples for native admission, NSTART hold, ACK and reuse."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import tempfile
import unittest

import libcoap_limit as limit


def fixture():
    seed = bytes(range(16))
    row = dict(seed=seed.hex(), port=19000, peer=19001, trace=[])

    def step(action, value=None, cost=1000):
        start = row["trace"][-1]["end"] if row["trace"] else 0
        event = dict(action=action, start=start, end=start+cost, value=value)
        if action in ("rx", "tx"):
            event["peer"] = row["peer"]
        if action == "app":
            event["received"] = start+cost
        row["trace"].append(event)

    for a in (1, 3):
        for n in (a, a+1):
            step("cmd", f"GET {n}")
            step("app", f"SUBMIT {n} 1 19001 aa0{n} 0{n}")
            if n == a:
                step("rx", f"4101aa0{n}0{n}b474657374")
        step("owner", 19001)
        step("hold", cost=400_000_000)
        step("cmd", "CHECK")
        step("app", f"POLL {a+1} 38 400")
        for n in (a, a+1):
            req = bytes.fromhex(f"4101aa0{n}0{n}b474657374")
            body = sha256(seed+bytes([n])+req).hexdigest()[:32]
            step("tx", f"6145aa0{n}0{n}ff" + body)
            if n == a:
                step("rx", f"4101aa0{n+1}0{n+1}b474657374")
            step("app", f"RESULT {n} 69 aa0{n} 0{n} " + body)
        step("quiet", cost=120_000_000)
    step("cmd", "STOP")
    step("exit", "0")
    step("quiet", cost=120_000_000)
    return row


class Admission(unittest.TestCase):
    def test_two_complete_pairs(self):
        row = fixture()
        # Native callback A can arrive while the recorder is reading B.
        row["trace"][11]["received"] = row["trace"][10]["start"]
        result = limit.replay(row)
        self.assertEqual([result[k] for k in ("completions", "queued", "immediate_refusals", "reused")],
                         [4, 2, 0, 2])
        self.assertTrue(all(t >= limit.HOLD for t in result["hold_ns"]))

    def test_elapsed_includes_gaps(self):
        trial = fixture()
        for e in trial["trace"][10:]:
            for key in ("start","end","received"):
                if key in e:
                    e[key] += 2_100_000_000
        with self.assertRaises(ValueError):
            limit.replay(trial)
        trial = fixture()
        trial["trace"][0]["end"] = 0
        with self.assertRaises(ValueError):
            limit.replay(trial)

    def test_required_order_and_completion(self):
        row = fixture()
        for i in range(len(row["trace"])):
            altered = deepcopy(row)
            del altered["trace"][i]
            with self.subTest(omitted=i), self.assertRaises(ValueError):
                limit.replay(altered)
        for extra in (None, False, row["trace"][10]):
            with self.assertRaises(ValueError):
                limit.replay(dict(row, trace=row["trace"] + [extra]))
        row["trace"][9], row["trace"][10] = row["trace"][10], row["trace"][9]
        with self.assertRaises(ValueError):
            limit.replay(row)

    def test_refused_idle_early_or_mismatched(self):
        original = fixture()
        events = original["trace"]
        for i, field, value in (
            (1, "value", "SUBMIT 1 2 19001 aa01 01"),
            (4, "value", "REFUSED 2"), (4, "received", 0),
            (4, "value", "SUBMIT 2 1 19002 aa02 02"),
            (4, "value", "SUBMIT 2 1 19001 aa01 02"),
            (4, "value", "SUBMIT 2 1 19001 aa02 01"),
            (5, "value", 19002), (6, "end", events[6]["end"]-1),
            (8, "value", "POLL 2 1 400"), (8, "value", "POLL 2 38 375"), (8, "value", "POLL 2 38 25"),
            (8, "value", "POLL 2 9999999 400"), (8, "value", "POLL 2 38 500"), (8, "received", 100),
            (9, "value", events[9]["value"][:-2]), (10, "peer", 19002),
            (10, "value", events[2]["value"]), (11, "received", events[9]["start"]-1),
            (12, "value", events[9]["value"]), (13, "value", events[11]["value"]),
            (14, "end", events[14]["end"]-1), (16, "value", events[1]["value"]),
            (28, "received", 0), (-2, "value", "1"), (-1, "end", limit.TOTAL+1),
        ):
            row = deepcopy(original)
            row["trace"][i][field] = value
            with self.subTest(i=i, field=field), self.assertRaises(ValueError):
                limit.replay(row)
        with self.assertRaises(ValueError):
            limit.replay(dict(original, seed="f"*32))

    def test_pilot_and_changed_build_cannot_be_released(self):
        row = fixture()
        doc = dict(suite="a"*40, diagnostic=True, sources=limit.sources(), policy=limit.POLICY,
                   binary="b"*64, build="c"*64, python="mock", python_sha256="d"*64, psutil="mock",
                   os="Windows-mock", finished="2026-12-13T00:00:00Z", row=row, result=limit.replay(row))
        limit.verify(doc, doc["suite"], diagnostic=True)
        with self.assertRaises(ValueError):
            limit.verify(doc, doc["suite"])
        for altered in (dict(doc,os="Linux"), dict(doc,result=dict(doc["result"],immediate_refusals=False))):
            with self.assertRaises(ValueError):
                limit.verify(altered,doc["suite"],diagnostic=True)
        doc["diagnostic"] = False
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"trial.json"
            path.write_bytes(json.dumps(doc).encode())
            digest = limit.observe.digest(path)
            limit.pinned(path, doc["suite"], digest)
            for patch in (dict(build="e"*64), dict(suite="f"*40), dict(binary="e"*64)):
                path.write_bytes(json.dumps(dict(doc, **patch)).encode())
                with self.assertRaises(ValueError):
                    limit.pinned(path, doc["suite"], digest)


if __name__ == "__main__":
    unittest.main()
