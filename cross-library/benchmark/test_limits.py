"""Synthetic positive control and destructive edits to the admission transcript."""
from copy import deepcopy
from hashlib import sha256
import unittest

import go_limits as limits
import wire


def fixture():
    seed = bytes(range(16))
    trial = dict(port=17001, peer=17002, seed=seed.hex(), commitment=sha256(seed).hexdigest(), trace=[])
    def step(action, value=None, cost=1000):
        start = trial["trace"][-1]["end"] if trial["trace"] else 0
        event = dict(action=action, start=start, end=start+cost, value=value)
        if action in ("rx","tx"):
            event.update(peer=trial["peer"])
        if action == "app":
            event.update(received=event["end"])
        trial["trace"].append(event)

    for requests in ((1,2),(5,6),(7,)):
        pending = {}
        for n in requests:
            step("cmd",f"GET {n}")
            token = n.to_bytes(8,"big")
            request = b"\x48\x01\x00"+bytes([n])+token+(b"\xb5other" if n==7 else b"\xb4test")
            step("rx",request.hex())
            step("tx",f"600000{n:02x}")
            pending[n] = (token.hex(),sha256(seed+bytes([n])+request).hexdigest()[:32])
        if requests[0] == 1:
            for n,mode in ((3,"endpoint"),(4,"client")):
                step("cmd",f"GET {n}")
                step("app",f"TIMEOUT {n} {mode} {n:016x} 400000",400000000)
                step("quiet",None,120000000)
        for n in reversed(requests):
            token, body = pending[n]
            step("tx",f"48457b{n:02x}{token}ff{body}")
            step("rx",f"60007b{n:02x}")
            step("app",f"RESULT {n} 69 {token} {body}")
    step("cmd","STOP")
    step("exit","0")
    step("quiet",None,120000000)
    return trial


class QueueTest(unittest.TestCase):
    def test_queued_not_refused(self):
        result = limits.replay(fixture())
        self.assertEqual((result["completions"],result["queued_timeouts"],
                          result["immediate_refusals"],result["reused"]), (5,2,0,3))

    def test_elapsed_includes_gaps(self):
        trial = fixture()
        for e in trial["trace"][13:]:
            for key in ("start","end","received"):
                if key in e:
                    e[key] += 2_100_000_000
        with self.assertRaises(ValueError):
            limits.replay(trial)
        trial = fixture()
        trial["trace"][0]["end"] = 0
        with self.assertRaises(ValueError):
            limits.replay(trial)

    def test_invalid_schedules(self):
        row = fixture()
        for i, field, value in (
            (0,"value","GET 2"), (1,"peer",17003), (2,"value","60000002"),
            (4,"value",row["trace"][1]["value"]), (7,"received",1),
            (7,"value","TIMEOUT 3 client 0000000000000003 400000"),
            (7,"value","TIMEOUT 3 endpoint 0000000000000001 400000"),
            (7,"value","TIMEOUT 3 endpoint 0000000000000003 5000"),
            (8,"action","rx"), (8,"end",row["trace"][8]["end"]-1),
            (10,"received",row["trace"][10]["end"]+1), (12,"value","48457b02"),
            (13,"value","60007b01"), (14,"received",1), (-2,"value","1"),
            (-1,"start",8_000_000_000),
        ):
            forged = deepcopy(row)
            forged["trace"][i][field] = value
            with self.subTest(i=i,field=field,value=value),self.assertRaises((ValueError,wire.Mismatch)):
                limits.replay(forged)

    def test_complete_release_required(self):
        base = fixture()
        for index in range(len(base["trace"])):
            row = deepcopy(base)
            del row["trace"][index]
            with self.subTest(event=index),self.assertRaises((ValueError,wire.Mismatch)):
                limits.replay(row)
        with self.assertRaises(ValueError):
            limits.replay(dict(base,trace=base["trace"]+[None,base["trace"][-1]]))
        row = deepcopy(base)
        row["seed"] = "aa"*16
        with self.assertRaisesRegex(ValueError,"seed"):
            limits.replay(row)
