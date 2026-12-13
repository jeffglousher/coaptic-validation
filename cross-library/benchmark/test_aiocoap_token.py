"""Offline adverse cases. Synthetic rows never qualify for the release."""
from copy import deepcopy
from hashlib import sha256
import json
import unittest

import aiocoap_token as t


SUITE = "a"*40
PROGRAM = dict(version=t.VERSION, package=t.PACKAGE, python="3.14.4", executable="1"*64,
               flags="-I -B", platform="test", target="test")


def seal(row):
    row["stdout_sha256"] = sha256((json.dumps(row["native"], sort_keys=True)+"\n").encode()).hexdigest()


def sample(i, client, n, seed=1024):
    port = 30100 + i*2
    peer = port + 1
    nonce = (i+1).to_bytes(16, "big")
    mid = 100+i
    desired = bytes(range(1, n+1))
    stock = client == t.STOCK
    after = seed + int(stock)
    selected = after.to_bytes(8, "big").lstrip(b"\0") if stock else desired
    packet = bytes([0x40 | (len(selected) & 15), 1]) + mid.to_bytes(2, "big") + selected + b"\xb4test"
    valid = len(selected) <= 12
    challenge = sha256(nonce + client.encode() + bytes([n]) + port.to_bytes(2, "big")
                       + peer.to_bytes(2, "big") + packet).digest()[:16]
    ack = bytes([0x60 | len(selected), 69]) + packet[2:-5] + b"\xff" + challenge
    event = dict(peer=peer, start=120, send=130 if valid else None, end=160, tx=packet.hex(), rx=ack.hex() if valid else None)
    receipt = dict(mid=mid, token=selected.hex(), code=69, mtype=2, payload=challenge.hex(),
                   same_request=True, same_endpoint=True) if valid else "timeout"
    identity = dict(PROGRAM, worker_modules=t.MODULES)
    del identity["package"]
    observed = 170 if valid else 2_000_000_500
    native = dict(identity=identity, initial=desired.hex(), before=seed, after=after, selected=selected.hex(),
                  mid=mid, peer=peer, submitted=100, observed=observed, receipt=receipt, client=client)
    row = dict(client=client, length=n, nonce=nonce.hex(), port=port, native=native, events=[event],
               killed=False, exit=0, stderr_sha256=t.digest(b""), ns=observed+50)
    seal(row)
    row["result"] = t.outcome(row, PROGRAM)
    return row


def doc():
    rows = [sample(i, client, n) for i, (client, n) in enumerate(t.PLAN)]
    return deepcopy(dict(rows=rows, suite=SUITE, diagnostic=False, sources=t.inputs(),
                         program=PROGRAM, policy=t.POLICY, finished="2026-12-12T00:00:00Z"))


class SelectionTests(unittest.TestCase):
    def setUp(self):
        self.data = doc()

    def test_stratification(self):
        observed = t.verify(self.data, SUITE)
        self.assertEqual(observed[t.STOCK], ["PASS"] + ["NOT IMPLEMENTED"]*4 + ["PASS"])
        self.assertEqual(observed[t.ADAPTED], ["PASS"]*3 + ["FAIL"]*2 + ["PASS"])
        self.assertEqual([i for i, r in enumerate(self.data["rows"]) if r["result"]["scheduled"]],
                         [1, 2, 3, 4])
        for seed in [0, 254, 255, 65534, 65535]:
            item = sample(0, t.STOCK, 9, seed)
            self.assertEqual(item["result"]["status"], "NOT IMPLEMENTED")
            self.assertEqual(item["result"]["actual_length"], ((seed+1).bit_length()+7)//8)

    def reject(self, path, value, *, refresh=True):
        work = deepcopy(self.data)
        target = work
        for key in path[:-1]:
            target = target[key]
        target[path[-1]] = value
        if path[0] == "rows" and len(path) >= 3 and refresh:
            seal(work["rows"][path[1]])
        with self.subTest(path=path), self.assertRaises(ValueError):
            t.verify(work, SUITE)

    def test_no_adapted_release_credit(self):
        self.reject(["rows", 7, "result", "scheduled"], True)
        self.reject(["rows", 1, "result", "status"], "PASS")
        self.reject(["rows", 1], self.data["rows"][7])
        self.reject(["rows", 1, "native", "client"], t.ADAPTED)
        self.reject(["rows", 1, "native", "identity", "flags"], "-B")
        self.reject(["rows", 1, "native", "identity", "worker_modules", "message"], "0"*64)
        self.reject(["rows", 1, "native", "after"], 1024)
        self.reject(["rows", 7, "native", "after"], 1025)
        self.reject(["rows", 9, "native", "selected"], "ef"*13)
        self.reject(["rows", 2, "native", "initial"], "ab"*12)
        self.reject(["rows", 1, "native", "before"], True)
        self.reject(["rows", 0, "result", "actual_length"], 8)
        self.reject(["rows", 0, "native", "unexpected"], 0)

    def test_reject_wire_and_timing_substitution(self):
        ev = self.data["rows"][7]["events"][0]
        for key, value in (("tx", ev["tx"][:-12]+"33"+ev["tx"][-10:]),
                           ("peer", ev["peer"]+1), ("start", 100), ("end", 120),
                           ("start", True), ("end", 999), ("rx", ev["rx"][:-2]+"00"),
                           ("extra", True)):
            if value != ev.get(key):
                self.reject(["rows", 7, "events", 0, key], value)
        self.reject(["rows", 7, "nonce"], "f"*32)
        self.reject(["rows", 7, "native", "mid"], 99)
        self.reject(["rows", 7, "native", "observed"], 120)
        self.reject(["rows", 7, "native", "peer"], 61000)
        self.reject(["rows", 7, "native", "receipt", "same_request"], 1)
        self.reject(["rows", 7, "native", "receipt", "payload"], "f"*32)
        self.reject(["rows", 7, "native", "receipt", "token"], "01"*8)
        self.reject(["rows", 7, "native", "receipt", "same_endpoint"], False)
        self.reject(["rows", 7, "ns"], 3_000_000_001)
        self.reject(["rows", 7, "killed"], True)
        self.reject(["rows", 10, "native", "observed"], 190)
        self.reject(["rows", 10, "events", 0, "rx"], "6000")
        self.reject(["rows", 9, "events", 0, "tx"], "4d01006d00" + bytes(range(1, 14)).hex() + "b474657374")

    def test_missing_or_late_receipt_cannot_prove_capability(self):
        item = self.data["rows"][1]
        self.assertEqual(t.outcome(dict(item, ns=3_000_000_001), PROGRAM)["status"], "PARTIAL")
        self.assertEqual(t.outcome(dict(item, native=None, exit=1), PROGRAM)["status"], "PARTIAL")
        self.assertEqual(t.outcome(dict(item, events=[], native=None, exit=1), PROGRAM)["status"], "BLOCKED")
        item["ns"] = 2_000_000_500
        item["native"].update(receipt="timeout", observed=2_000_000_300)
        seal(item)
        self.assertEqual(t.outcome(item, PROGRAM)["status"], "PARTIAL")
        item = self.data["rows"][9]
        self.assertEqual(t.outcome(dict(item, ns=3_000_000_001), PROGRAM)["status"], "PARTIAL")

    def test_receipt_order_and_strict_request_budget(self):
        for index in (1, 7):
            item = deepcopy(self.data["rows"][index])
            self.reject(["rows", index, "native", "observed"], 129)
            self.reject(["rows", index, "events", 0, "send"], 160)
            self.reject(["rows", index, "events", 0, "send"], True)
            item["native"]["observed"] = item["native"]["submitted"] + 2_200_000_000
            item["ns"] = item["native"]["observed"] + 1_000_000
            seal(item)
            self.assertEqual(t.outcome(item, PROGRAM)["status"], "PARTIAL")
            item = deepcopy(self.data["rows"][index])
            item["events"].append(dict(item["events"][0], start=180, send=190, end=200))
            self.assertEqual(t.outcome(item, PROGRAM)["status"], "PARTIAL")
        self.reject(["rows", 9, "events", 0, "send"], 150)

    def test_disagreement_is_not_success(self):
        item = self.data["rows"][7]
        item["native"]["receipt"]["payload"] = "ee"
        with self.assertRaises(ValueError):
            t.outcome(item, PROGRAM)
        seal(item)
        self.assertEqual(t.outcome(item, PROGRAM)["status"], "FAIL")

    def test_pin_identity_order_and_reuse(self):
        self.reject(["sources", "aiocoap_token.py"], "b"*64)
        self.reject(["program", "version"], "0.4.17")
        self.reject(["program", "executable"], "b"*64)
        self.reject(["policy", "deadline_ms"], 3001)
        self.reject(["diagnostic"], True)
        self.reject(["rows"], self.data["rows"][:-1])
        self.reject(["rows", 5], self.data["rows"][0])
        self.reject(["rows", 11], self.data["rows"][6])
        self.reject(["rows", 10, "nonce"], self.data["rows"][9]["nonce"])
        raw = json.dumps(self.data).encode()+b"\n"
        self.assertEqual(t.replay(raw.replace(b"\n", b"\r\n"), SUITE, t.digest(raw)),
                         t.verify(self.data, SUITE))
        with self.assertRaises(ValueError):
            t.replay(raw+b" ", SUITE, t.digest(raw))
        with self.assertRaises(ValueError):
            t.parse(b'{"x":1,"x":1}')


if __name__ == "__main__":
    unittest.main()
