"""Offline counterexamples for the aiocoap NSTART probe."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

import aiocoap_limit as audit
import wire


def fixture():
    seed = bytes(range(16))
    row = dict(port=31001, peer=31002, trace=[], seed=seed.hex(), commitment=sha256(seed).hexdigest())

    def step(action, value=None, *, duration=1000, observed=None):
        start = row["trace"][-1]["end"] if row["trace"] else 0
        event = dict(action=action, start=start, end=start+duration, value=value)
        if action in ("rx", "tx"):
            event["peer"] = row["peer"]
        if action == "native":
            event.update(at=observed, received=observed+200)
        row["trace"].append(event)
        return start

    for a, b in ((1, 2), (3, 4)):
        packets, acks, results = {}, {}, {}
        for n in (a, b):
            token = bytes([n])
            mid = n.to_bytes(2, "big")
            raw = b"\x41\x01" + mid + token + b"\xb4test"
            payload = sha256(seed + token + raw).digest()[:16]
            packets[n] = raw.hex()
            acks[n] = (b"\x61\x45" + mid + token + b"\xff" + payload).hex()
            results[n] = f"RESULT {n} 69 {n} {token.hex()} {payload.hex()}"

        start = step("cmd", f"GET {a}")
        step("rx", packets[a])
        step("native", f"SEND {a} {a} {a:02x} 31002", observed=start+900)
        start = step("cmd", f"GET {b}")
        step("native", f"QUEUED {b} {b} {b:02x} {a} 31002", observed=start+1100)
        step("hold", duration=400_000_000)
        start = step("tx", acks[a])
        step("rx", packets[b])
        # Either pipe order is valid. The observer timestamp, not the order in
        # which the driver read its sockets, determines when B was sent.
        pair = [f"SEND {b} {b} {b:02x} 31002", results[a]]
        if a == 3:
            pair.reverse()
        for i, value in enumerate(pair):
            step("native", value, observed=start+1100+i*200)
        start = step("tx", acks[b])
        step("native", results[b], observed=start+1100)
        step("quiet", duration=120_000_000)

    step("cmd", "STOP")
    step("exit", "0")
    step("quiet", duration=120_000_000)
    return row


class TransmissionLimit(unittest.TestCase):
    def test_two_cycles_either_pipe_order(self):
        result = audit.replay(fixture())
        self.assertEqual(result, dict(status="PASS", completions=4, queued=2, immediate_refusals=0,
                                      reused=2, hold_ns=[400_000_700]*2, release_to_wire_ns=[2000]*2))

    def test_positive_intervals_and_causal_budgets(self):
        for i in (0, 2, 4, 6, 7, 9, 11, -2):
            row = fixture()
            # Each individual event still takes its original duration.
            for e in row["trace"][i:]:
                for key in ("start", "end", "at", "received"):
                    if key in e:
                        e[key] += 2_100_000_000
            with self.subTest(i=i), self.assertRaises(ValueError):
                audit.replay(row)
        row = fixture()
        row["trace"][7]["end"] = row["trace"][7]["start"]
        with self.assertRaises(ValueError):
            audit.replay(row)
        # No single idle gap exceeds two seconds, but ACK-to-receipt does.
        row = fixture()
        for i, event in enumerate(row["trace"][7:], 7):
            for key in ("start", "end", "at", "received"):
                if key in event:
                    event[key] += 800_000_000 * min(i-6, 3)
        with self.assertRaises(ValueError):
            audit.replay(row)

    def test_reject_changed_identity_timing_and_receipts(self):
        row = fixture()
        events = row["trace"]
        for index, key, replacement in (
            (0, "value", "GET 2"), (1, "peer", 31003), (2, "at", events[1]["end"]+1),
            (2, "received", 0), (3, "action", "rx"), (4, "value", "QUEUED 2 2 02 0 31002"),
            (2, "value", "SEND 1 1 01 31003"), (4, "value", "QUEUED 2 2 02 1 31003"),
            (8, "value", "SEND 2 2 02 31003"),
            (4, "value", "QUEUED 2 2 03 1 31002"), (4, "at", events[3]["start"]-1),
            (5, "end", events[5]["end"]-1), (6, "value", events[10]["value"]),
            (7, "value", events[1]["value"]), (8, "at", events[6]["start"]-1),
            (8, "at", events[7]["end"]+1), (8, "value", "SEND 2 2 01 31002"),
            (9, "value", events[11]["value"]), (9, "received", events[9]["end"]+1),
            (11, "at", events[10]["start"]-1), (12, "end", events[12]["end"]-1),
            (14, "value", events[1]["value"]), (17, "action", "rx"),
            (-2, "value", "1"), (-1, "end", 7_000_000_001), (-1, "extra", 1),
        ):
            changed = deepcopy(row)
            changed["trace"][index][key] = replacement
            with self.subTest(index=index, key=key, value=replacement), self.assertRaises((ValueError, wire.Mismatch)):
                audit.replay(changed)

    def test_no_dropped_or_extra_event(self):
        row = fixture()
        for index in range(len(row["trace"])):
            trial = deepcopy(row)
            del trial["trace"][index]
            with self.subTest(index=index), self.assertRaises((ValueError, wire.Mismatch)):
                audit.replay(trial)
        for extra in (None, row["trace"][-1]):
            with self.assertRaises(ValueError):
                audit.replay(dict(row, trace=row["trace"]+[extra]))
        for patch_fields in (dict(port=True), dict(peer=row["port"]), dict(seed="ff"*16),
                             dict(seed="ff"*16, commitment=sha256(b"\xff"*16).hexdigest())):
            with self.subTest(change=patch_fields), self.assertRaises(ValueError):
                audit.replay(dict(row, **patch_fields))

    def test_release_identity_and_grade(self):
        row = fixture()
        doc = dict(policy=audit.POLICY, suite="a"*40, version="0.4.16", package=audit.observe.PACKAGE_SHA256,
                   diagnostic=False, sources=audit.sources(), python="controlled", os="Windows-mock",
                   launcher="f"*64, interpreter="b"*64, row=row, result=audit.replay(row),
                   finished="2026-12-13T00:00:00Z")
        self.assertEqual(audit.verify(doc, doc["suite"]), doc["result"])
        raw = json.dumps(doc).encode()
        path = Mock()
        path.read_bytes.return_value = raw
        self.assertEqual(audit.pinned(path, doc["suite"], sha256(raw).hexdigest()), doc["result"])
        path.read_bytes.assert_called_once_with()
        with self.assertRaises(ValueError):
            audit.pinned(path, doc["suite"], "0"*64)
        for change in (dict(suite="b"*40), dict(diagnostic=True), dict(package="a"*64),
                       dict(os="Linux"), dict(result=dict(doc["result"], immediate_refusals=False)),
                       dict(result=dict(doc["result"], queued=2.0)),
                       dict(version="0.4.17"), dict(sources={}), dict(result={"status":"PASS"})):
            with self.subTest(change=change), self.assertRaises(ValueError):
                audit.verify(dict(doc, **change), doc["suite"])

    def test_isolated_import_checked_even_in_pilot(self):
        with patch.object(audit.sys, "platform", "win32"), \
             patch.object(audit.observe, "identity", return_value={}), \
             patch.object(audit.observe.metadata, "distribution") as package, \
             patch.object(audit.b, "capture", return_value=__file__) as capture:
            package.return_value.locate_file.return_value = Path(audit.__file__)
            with self.assertRaisesRegex(ValueError, "different isolated package"):
                audit.identity(True)
            self.assertEqual(capture.call_args.args[0][1:3], ["-I", "-B"])
