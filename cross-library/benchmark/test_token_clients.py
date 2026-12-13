"""Negative controls for extended-token client diagnostics. No live endpoint needed."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import tempfile
import unittest

import token_clients as t


def row(name="coap-rs", n=9, port=41000):
    actual = n if n is not None else 2
    prefix = bytes([actual - 13]) if actual >= 13 else b""
    head = bytes([64 + min(13, actual), 1, 0x12, 0x34]) + prefix + bytes(range(1, actual + 1))
    event = dict(tx=(head + b"\xb4test").hex(), peer=port + 1, start=10, end=12,
                 rx=(bytes([head[0] + 32, 69]) + head[2:] + b"\xffqualification").hex())
    return dict(client=name, length=n, control=n is None or n == 8, port=port, ns=100, events=[event],
                exit=0, killed=False, stdout="RESULT 69 7175616c696669636174696f6e\n",
                stderr_sha256=sha256(b"").hexdigest())


def document():
    programs = {name: dict(binary=str(i) * 64, build="a" * 64, toolchain="mock", flags="test")
                for i, name in enumerate(t.PLAN)}
    programs["aiocoap"].update(binary=t.o.PACKAGE_SHA256, interpreter="f" * 64)
    rows = []
    for name, lengths in t.PLAN.items():
        for n in lengths:
            item = row(name, n, 41000 + 2 * len(rows))
            rows.append(dict(item, result=t.outcome(item), binary=programs[name]["binary"]))
    return dict(suite="a" * 40, diagnostic=False, policy=t.POLICY, programs=programs, sources=t.sources(),
                versions=t.VERSIONS, rows=rows, os="mock", target="mock", finished="2026-12-12T00:00:00Z")


class ExtendedClientControls(unittest.TestCase):
    def test_length_boundaries(self):
        for n in (8, 9, 12, 13, 32):
            item = row("go-coap", n)
            self.assertEqual(t.outcome(item)["status"], "PASS")
            self.assertEqual(item["control"], n == 8)
        for raw in ("4f011234b474657374", "4d01123401b474657374", "4e0112340000b474657374"):
            self.assertIsNone(t.reflect(bytes.fromhex(raw)))

    def test_last_byte_and_wrong_response(self):
        item = row()
        event = item["events"][0]
        event["rx"] = event["rx"].replace("09ff", "08ff")
        with self.assertRaises(ValueError):
            t.outcome(item)
        event["tx"] = event["tx"].replace("09b4", "08b4")
        self.assertEqual(t.outcome(item)["status"], "FAIL")
        self.assertEqual(t.outcome(dict(row(), stdout="TIMEOUT\n"))["status"], "FAIL")
        self.assertEqual(t.outcome(dict(row(), ns=3_000_000_001))["status"], "FAIL")
        self.assertEqual(t.outcome(dict(row(), stdout="RESULT 69 71\n"))["status"], "FAIL")

    def test_retry_must_be_identical_and_on_the_same_socket(self):
        item = row()
        second = dict(item["events"][0], start=20, end=24)
        item["events"].append(second)
        self.assertEqual(t.outcome(item)["status"], "PASS")
        for field, value in (("tx", "49010000"), ("start", 11), ("peer", 41002)):
            altered = deepcopy(item)
            altered["events"][-1][field] = value
            with self.assertRaises(ValueError):
                t.outcome(altered)

    def test_typed_refusal_requires_clean_exit_and_no_packet(self):
        item = dict(row("go-coap"), stdout="REJECT invalid token length\n")
        self.assertEqual(t.outcome(item)["status"], "FAIL")
        item["events"] = []
        self.assertEqual(t.outcome(item)["status"], "NOT IMPLEMENTED")
        for change in (dict(exit=1), dict(stdout=""), dict(stderr_sha256="a" * 64),
                       dict(client="coap-rs"), dict(control=True, length=8), dict(ns=3_000_000_001)):
            self.assertEqual(t.outcome(dict(item, **change))["status"], "BLOCKED")

    def test_no_promoted_control_or_substituted_run(self):
        data = document()
        self.assertTrue(t.verify(data, data["suite"])["aiocoap"][0]["control"])
        for change in ("promote", "reuse", "missing", "binary", "diagnostic", "grade"):
            altered = deepcopy(data)
            rows = altered["rows"]
            if change == "promote":
                rows[-1]["control"] = False
            elif change == "reuse":
                rows[2] = rows[0]
            elif change == "missing":
                rows.pop(1)
            elif change == "binary":
                rows[1]["binary"] = rows[-1]["binary"]
            elif change == "diagnostic":
                altered["diagnostic"] = True
            else:
                rows[1]["stdout"] = "TIMEOUT\n"
            with self.subTest(change=change), self.assertRaises(ValueError):
                t.verify(altered, data["suite"])

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "record.json"
            path.write_bytes(json.dumps(data).encode())
            digest = t.o.digest(path)
            t.replay(path, data["suite"], digest)
            data["programs"]["go-coap"]["build"] = "f" * 64
            path.write_bytes(json.dumps(data).encode())
            with self.assertRaises(ValueError):
                t.replay(path, data["suite"], digest)


if __name__ == "__main__":
    unittest.main()
