"""Negative controls for extended-token client diagnostics. No live endpoint needed."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import token_clients as t


def row(name="coap-rs", n=9, port=41000, *, nonce=None, token=None):
    actual = n if n is not None else 2
    prefix = bytes([actual - 13]) if actual >= 13 else b""
    head = bytes([64 + min(13, actual), 1, 0x12, 0x34]) + prefix
    head += token if token is not None else bytes(range(1, actual + 1))
    tx = head + b"\xb4test"
    nonce = nonce or port.to_bytes(16, "big")
    body = sha256(nonce + name.encode() + bytes([n or 0]) + port.to_bytes(2, "big") +
                  (port + 1).to_bytes(2, "big") + tx).digest()[:16]
    event = dict(tx=tx.hex(), peer=port + 1, start=10, end=12,
                 rx=(bytes([head[0] + 32, 69]) + head[2:] + b"\xff" + body).hex())
    return dict(client=name, length=n, control=n is None or n == 8, port=port,
                nonce=nonce.hex(), ns=100, events=[event],
                exit=0, killed=False, stdout=f"RESULT 69 {body.hex()}\n",
                stderr_sha256=sha256(b"").hexdigest())


def document():
    programs = {name: dict(binary=str(i) * 64, build="a" * 64, toolchain="mock", flags="test")
                for i, name in enumerate(t.PLAN)}
    programs["aiocoap"] = dict(binary=t.o.PACKAGE_SHA256, interpreter="f" * 64,
                                toolchain="mock", flags=t.PYTHON_FLAGS)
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
            self.assertIsNone(t.reflect(bytes.fromhex(raw), bytes(16)))

    def test_last_byte_and_wrong_response(self):
        item = row()
        event = item["events"][0]
        event["rx"] = event["rx"].replace("09ff", "08ff")
        with self.assertRaises(ValueError):
            t.outcome(item)
        item = row(token=bytes(range(1, 9)) + b"\x08")
        self.assertEqual(t.outcome(item)["status"], "FAIL")
        self.assertEqual(t.outcome(dict(row(), stdout="TIMEOUT\n"))["status"], "FAIL")
        self.assertEqual(t.outcome(dict(row(), ns=3_000_000_001))["status"], "FAIL")
        self.assertEqual(t.outcome(dict(row(), stdout="RESULT 69 71\n"))["status"], "FAIL")

    def test_fresh_challenges_and_exact_receipts(self):
        first = row()
        second = row(nonce=b"\x02" * 16)
        self.assertNotEqual(first["stdout"], second["stdout"])
        self.assertEqual(t.outcome(dict(first, stdout=second["stdout"]))["status"], "FAIL")
        self.assertEqual(t.outcome(dict(first, stdout="RESULT 69 7175616c696669636174696f6e\n"))["status"], "FAIL")
        for change in (dict(nonce="ff" * 16), dict(nonce="AA" * 16), dict(nonce="a"),
                       dict(port=42000), dict(client="go-coap"), dict(length=13), dict(error="failure")):
            with self.subTest(change=change), self.assertRaises(ValueError):
                t.outcome(dict(first, **change))
        for change in (dict(peer=42001), dict(end=10), dict(end=100), dict(start=0),
                       dict(tx="00" * 2049), dict(ignored=True)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                t.outcome(dict(first, events=[dict(first["events"][0], **change)]))

    def test_reject_reused_nonce_even_when_both_exchanges_match(self):
        doc = document()
        first, _, last = doc["rows"][:3]
        other = row("coap-rs", 8, last["port"], nonce=bytes.fromhex(first["nonce"]))
        self.assertEqual(t.outcome(other)["status"], "PASS")
        last.update(other)
        with self.assertRaisesRegex(ValueError, "reused challenge nonce"):
            t.verify(doc, doc["suite"])

    def test_isolated_import_and_flags(self):
        with patch.object(t.o.metadata, "distribution") as package, patch.object(t.b, "capture") as capture:
            package.return_value.locate_file.return_value = Path(__file__)
            capture.return_value = __file__
            t.check_python()
            self.assertEqual(capture.call_args.args[0][1:3], ["-I", "-B"])
            capture.return_value = t.__file__
            with self.assertRaisesRegex(ValueError, "different isolated"):
                t.check_python()
        for field, value in (("flags", "other transport"), ("build", "a" * 64)):
            data = document()
            data["programs"]["aiocoap"][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                t.verify(data, data["suite"])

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
