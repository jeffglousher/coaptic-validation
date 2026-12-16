"""Faults and substitutions in the short RFC 7641 NON control."""
from copy import deepcopy
import unittest

from current_ledger import non_rows
import observe_non as d
import observe_non_receipt as receipt


class NonObserve(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.record = receipt.reviewed()
        cls.base = {k: v for k, v in cls.record.items() if k not in ("pilot", "sha256", "source")}

    def test_roles_and_received_wrap(self):
        rows = list(non_rows(self.record))
        self.assertEqual([(r["client"], r["server"]) for r in rows],
                         [("", d.C), (d.C, ""), ("", d.PY), (d.PY, ""), (d.C, d.PY), (d.PY, d.C)])
        self.assertTrue(all(r["verdict"] == "PASS" and not r["coaptic_core"] for r in rows))
        for i in (1, 3):
            self.assertEqual(self.base["rows"][i]["result"]["serials"], [0xffffff, 0, 1])
        self.assertEqual(self.record["pilot"]["status"], "DIAGNOSTIC")

    def test_reject_swapped_servers_and_timestamp_only_copies(self):
        data = deepcopy(self.base)
        a, b = data["rows"][0:3:2]
        for field in ("packets", "relay", "client_port", "server_port", "result", "end_ns"):
            a[field], b[field] = b[field], a[field]
        with self.assertRaisesRegex(ValueError, "reassigned"):
            receipt.validate(data)
        data = deepcopy(self.base)
        data["rows"][2]["packets"] = deepcopy(data["rows"][0]["packets"])
        data["rows"][2]["packets"][0]["ns"] += 1
        with self.assertRaisesRegex(ValueError, "copied"):
            receipt.validate(data)

    def test_require_provenance_and_possible_duration(self):
        for key in ("suite", "versions", "os", "sources", "binaries", "archive", "build", "python"):
            data = deepcopy(self.base)
            del data["identity"][key]
            with self.assertRaisesRegex(ValueError, "provenance"):
                d.validate(data)
        data = deepcopy(self.base)
        data["finished"] = data["started"]
        with self.assertRaisesRegex(ValueError, "duration"):
            d.validate(data)
        for key in ("relay", "client_port", "server_port"):
            row = dict(self.base["rows"][0], **{key: True})
            with self.assertRaises(ValueError):
                d.judge(row)
        row = deepcopy(self.base["rows"][1])
        for p in row["packets"]:
            p["ns"] += 3_100_000_000
        row["end_ns"] += 3_100_000_000
        with self.assertRaisesRegex(ValueError, "late registration"):
            d.judge(row)

    def test_native_receipt_and_wire_are_both_required(self):
        for i in (4, 5):
            row = deepcopy(self.base["rows"][i])
            row["processes"][row["client"]]["lines"].pop()
            self.assertEqual(d.judge(row)["status"], "FAIL")
            row = deepcopy(self.base["rows"][i])
            row["packets"][2]["ns"] = row["packets"][1]["ns"] + 2*d.NS
            self.assertIn("interval", d.judge(row)["reason"])
            row = deepcopy(self.base["rows"][i])
            raw = bytes.fromhex(row["packets"][2]["hex"])
            token = d.packet_token(raw)
            mid = int.from_bytes(raw[2:4], "big")
            serial = row["result"]["serials"][0]
            other = int.from_bytes(bytes.fromhex(row["packets"][1]["hex"])[2:4], "big")
            for changed in (d.reply(mid, token, serial, 1), d.reply(mid, token, serial+2**23, 1),
                            d.reply(other, token, serial+1, 1), d.reply(mid, token+b"x", serial+1, 1),
                            d.reply(mid, token, serial+1, 2), bytes([raw[0]-16])+raw[1:],
                            raw[:-3]+b"\x61\x01"+raw[-2:]):
                row["packets"][2]["hex"] = changed.hex()
                self.assertEqual(d.judge(row)["status"], "FAIL")
