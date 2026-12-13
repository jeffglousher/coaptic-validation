"""Offline mutations of synthetic headers. No socket or cryptographic exchange."""
import copy
import json
import unittest

import edhoc_aiocoap as probe


def evidence(client):
    server = "aiocoap" if client == "coaptic" else "coaptic"
    m1 = b"\xf5\x03\x02\x58\x20" + b"x" * 32 + b"\x00"
    path = b"\xbb.well-known\x05edhoc"
    post = b"\x41\x02\x12\x34a" + path
    if client == "coaptic":
        post += b"\x11\x41"
    request = probe.packet(post + b"\xff" + m1, client, 100)
    packets = [request]
    if client == "coaptic":
        packets.append(probe.packet(b"\x61\x44\x12\x34a\xff\x58\x20" + b"y" * 32, server, 150))
    packets += [dict(p, at=p["at"] + 2 * probe.NS) for p in packets]
    row = dict(packets=packets, elapsed=probe.BUDGET, coaptic="waiting",
               aiocoap="waiting", issue=None)
    direction = client + "->" + server
    row["status"], row["reason"] = probe.outcome(direction, row)
    return direction, row


class Mapping(unittest.TestCase):
    def test_redacted_delivery_both_directions(self):
        for client, missing in (("coaptic", "64"), ("aiocoap", "65")):
            direction, row = evidence(client)
            probe.verify_row(direction, row)
            self.assertEqual(row["status"], "FAIL")
            self.assertIn("Content-Format " + missing, row["reason"])
            self.assertNotIn("78" * 32, json.dumps(row))
            self.assertNotIn("79" * 32, json.dumps(row))

    def test_no_failure_from_silence_or_relay_error(self):
        direction, row = evidence("aiocoap")
        for patch in (dict(packets=[]), dict(packets=row["packets"][:1]),
                      dict(issue="setup/OSError"), dict(issue="relay/TimeoutError"),
                      dict(aiocoap="authenticated"), dict(coaptic="authenticated")):
            self.assertIn(probe.outcome(direction, dict(row, **patch))[0], ("BLOCKED", "PARTIAL"))

    def test_reject_ambiguous_or_mismatched_delivery(self):
        direction, original = evidence("coaptic")
        for index, fields in [(1, dict(exchange="e"*64)), (2, dict(at=151)),
                              (2, dict(sha256="a"*64)), (0, dict(method3_suite2=False)),
                              (1, dict(options=[12], format=64)), (3, dict(code=129)),
                              (2, dict(sender="aiocoap")), (0, dict(raw="sensitive"))]:
            with self.subTest(index=index, fields=fields):
                row = copy.deepcopy(original)
                row["packets"][index].update(fields)
                with self.assertRaises(ValueError):
                    probe.verify_row(direction, row)

    def test_no_relabel_or_short_watch(self):
        direction, row = evidence("aiocoap")
        for patch in (dict(status="PASS"), dict(elapsed=probe.BUDGET-1),
                      dict(issue="setup/error with private details"), dict(stderr="private")):
            with self.assertRaises(ValueError):
                probe.verify_row(direction, dict(row, **patch))

    def test_credential_mapping(self):
        for initiator in (True, False):
            keys = probe.credentials(initiator)
            self.assertIs(keys.use_combined_edhoc, False)
            self.assertEqual((keys.method, keys.suite), (3, 2))
            self.assertEqual(keys.own_cred[14][8][1][2], bytes([int(not initiator)]))
            self.assertEqual(keys.peer_cred, probe.credentials(not initiator).own_cred)

    def test_complete_mapping_needs_authenticated_receipts_and_correlated_wire(self):
        first = b"\xf5\x03\x02\x58\x20" + b"x" * 32 + b"\x00"
        path = b"\xbb.well-known\x05edhoc\x11\x41\xff"
        raw = [b"\x41\x02\x00\x01a" + path + first,
               b"\x61\x44\x00\x01a\xc1\x40\xff" + b"y" * 64,
               b"\x41\x02\x00\x02b" + path + b"\x01" + b"z" * 16,
               b"\x61\x44\x00\x02b\xc1\x40\xff" + b"q" * 16,
               b"\x41\x02\x00\x03c\x91\x01\xff" + b"r" * 40,
               b"\x61\x44\x00\x03c\x90\xff" + b"s" * 40]
        client, server = "coaptic", "aiocoap"
        direction = client + "->" + server
        packets = [probe.packet(d, server if i % 2 else client, i+1) for i, d in enumerate(raw)]
        row = dict(packets=packets, elapsed=probe.BUDGET, coaptic="authenticated",
                   aiocoap="authenticated", issue=None)
        row["status"], row["reason"] = probe.outcome(direction, row)
        self.assertEqual(row["status"], "PASS")
        probe.verify_row(direction, row)
        for patch in (dict(coaptic="waiting"), dict(aiocoap="waiting"), dict(packets=packets[:-1])):
            with self.assertRaises(ValueError):
                probe.verify_row(direction, dict(row, **patch))
        repeated = copy.deepcopy(row)
        for p in repeated["packets"][2:4]:
            p["mid_sha256"] = packets[0]["mid_sha256"]
        with self.assertRaises(ValueError):
            probe.verify_row(direction, repeated)
        tiny = copy.deepcopy(row)
        tiny["packets"][0]["size"] = len(first)+4
        with self.assertRaises(ValueError):
            probe.verify_row(direction, tiny)
        late = copy.deepcopy(row)
        late["elapsed"] += 1
        late["packets"][-1]["at"] = probe.BUDGET + 1
        with self.assertRaises(ValueError):
            probe.verify_row(direction, late)
        packets[-1]["exchange"] = packets[0]["exchange"]
        with self.assertRaises(ValueError):
            probe.verify_row(direction, row)

    def test_collision_is_not_mapping_failure(self):
        direction, row = evidence("aiocoap")
        for packet in row["packets"]:
            packet["cid_collision"] = True
        self.assertEqual(probe.outcome(direction, row)[0], "PARTIAL")


if __name__ == "__main__":
    unittest.main()
