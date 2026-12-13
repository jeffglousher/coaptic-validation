"""Offline checks only. All synthetic bytes are local to this test module."""
from copy import deepcopy
import json
import unittest

import provider_handshake as p

SUITE = "1" * 40


def records():
    rows = []
    for case_id, case in enumerate(p.CASES):
        transport, client, fault = case
        udp = transport == "udp"
        ports = [54001, 54002, 54003] if udp else []
        row = dict(transport=transport, initiator=client, responder=p.sides(client)[1],
                   fault=fault, ports=ports, events=[], elapsed_ns=20_000_000,
                   issue=None, status="PASS")
        for n in range(1, (fault or (6 if udp else 4)) + 1):
            head = p.PREFIX[n-1]
            body = head + bytes([case_id + 1]) * (p.LENGTHS[n-1] - len(head))
            if n == 1:
                body = body[:-1] + b"\0"
            if udp:
                pair = (n+1) // 2
                outer = (b"\x48\x02" if n % 2 else b"\x68\x44")
                body = outer + pair.to_bytes(2, "big") + bytes([pair]) * 8 + p.OPTIONS[n-1] + body
            _, event = p.relay(body, n, ports, fault, row["events"])
            row["events"].append(dict(event, seen_ns=n*1000, sent_ns=n*1000 + 50))
        row["work"] = p.expected(*case, row["events"])
        rows.append(row)
    return dict(**deepcopy(p.metadata(SUITE, False)), cases=rows)


class ProviderTests(unittest.TestCase):
    def setUp(self):
        self.record = records()

    def reject(self, *mutations):
        doc = deepcopy(self.record)
        for path, value in mutations:
            target = doc
            for key in path[:-1]:
                target = target[key]
            target[path[-1]] = value
        with self.assertRaises(ValueError):
            p.verify(doc, SUITE)

    def test_exact_pin_and_diagnostic_partition(self):
        data = json.dumps(self.record).encode()
        self.assertEqual(p.replay(data, SUITE, p.digest(data)), ["PASS"] * 9)
        lf = data + b"\n"
        self.assertEqual(p.replay(data + b"\r\n", SUITE, p.digest(lf)), ["PASS"] * 9)
        for raw, suite, diag in ((data+b" ", SUITE, False), (data, "2"*40, False), (data, SUITE, True)):
            with self.assertRaises(ValueError):
                p.replay(raw, suite, p.digest(data), diagnostic=diag)
        with self.assertRaises(ValueError):
            p.decode(b'{"work":{"handled":1,"handled":1}}')
        for path, value in ((["driver"], "0"*64), (["diagnostic"], 0),
                            (["build", "go_source", "go.sum"], "b"*64),
                            (["build", "modules", "edhoc"], "v1.0.3"),
                            (["build", "go_build"], "0"*64), (["build", "rust_build"], "0"*64),
                            (["build", "edhoc_peer"], "f"*64), (["build", "edhoc_udp_peer"], "f"*64),
                            (["build", "cgo_enabled"], False)):
            with self.subTest(path=path):
                self.reject((path, value))

    def test_no_missing_swapped_or_reused_evidence(self):
        rows = self.record["cases"]
        self.reject((["cases"], rows[:8]))
        self.reject((["cases"], rows[::-1]))
        self.reject((["cases", 5, "initiator"], p.RUST))
        self.reject((["cases", 5, "responder"], p.GO))
        self.reject((["cases", 0, "fault"], False))
        self.reject((["cases", 6, "events"], rows[6]["events"][:-1]))
        self.reject((["cases", 1, "events", 0], rows[0]["events"][0]))
        self.reject((["cases", 1, "work", "sessions", p.GO, "sender_id"], "01"))
        self.reject((["cases", 0, "work", "sessions", p.RUST, "principal"], p.PRINCIPAL[1]))
        self.reject((["cases", 0, "work", "sessions", p.GO, "peer_ccs_sha256"], p.CCS[0]))
        self.reject((["cases", 0, "work", "sessions", p.RUST, "sender_key"], "forbidden"))

    def test_native_not_just_handshake_confirmation(self):
        for path, value in ((["applications"], {}), (["stats", "handled_count"], True),
                            (["stats", "response_count"], False), (["stats", "complete"], 1),
                            (["exits", p.RUST, "code"], 1), (["exits", p.GO, "error"], "unexpected"),
                            (["applications", p.GO, "mid"], 4), (["applications", p.RUST, "token"], "12"*8),
                            (["applications", p.RUST, "code"], 2), (["applications", p.GO, "payload"], ""),
                            (["applications", p.RUST, "options"], []),
                            (["applications", p.RUST, "count"], 2)):
            with self.subTest(path=path):
                self.reject((["cases", 5, "work", *path], value))

    def test_native_export_inputs_and_redaction(self):
        native = dict(p.session(p.RUST, 0), ead_received=[0]*4, ead_authenticated=0,
                      sender_key="42"*16, recipient_key="18"*16, common_iv="23"*13,
                      exports=[dict(label=l, context=bytes(range(c)).hex(), length=n,
                                    hex=bytes([i+33]).hex()*n)
                               for i, (l, c, n) in enumerate(p.EXPORT)])
        public, hashes = p.observe_session(deepcopy(native), p.RUST, 0, False)
        self.assertEqual(public, p.session(p.RUST, 0))
        self.assertEqual(len(hashes), 5)
        self.assertFalse(any(x in json.dumps(public) for x in hashes))
        for key, value in (("method", True), ("message4", 1), ("ead_authenticated", False),
                           ("sender_key", "42"*15), ("recipient_id", "01"), ("extra", 1)):
            with self.subTest(key=key), self.assertRaises(ValueError):
                p.observe_session(dict(deepcopy(native), **{key: value}), p.RUST, 0, False)
        native["exports"][1]["context"] = "ee"*23
        with self.assertRaises(ValueError):
            p.observe_session(native, p.RUST, 0, False)

    def test_exporter_disagreement_is_a_failure(self):
        path = ["cases", 0, "work", "exporters", 4]
        self.reject((path + ["length"], 32))
        self.reject((path + ["equal"], 1))
        self.reject((path + ["equal"], False))
        row = self.record["cases"][0]
        row["work"]["exporters"][4]["equal"] = False
        row["status"] = "FAIL"
        self.assertEqual(p.verify(self.record, SUITE)[0], "FAIL")

    def test_timeout_does_not_pass_as_rejection(self):
        for i in (2, 3, 4, 7, 8):
            row = self.record["cases"][i]
            n = row["fault"] - 1
            self.reject((["cases", i, "work", "exits", p.GO, "error"], "ERROR watchdog timeout"))
            self.reject((["cases", i, "work", "exits", p.GO, "code"], 0))
            self.reject((["cases", i, "events", n, "xor_last"], 0))
            self.reject((["cases", i, "events", n, "output_sha256"], row["events"][n]["input_sha256"]))
            self.reject((["cases", i, "issue"], "timeout"), (["cases", i, "work"], None))
        self.reject((["cases", 7, "work", "stats", "response_count"], 1))
        self.reject((["cases", 8, "work", "applications"], {}))

    def test_incomplete_and_accepted_tamper_stay_visible(self):
        first, second, corrupt = self.record["cases"][:3]
        first.update(issue="startup", status="BLOCKED", events=[], work=None)
        second.update(issue="timeout", status="PARTIAL", events=second["events"][:1], work=None)
        corrupt.update(issue="accepted-corruption", status="FAIL",
                       work=dict(receiver=p.GO, stage="message_3", size=19, sha256="a"*64))
        self.assertEqual(p.verify(self.record, SUITE)[:3], ["BLOCKED", "PARTIAL", "FAIL"])
        self.reject((["cases", 0, "status"], "PASS"))
        self.reject((["cases", 2, "events"], []))
        self.reject((["cases", 2, "work"], None))
        self.reject((["cases", 2, "work", "receiver"], p.RUST))
        self.reject((["cases", 1, "issue"], "private debug text"))

    def test_failed_application_requires_stage_role_and_fields(self):
        row = self.record["cases"][5]
        row.update(issue="application-mismatch", status="FAIL",
                   work=dict(receiver=p.RUST, stage="application", fields=["payload"]))
        self.assertEqual(p.verify(self.record, SUITE)[5], "FAIL")
        self.reject((["cases", 5, "work"], None))
        for name, value in (("fields", []), ("fields", ["private debug text"]),
                            ("fields", ["payload", "payload"]), ("receiver", "unknown"),
                            ("stage", "wire")):
            self.reject((["cases", 5, "work", name], value))

    def test_wire_and_causality(self):
        for path, value in ((["ports", 2], 54001), (["ports", 2], 55003), (["ports", 0], True), (["elapsed_ns"], p.BUDGET+1),
                            (["events", 0, "seen_ns"], 0), (["events", 0, "sent_ns"], 1000),
                            (["events", 1, "seen_ns"], 1030), (["events", 5, "sent_ns"], 20_000_000),
                            (["events", 3, "wire", "inbound"], [54002, 55003]),
                            (["events", 3, "wire", "outbound"], [54003, 54002]),
                            (["events", 4, "wire", "code"], 3), (["events", 4, "wire", "mid"], 1),
                            (["events", 4, "wire", "options_and_prefix"], "90ff"),
                            (["events", 5, "wire", "token"], "44"*8), (["events", 1, "wire", "mid"], True),
                            (["events", 4, "wire", "mtype"], False)):
            with self.subTest(path=path):
                self.reject((["cases", 6, *path], value))

    def test_observer_rejects_nonprofile_datagrams(self):
        ports = [1, 2, 3]
        packet = b"\x48\x02\0\x01" + b"t"*8 + b"\x93\x09\0\x01\xff" + b"x"*51
        self.assertEqual(p.inspect(packet, 5, ports)["size"], 68)
        for offset in (0, 1, 12, 13, 14, 15, 16):
            raw = bytearray(packet)
            raw[offset] ^= 1
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                p.inspect(bytes(raw), 5, ports)
        with self.assertRaises(ValueError):
            p.inspect(packet[:-1], 5, ports)
        with self.assertRaises(ValueError):
            p.inspect(b"\x03\x02\x58\x20" + b"\x01"*33, 1, [])


if __name__ == "__main__":
    unittest.main()
