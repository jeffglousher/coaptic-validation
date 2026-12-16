"""Prevent metadata-only records or prior failures from becoming endpoint passes."""
from collections import Counter
from copy import deepcopy
import json
import unittest

import current_ledger
import current_report as report
import edhoc_archive as archive


class Archive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = archive.collect(report.BASE, report.PIN)

    def test_receipts_and_positions(self):
        rows = list(archive.export(self.data))
        for key in ("pointer", "case_sha256", "trace_sha256", "evidence"):
            self.assertEqual(len({r[key] for r in rows}), 258)
        self.assertEqual(sum(r["datagrams"] for r in rows), 5218)
        self.assertEqual(sum(r["messages"] for r in rows), 168)
        self.assertEqual([r["schedule_index"] for r in rows], list(range(160))+[None]*98)
        self.assertEqual(Counter(r["handshake_role"] for r in rows),
                         {"initiator":86, "responder":74, "":98})
        self.assertEqual([(r["run"], r["position"]) for r in rows if r["original"] == "FAIL"],
                         [("Prior udp",16), ("Prior recovery",12), ("Prior recovery-2",12),
                          ("Prior recovery-3",12)])
        self.assertEqual([r["case"] for r in rows if r["fixture"] == "recovery"],
                         ["EDHOC-options-02"]*2)
        self.assertTrue(all(r["inputs"] == "null" for r in rows[160:]))
        self.assertTrue(all(r["source_origin"] == "run log" for r in rows
                            if r["run"] in ("Prior recovery","Prior recovery-2")))

    def test_no_pair_credit(self):
        events = list(archive.trials(self.data, current_ledger.entry))
        self.assertEqual(Counter(e["verdict"] for e in events),
                         {"PARTIAL":160, "FAIL":4, "DIAGNOSTIC":94})
        for i, (e, r) in enumerate(zip(events, self.data["rows"], strict=True)):
            self.assertEqual((e["role"], e["subject"], e["fixture_peer"], e["client"], e["server"]),
                             ("fixture", "coaptic", "libedhoc", "", ""))
            self.assertEqual(e["pointer"], f"#/agreement/rows/{i}")
            self.assertIn(r["case_sha256"], e["evidence"])
            self.assertIn(r["trace_sha256"], e["evidence"])
            self.assertIn(r["evidence"], e["evidence"])
            run = self.data["runs"][r["run"]]
            self.assertIn(run["binaries"][r["image"]], e["identities"])
            self.assertEqual(e["suite"], run["suite"])
            self.assertEqual(e["coaptic_core"], run["core"])

    def test_changed_or_missing_receipts(self):
        for change in (lambda d: d["rows"].pop(), lambda d: d["rows"][0]["inputs"].update(ead=0),
                       lambda d: d["rows"][4].update(role="initiator"),
                       lambda d: d["rows"][50].update(schedule=51),
                       lambda d: d["rows"][175].update(original="PASS"),
                       lambda d: d["rows"][160].update(case_sha256=d["rows"][180]["case_sha256"]),
                       lambda d: d["runs"]["Earlier options"]["binaries"].update(recovery="0"*64),
                       lambda d: d["build"]["units"]["coaptic"].update(fresh=0)):
            doc = deepcopy(self.data)
            change(doc)
            with self.subTest(change=change), self.assertRaises(ValueError):
                archive.check(doc, report.BASE, report.PIN)

    def test_packets_identified_independently_of_clock_and_label(self):
        run = archive.sealed(report.BASE/"edhoc-current.json", archive.CURRENT)["campaigns"]["wire"]
        for i, r in enumerate(run["rows"][::2]):
            packets = deepcopy(r["packets"])
            role = "initiator" if i < 3 else "responder"
            self.assertEqual(archive.handshake("wire",r), role)
            for p in packets:
                p["elapsed_ns"] += 5
                p["label"] = "substitute"
            self.assertEqual(archive.trace(r), {**archive.trace(dict(r, packets=packets)),
                             "last_packet_ns":r["packets"][-1]["elapsed_ns"],
                             "last_label":r["packets"][-1]["label"]})
            with self.assertRaises(ValueError):
                archive.wire_error(r["inputs"], packets)
            with self.assertRaises(ValueError):
                archive.wire_error(r["inputs"], r["packets"][::-1])
            with self.assertRaises(ValueError):
                archive.trace(dict(r, wall_ns=True))

    def test_no_sessions_or_commands_in_projection(self):
        encoded = json.dumps(self.data)
        for key in ("hex", "command", "stdin", "master_secret", "master_salt", "stdout", "exports", "path"):
            self.assertNotIn('"'+key+'":', encoded)
