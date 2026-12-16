"""Native-pair and setup scopes, negative controls and portable evidence."""
from collections import Counter
from copy import deepcopy
import unittest

import current_explorer as explorer
import current_ledger as ledger
import native_receipts as e
import native_view as v
from q_probe import grade
from run import coap_message


def discovery():
    body = b"</test>,</large>,</counter>,</upload>"
    out = []
    for i, wire in enumerate(e.probe.POLICY["seed"]):
        out.append(dict(direction="request",hex=wire))
        opts = [(12,b"(")]
        if i < 2:
            opts = [(4,b"v"), *opts, (28, bytes([len(body)])), (31, bytes([i*16+8]))]
        packet = coap_message(69, 0x2fbb+i, bytes([2+i]), opts, body[i*16:i*16+16] if i < 2 else body)
        out.append(dict(direction="response",hex="61"+packet[1:].hex()))
    return out


class Probe(unittest.TestCase):
    def test_prefix_is_independent_of_required_metadata(self):
        trace = discovery()
        self.assertEqual(grade(trace)["status"], "PASS")
        for i in (0, 1):
            pos = i*2+1
            bad = deepcopy(trace)
            msg = e.wire.decode(bytes.fromhex(bad[pos]["hex"]))
            packet = coap_message(69, 0x2fbb+i, msg.token, [(12,b"("),(31,msg.options[31][0])], msg.body)
            bad[pos]["hex"] = "61"+packet[1:].hex()
            self.assertEqual(grade(bad)["findings"], [f"NUM {i} missing ETag", f"NUM {i} missing Size2"])
            bad[pos]["hex"] = bad[pos]["hex"][:-2]+"00"
            with self.assertRaises(AssertionError):
                grade(bad)

    def test_ack_token_identity_and_size(self):
        for index in (1,2,3,4):
            events = discovery()
            raw = bytearray.fromhex(events[1]["hex"])
            raw[index] ^= 1
            events[1]["hex"] = raw.hex()
            with self.assertRaises(AssertionError):
                grade(events)
        for offset, issue in ((6, "changed ETag"), (11, "NUM 1 wrong Size2")):
            events = discovery()
            raw = bytearray.fromhex(events[3]["hex"])
            raw[offset] ^= 1
            events[3]["hex"] = raw.hex()
            self.assertIn(issue, grade(events)["findings"])

    def test_diagnostic_wording_does_not_grade_the_refusal(self):
        for option, method in ((19, 3), (31, 1)):
            sent = coap_message(method, 81, b"q", [(option,b"a")]).hex()
            for body in (b"", b"Bad Option", f"unknown critical option(s): {option}".encode(),
                         b"unrelated", b"unknown critical option(s): 42"):
                response = coap_message(130, 81, b"q", [], body)
                reply = "61"+response[1:].hex()
                row = e.q_refusal.refusal(sent,[reply],option)
                self.assertTrue(row["refused"])
                self.assertEqual(row["attribution"].startswith("Diagnostic"), body.endswith(str(option).encode()))
                for pos in (2,4):
                    raw = bytearray.fromhex(reply)
                    raw[pos] ^= 1
                    with self.assertRaises(ValueError):
                        e.q_refusal.refusal(sent,[raw.hex()],option)
                wrong = reply[:2]+"80"+reply[4:]
                self.assertFalse(e.q_refusal.refusal(sent,[wrong],option)["refused"])

    def test_rechecks_keep_history_and_scope(self):
        from current_report import historical
        history = list(ledger.historical_rows(historical()))
        original = [(r["pointer"],r["verdict"]) for r in history]
        items = e.q_refusal.collect()
        self.assertEqual(sum(r["refused"] for r in items),7)
        self.assertEqual(sum(r["attribution"]=="Echoed 31" for r in items),2)
        e.q_refusal.enrich(history,items)
        self.assertEqual(sum("First response recheck" in r["actual"] for r in history),12)
        self.assertEqual(original,[(r["pointer"],r["verdict"]) for r in history])

    def test_no_unregistered_transfer(self):
        self.assertEqual(len(e.live.CASES),19)
        self.assertEqual(len(set(e.live.CASES)),19)
        self.assertEqual(Counter(e.probe.POLICY["order"]),{"libcoap":3, "coaptic":3})
        self.assertEqual(e.probe.POLICY["original"], e.PINS["q-1"][2])
        with self.assertRaisesRegex(ValueError, "cohort"):
            e.check(dict(rows=[]))


class Native(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = list(e.go_trials())
        cls.events = list(v.trials(dict(rows=cls.rows),ledger.entry))

    def test_schedule_failures_and_attribution(self):
        self.assertEqual(Counter(r["campaign"] for r in self.rows),
                         {e.HISTORY:60, e.LONG:6, e.CONTROL:24, e.VECTORS:16})
        self.assertEqual(len({r["pointer"] for r in self.events}),106)
        self.assertEqual([(r["server"],r["sample"]) for r in self.events if r["verdict"]=="FAIL"],
                         [("coaptic","Run 1 · 25207ac"),("libcoap","Run 3")])
        self.assertEqual(sum(len(op["packets"]) for r in self.rows for op in r["operations"]),903)
        self.assertEqual(sum(r["details"].get("token_reuse",False) for r in self.rows),5)
        self.assertFalse(self.rows[0]["details"]["token_reuse"])  # Same CON MID retransmitted.
        self.assertTrue(all(e.REUSE in r["limits"] for r in self.events
                            if r["client"]=="coaptic" and r["case"]=="Q-Block1 POST"))

    def test_no_secret_log_or_endpoint_credit_for_stock_tests(self):
        tests = [r for r in self.events if r["role"]=="engine"]
        self.assertEqual(len(tests),16)
        for r in tests:
            self.assertEqual((r["subject"],r["client"],r["server"],r["coaptic_core"]),("go-coap","","",""))
        for row in self.rows:
            for op in row["operations"]:
                for packet in op["packets"]:
                    self.assertFalse({"source","destination","relay","diagnostic"}.intersection(packet))
                    if row["campaign"] == e.CONTROL or row["case"].startswith("OSCORE"):
                        self.assertNotIn("hex",packet)
                        self.assertEqual(len(packet["sha256"]),64)

    def test_no_coaptic_revision_for_unchanged_pair(self):
        for row in self.events:
            self.assertIn(v.GO_REV,explorer.library_revisions(row))
            raw = self.rows[int(row["pointer"].split("/")[-1])]
            self.assertEqual(row["profile"],raw["profile"])
            if ".gz#" in raw["evidence"]:
                self.assertIn("decompressed JSON SHA-256",row["evidence"])
            if "libcoap" in (row["client"], row["server"]):
                self.assertIn(v.C_REV,explorer.library_revisions(row))
                self.assertFalse(row["coaptic_core"])
                self.assertFalse(row["collector"] or row["base_suite"])
                self.assertNotIn(" · ", row["sample"])
                self.assertNotIn("coaptic ",row["identities"])
        self.assertEqual(len(list(v.export(dict(rows=self.rows)))),106)


if __name__ == "__main__":
    unittest.main()
