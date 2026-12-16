"""Negative controls for the current five-endpoint replay."""
from copy import deepcopy
import json
from pathlib import Path
import unittest
from unittest.mock import patch

import current_common as c

ROOT = Path(__file__).resolve().parent/"evidence/windows-20261211/extended"


class CurrentCommon(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = json.loads((ROOT/"common-392.json").read_bytes())["results"]
        cls.rules = {r["id"]: r for r in c.b.load(c.b.HERE/"cases.json")["cases"]}

    def test_schedule_is_order_independent_but_directional(self):
        c.population(self.rows[::-1])
        for broken in (self.rows[:-1], self.rows+[self.rows[0]], [self.rows[1]]+self.rows[1:]):
            with self.assertRaises(ValueError):
                c.population(broken)
        changed = deepcopy(self.rows)
        pair = next(x for x in changed if x["role"] == "pair")
        pair["client"], pair["server"] = pair["server"], pair["client"]
        with self.assertRaises(ValueError):
            c.population(changed)

    def test_go_followup_is_a_client_failure_before_loss(self):
        rule = self.rules["I-BLOCK2-LOSS"]
        row = deepcopy(next(r for r in self.rows if r["case"] == rule["id"] and r["status"] == "FAIL"))
        result = c.check_row(row, rule)
        self.assertEqual((result["actor"], result["loss"]), ("go-coap", "not reached"))
        for key, value in (("client", "coaptic"), ("status", "PASS")):
            with self.assertRaises(ValueError):
                c.check_row(dict(row, **{key: value}), rule)
        row["observed"]["datagrams"].pop()
        with self.assertRaises((ValueError, IndexError)):
            c.check_row(row, rule)

    def test_unavailable_vector_is_not_a_pass_or_missing_test(self):
        msg = c.ABSENT["go-coap"]
        row = dict(case="S-OSCORE-KAT", role="client", implementation="go-coap",
                   status="BLOCKED", reason="OSCORE adapter prerequisites unavailable: "+msg,
                   observed=dict(datagrams=[], vector="RFC 8613 Appendix C.1", exit=77,
                                 stdout="", stderr=msg, elapsed_ms=10))
        rule = self.rules[row["case"]]
        self.assertEqual(c.check_row(row, rule)["status"], "BLOCKED")
        for change in (dict(status="PASS"), dict(implementation="coaptic"),
                       dict(observed=dict(row["observed"], exit=0))):
            with self.assertRaises(ValueError):
                c.check_row(dict(row, **change), rule)

    def test_different_observer_requires_same_adapter_tree(self):
        build, later = "a"*40, "b"*40
        plan = dict(suite=build)
        info = dict(suite=later, sources={"Cargo.toml": c.sha256(b"code").hexdigest()})
        with patch.object(c.subprocess, "check_output", return_value=b"code") as git:
            self.assertEqual(c.binding(plan, info, build), dict(adapter=build, observer=later))
            with self.assertRaises(ValueError):
                c.binding(plan, info, later)
            git.side_effect = [b"a", b"a", b"b", b"b", b"before", b"after"]
            with self.assertRaises(ValueError):
                c.binding(plan, info, build)

    def test_moved_receipts_and_copied_datagrams(self):
        control = {"a": {"receipt_control": {"observed": {"challenge": "one"}}},
                   "b": {"receipt_control": {"observed": {"challenge": "two"}}}}
        packet = dict(direction="client-to-reference", hex="0a", local_port=1000, peer_port=9)
        evidence = dict(implementations=control, results=[
            {"observed": {"datagrams": [packet]}},
            {"observed": {"datagrams": [dict(packet, peer_port=8)]}}])
        raw = json.dumps(evidence).encode()
        digest = c.sha256(raw).hexdigest()
        self.assertEqual(c.retained(raw, digest), evidence)
        c.distinct(evidence)
        control["a"], control["b"] = control["b"], control["a"]
        with self.assertRaisesRegex(ValueError, "changed common"):
            c.retained(json.dumps(evidence).encode(), digest)
        for alteration in (dict(ignored=True), dict(hex="0A"), dict(hex=" 0a"), dict(local_port=True)):
            evidence["results"][1]["observed"]["datagrams"] = [dict(packet, **alteration)]
            with self.assertRaisesRegex(ValueError, "noncanonical"):
                c.distinct(evidence)
        evidence["results"][1]["observed"]["datagrams"] = [dict(reversed(list(packet.items())))]
        with self.assertRaisesRegex(ValueError, "reused"):
            c.distinct(evidence)

    def test_receipts_must_exist_and_cannot_replace_known_digests(self):
        (suite, core), known = next(iter(c.REVIEWED.items()))
        self.assertEqual(c.receipts(dict(suite=suite, core=core), None), known)
        new = dict(suite="a"*40, core=core)
        fresh = {"common-native": "b"*64}
        self.assertEqual(c.receipts(new, fresh), fresh)
        for plan, proof in ((new, None), (new, {}), (new, {"common-native": "abc"}),
                            (dict(suite=suite, core=core), fresh)):
            with self.assertRaises(ValueError):
                c.receipts(plan, proof)

    def test_blocked_attempt_never_proves_loss_injection(self):
        rule = self.rules["I-BLOCK2-LOSS"]
        row = dict(case=rule["id"], client="coaptic", server="aiocoap", role="pair",
                   reason="[WinError 32] The process cannot access the file because it is being used "
                          r"by another process: 'D:\\work\\coap-benchmark-12345678\\stdout'",
                   status="BLOCKED", observed=dict(fault=False, datagrams=[]))
        result = c.check_row(row, rule)
        self.assertEqual(result["loss"], "unverified")
        self.assertIn("WinError 32", result["reason"])
        self.assertNotIn("coap-benchmark-", result["reason"])

    def test_optional_artifact_cannot_mask_duplicate_executable(self):
        inventory = {k: {"executable_sha256": k} for k in c.SOURCES}
        c.unique_images(inventory)
        row = inventory["coap-rs"]
        row["adapter_artifact_sha256"] = row["executable_sha256"]
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            c.unique_images(inventory)
        row["executable_sha256"] = inventory["coaptic"]["executable_sha256"]
        with self.assertRaisesRegex(ValueError, "duplicate"):
            c.unique_images(inventory)
        del row["adapter_artifact_sha256"]
        with self.assertRaisesRegex(ValueError, "duplicate"):
            c.unique_images(inventory)
