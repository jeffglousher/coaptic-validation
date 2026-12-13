"""Offline adversarial checks against the externally pinned coap-rs/libedhoc record."""
from copy import deepcopy
from hashlib import sha256
import unittest

import release_progress as progress
import rs_handshake as rs

KEY = "rs-edhoc-1"
R, C = rs.R, rs.C
BAD = "0" * 64


def record():
    pin, suite = progress.PINS[KEY]
    return (progress.ROOT / (KEY + ".json")).read_bytes(), suite, pin


class Handshake(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw, cls.suite, cls.pin = record()
        cls.data = rs.p.decode(cls.raw)
        cls.verdicts = rs.replay(cls.raw, cls.suite, cls.pin)

    def reject(self, *changes):
        for change in changes:
            with self.subTest(line=change.__code__.co_firstlineno):
                altered = deepcopy(self.data)
                change(altered)
                self.assertNotEqual(rs.encode(altered), rs.encode(self.data))
                with self.assertRaises(ValueError):
                    rs.verify(altered, self.suite)

    def test_external_digest_and_suite_are_independent_of_content(self):
        self.assertEqual(self.verdicts, ["PASS"] * 6)
        self.assertFalse(self.data["diagnostic"])
        self.assertEqual(sha256(self.raw.replace(b"\r\n", b"\n")).hexdigest(), self.pin)
        # Equivalent JSON must still match the externally bound bytes.
        with self.assertRaises(ValueError):
            rs.replay(b" " + self.raw, self.suite, self.pin)
        with self.assertRaises(ValueError):
            rs.replay(self.raw, "0" * 40, self.pin)
        with self.assertRaises(ValueError):
            rs.replay(self.raw, self.suite, BAD)
        with self.assertRaises(ValueError):
            rs.replay(self.raw, self.suite, self.pin, diagnostic=True)

    def test_policy_build_graph_and_inputs_are_pinned(self):
        self.reject(
            lambda d: d.update(diagnostic=True),
            lambda d: d["host"].update(windows=0),
            lambda d: d["policy"].update(quiet_ns=0),
            lambda d: d["policy"].update(budget_ns=8_000_000_001),
            lambda d: d["driver"].update({"rs_live.py": BAD}),
            lambda d: d["build"][R]["sources"].update({"Cargo.lock": BAD}),
            lambda d: d["build"][R]["graph"].pop(),
            lambda d: d["build"][R].update(fresh=True),
            lambda d: d["build"][R]["flags"].append("--release"),
            lambda d: d["build"][C]["inputs_sha256"].update({"liblibedhoc.a": BAD}),
            lambda d: d["build"][C].update(driver=BAD),
            lambda d: d["build"][C].update(revision="0" * 40),
            lambda d: d["build"][C].update(header=BAD),
            lambda d: d["receipts"].update({R: BAD}),
            lambda d: d["images"].update({C: d["images"][R]}),
        )

    def test_process_binding_and_creation_chronology(self):
        def clone(d):
            old = d["rows"][0]["owners"][R]
            d["rows"][2]["owners"][R].update(pid=old["pid"], birth_us=old["birth_us"])
        self.reject(
            clone,
            lambda d: d["rows"][0]["owners"][R].update(udp_owner=1),
            lambda d: d["rows"][0]["owners"][R].update(pid=True),
            lambda d: d["rows"][0]["owners"][C].update(pid=d["rows"][0]["owners"][R]["pid"]),
            lambda d: d["rows"][0]["owners"][C].update(image=rs.IMAGES[R]),
            lambda d: d["rows"][1]["owners"][C].update(role="responder"),
            lambda d: d["rows"][0]["owners"][R].update(ready=d["rows"][0]["ready"] + 1),
            lambda d: d["rows"][1]["owners"][C].update(birth_us=10**15 + 1),
            lambda d: d["rows"][4]["owners"][C].update(birth_us=d["rows"][0]["owners"][R]["birth_us"]),
            lambda d: d["rows"][0]["owners"][R].update(birth_us=d["rows"][0]["owners"][C]["birth_us"] + 2_000_000),
        )

    def test_event_causality_closure_and_quiet_interval(self):
        self.reject(
            lambda d: d["rows"][0].update(ready=d["rows"][0]["start"]),
            lambda d: d["rows"][1].update(start=d["rows"][0]["end"]),
            lambda d: d["rows"][-1].update(end=d["rows"][-1]["start"] + 8_000_000_001),
            lambda d: d["rows"][0]["events"][0].update(at=d["rows"][0]["owners"][C]["ready"]),
            lambda d: d["rows"][1]["events"][0].update(at=d["rows"][1]["owners"][C]["ready"]),
            lambda d: d["rows"][0]["events"][3].update(at=d["rows"][0]["events"][2]["at"]),
            lambda d: d["rows"][2]["work"].update(close_c=d["rows"][2]["work"]["drained"] - 1),
            lambda d: d["rows"][3]["work"].update(close_c=d["rows"][3]["work"]["exits"][R]["at"]),
            lambda d: d["rows"][4]["work"]["exits"][R].update(at=d["rows"][4]["events"][-1]["at"]),
            lambda d: d["rows"][1]["work"]["exits"][R].update(at=d["rows"][1]["work"]["quiet"]),
            lambda d: d["rows"][5]["work"].update(drained=d["rows"][5]["work"]["quiet"] + 99_999_999),
        )

    def test_transcript_uniqueness_role_and_error_binding(self):
        def paired_token(d):
            token = d["rows"][3]["events"][-1]["body_sha256"]
            for frame in d["rows"][1]["events"][:2]:
                frame["token_sha256"] = token
        def moved_pair(d):
            events = d["rows"][0]["events"]
            for event in events[2:]:
                event["mid"] = (events[0]["mid"] + 2) % 65536
        self.reject(
            paired_token, moved_pair,
            lambda d: d["rows"][3]["events"][-1].update(wire_sha256=d["rows"][3]["events"][-1]["body_sha256"]),
            lambda d: d["rows"][0]["events"][1].update(body_sha256=d["rows"][3]["events"][-1]["body_sha256"]),
            lambda d: d["rows"][0]["events"][1].update(body_sha256=d["rows"][4]["events"][1]["body_sha256"]),
            lambda d: d["rows"][0]["events"][2].update(wire_sha256=sha256(b"").hexdigest()),
            lambda d: d["rows"][1]["events"][1].update(token_sha256=d["rows"][1]["events"][3]["token_sha256"]),
            lambda d: d["rows"][2]["events"][0].update(recipient=R),
            lambda d: d["rows"][1]["events"][2].update(prefix="00"),
            lambda d: d["rows"][0]["events"][1].update(cf=65),
            lambda d: d["rows"][0]["events"][2].update(mid=True),
            lambda d: d["rows"][3]["events"][-1].update(error="credential"),
            lambda d: d["rows"][5]["events"][-1].update(body_sha256=BAD),
        )

    def test_no_credit_for_extraneous_output_or_forged_refusal(self):
        self.reject(
            lambda d: d["rows"].pop(),
            lambda d: d["rows"].reverse(),
            lambda d: d["rows"][2].update(fault="unknown-kid"),
            lambda d: d["rows"][1]["work"]["c"].update(peer_pin_match=1),
            lambda d: d["rows"][0]["work"]["rust"].update(sender_id=d["rows"][0]["ci"]),
            lambda d: d["rows"][0]["work"].update(secret_equal=1),
            lambda d: d["rows"][4]["work"].update(rust=d["rows"][0]["work"]["rust"]),
            lambda d: d["rows"][4]["work"]["exits"][R].update(error="authentication"),
            lambda d: d["rows"][2]["work"]["exits"][C].update(error=None, code=0),
            lambda d: d["rows"][5]["work"].update(secret_equal=False),
            lambda d: d["rows"][1]["work"]["stopped"].update(sessions=True),
            lambda d: d["rows"][2]["work"].update(stdout="unexpected"),
            lambda d: d["rows"][3]["work"]["stopped"].update(sessions=1),
            lambda d: d["rows"][3]["work"]["stopped"].update(pending=1),
        )

    def test_failed_clean_control_demotes_refusals_and_preserves_loss(self):
        for i, name in ((0, "secret_equal"), (1, "salt_equal")):
            doc = deepcopy(self.data)
            rows = doc["rows"]
            rows[i]["work"][name] = False
            with self.assertRaises(ValueError):
                rs.verify(doc, self.suite)
            expected = ["PASS", "PASS"] + ["PARTIAL"] * 4
            expected[i] = "FAIL"
            self.assertEqual(rs.evaluate(rows, fill=True), expected)
            self.assertEqual(rs.verify(doc, self.suite), expected)

    def test_unexpected_session_and_missing_shutdown_remain_visible(self):
        doc = deepcopy(self.data)
        rows = doc["rows"]
        rows[3]["work"]["stopped"]["sessions"] = 1
        rows[5].update(issue="shutdown", work=None)
        expected = ["PASS", "PASS", "PASS", "FAIL", "PASS", "PARTIAL"]
        self.assertEqual(rs.evaluate(rows, fill=True), expected)
        self.assertEqual(rs.verify(doc, self.suite), expected)
