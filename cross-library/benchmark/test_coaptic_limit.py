"""Independent transcript and adversarial checks for the Constrained RX probe."""
from hashlib import sha256, shake_256
from unittest import TestCase

import coaptic_limit as probe


def fixture(*, deliver_oversize=False, reject_in_range=False):
    seed = b"*"*32
    trace = []
    row = dict(port=54228, peer=59921, commitment=sha256(seed).hexdigest(),
               seed=seed.hex(), trace=trace)

    def append(action, value=None):
        start = trace[-1]["end"]+1000 if trace else 1000
        span = 121_000_000 if action == "quiet" else 5000
        event = dict(action=action, start=start, end=start+span, value=value)
        if action in ("rx", "tx"):
            event.update(peer=row["peer"])
        elif action == "app":
            event.update(at=start+1000)
        trace.append(event)

    refused = 0
    for n, size in enumerate((1151, 1152, 1153, 1154, 1501, 25, 25), 1):
        token = n.to_bytes(4, "big")
        ids = n.to_bytes(2, "big")+token
        get = b"\x44\x01"+ids+b"\xb4test"
        append("cmd", f"GET {n}")
        append("rx", get.hex())
        body = shake_256(seed+bytes([n, 0])+get).digest(size-9)
        append("tx", (b"\x64\x45"+ids+b"\xff"+body).hex())
        if (size > 1152 and not deliver_oversize) or (size == 1152 and reject_in_range):
            refused += 1
            append("app", f"INVALID_DATA {n} {refused} {n-1} {n} 1 0 0 0 1")
            append("quiet")
            body = shake_256(seed+bytes([n, 1])+get).digest(16)
            append("tx", (b"\x64\x45"+ids+b"\xff"+body).hex())
        append("app", f"RESULT {n} 69 {n} {token.hex()} {len(body)} {len(body)} false")
        for start in range(0, len(body), 768):
            append("app", f"BODY {n} {start//768} {body[start:start+768].hex()}")
        append("app", f"IDLE {n} {refused} {n} {n} 0 0 0 0 0")
        append("quiet")
    append("cmd", "STOP")
    append("exit", "0")
    append("quiet")
    return row


def index(row, prefix):
    return next(i for i, e in enumerate(row["trace"]) if (e["value"] or "").startswith(prefix))


def move(events, ns):
    for event in events:
        for key in ("start", "end", "at"):
            if key in event:
                event[key] += ns


class CoapticLimit(TestCase):
    def test_all_three_live_calls_recover(self):
        row = fixture()
        verdict = probe.replay(row)
        self.assertEqual(verdict, dict(status="PASS", useful=7, refused=3, recovered=3,
            outcomes=["exact"]*2+["same Call recovered"]*3+["exact"]*2))
        self.assertEqual([len(bytes.fromhex(e["value"])) for e in row["trace"] if e["action"] == "tx"],
                         [1151, 1152, 1153, 25, 1154, 25, 1501, 25, 25, 25])

    def test_wrong_boundary_is_a_failure(self):
        for row, outcome in ((fixture(deliver_oversize=True), "oversized delivery"),
                             (fixture(reject_in_range=True), "unexpected refusal")):
            verdict = probe.replay(row)
            self.assertEqual(verdict["status"], "FAIL")
            self.assertIn(outcome, verdict["outcomes"])

    def test_missing_call_reply_or_refusal_credit(self):
        for label in ("INVALID_DATA 3 1 2 3 0 0 0 0 1", "INVALID_DATA 3 1 2 3 1 0 1 0 1",
                      "INVALID_DATA 3 0 2 3 1 0 0 0 1", "INVALID_DATA 3 1 2 3 1 0 0 0 0"):
            row = fixture()
            row["trace"][index(row, "INVALID_DATA 3")]["value"] = label
            with self.assertRaisesRegex(ValueError, "refusal counters"):
                probe.replay(row)

    def test_each_idle_counter_must_be_current(self):
        for k in range(2, 10):
            row = fixture()
            idle = row["trace"][index(row, "IDLE 7")]
            parts = idle["value"].split()
            parts[k] = "0" if int(parts[k]) else "1"
            idle["value"] = " ".join(parts)
            self.assertEqual(probe.replay(row)["status"], "FAIL")

    def test_oversized_prefix_cannot_stand_in_for_rescue(self):
        row = fixture()
        trace = row["trace"]
        original = trace[index(row, "INVALID_DATA 4")-1]["value"]
        trace[index(row, "BODY 4")]["value"] = "BODY 4 0 "+original[18:50]
        self.assertEqual(probe.replay(row)["recovered"], 2)

    def test_truncated_and_wrong_length_receipts(self):
        for tail in ("16 16 true", "16 17 false"):
            row = fixture()
            row["trace"][index(row, "RESULT 7")]["value"] = "RESULT 7 69 7 00000007 "+tail
            self.assertEqual(probe.replay(row)["status"], "FAIL")
        for tail in ("016 16 false", "16 016 false"):
            row = fixture()
            row["trace"][index(row, "RESULT 7")]["value"] = "RESULT 7 69 7 00000007 "+tail
            with self.assertRaisesRegex(ValueError, "reply status"):
                probe.replay(row)

    def test_changed_endpoint_seed_ack_mid_and_extra_datagram(self):
        for mutation in ("peer", "seed", "ack", "extra", "missing", "early"):
            row = fixture()
            i = index(row, "RESULT 5")
            events = row["trace"]
            if mutation == "peer":
                events[i-1]["peer"] = row["port"]
            elif mutation == "seed":
                row["seed"] = "00"*32
                row["commitment"] = sha256(bytes(32)).hexdigest()
            elif mutation == "ack":
                events[i-1]["value"] = "64450004"+events[i-1]["value"][8:]
            elif mutation == "extra":
                events.insert(i-1, events[i-5])
            elif mutation == "missing":
                del events[i-2]
            else:
                events[i]["at"] = events[i-1]["end"]
            with self.assertRaises(ValueError):
                probe.replay(row)

    def test_zero_event_span_and_short_quiet(self):
        for action in ("cmd", "rx", "tx", "app", "quiet", "exit"):
            row = fixture()
            event = next(e for e in row["trace"] if e["action"] == action)
            event["end"] = event["start"]+(119_999_999 if action == "quiet" else 0)
            with self.assertRaises(ValueError):
                probe.replay(row)

    def test_causal_limits_include_gaps_and_chunks(self):
        for prefix, offset, message in (("GET 1", 1, "late request"),
                                        ("INVALID_DATA 3", 0, "late application"),
                                        ("BODY 2 1", 0, "late receipt"),
                                        ("IDLE 4", 0, "late receipt"),
                                        ("STOP", 1, "late shutdown")):
            row = fixture()
            events = row["trace"]
            i = index(row, prefix)+offset
            # Each individual event is below two seconds. The 100 ms scheduling
            # gap makes the complete causal step late.
            move(events[i:], 100_000_000)
            events[i]["end"] += 1_950_000_000
            if events[i]["action"] == "app":
                events[i]["at"] += 1_950_000_000
            move(events[i+1:], 1_950_000_000)
            with self.assertRaisesRegex(ValueError, message):
                probe.replay(row)

    def test_diagnostic_and_forged_numeric_verdict(self):
        doc = dict(suite="c"*40, sources=probe.sources(), diagnostic=True, policy=probe.POLICY,
                   binary="b"*64, build="f"*64, rustc="rustc 1.99.0 (b940084d7 x)\nhost: "+probe.POLICY["target"],
                   os="Windows-test", python="3.13", python_sha256="0"*64,
                   candidate=probe.CANDIDATE, compiled=probe.BUILT,
                   finished="2026-12-13T03:00:00+00:00", row=fixture())
        doc["result"] = probe.replay(doc["row"])
        with self.assertRaisesRegex(ValueError, "different acquisition"):
            probe.verify(doc, doc["suite"])
        self.assertEqual(probe.verify(doc, doc["suite"], allow_diagnostic=True)["status"], "PASS")
        doc["result"]["recovered"] = 3.0
        with self.assertRaisesRegex(ValueError, "changed capacity verdict"):
            probe.verify(doc, doc["suite"], allow_diagnostic=True)
