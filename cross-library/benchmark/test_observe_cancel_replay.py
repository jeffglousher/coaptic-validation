"""Synthetic OBS_12 captures and hosted receipts. No sockets or archive download."""
import io
import json
import struct
import unittest
import zipfile

import observe_cancel_replay as audit
from test_observe_block_replay import record
from test_plugtest_census import LIBRARY, SUITE, hosted
import wire


def owner(seed, failed=False):
    events = []
    for start in (0, 8):
        tag = bytes([seed + start])
        mid = bytes([seed, start])
        events.append(wire.header(wire.CON, 1, mid, tag) + b"\x60\x53obs")
        for j in range(3):
            kind = wire.CON if j else wire.NON if failed else wire.ACK
            msg = bytes([seed, start + j])
            options = b"\x61" + bytes([j]) if j else b"\x60"
            if not failed:
                options += b"\x60"
            events.append(wire.response(kind, 69, msg, tag, b"obs-1" if j == 1 else b"obs-0", options))
            if j:
                events.append(wire.header(wire.ACK, 0, msg))
        if not start:
            events.append(wire.header(wire.CON, 1, b"\x01\x04", tag) + b"\x61\x01\x53obs")
            events.append(wire.response(wire.ACK, 69, b"\x01\x04", tag, b"obs-0", b"\xc0"))
    return [(i in (1, 2, 4, 7, 9, 10, 12), 31000, data) for i, data in enumerate(events)]


def stock(seed=30, failed=True):
    events = owner(seed, failed)
    for n, i in enumerate((0, 4, 8, 14, 16, 18, 22, 26), 1):
        mid = bytes([2, n])
        tag = bytes([n])
        body = b"obs-1" if n in (2, 5, 7) else b"obs-0"
        request = wire.header(wire.CON, 3, mid, tag) + b"\xb3obs\x10\xff" + body
        events.insert(i, (False, 32000, request))
        events.insert(i + (2 if n in (2, 7) else 1), (True, 32000, wire.header(wire.ACK, 68, mid, tag)))
    return events


def capture(events, dual=False, times=None):
    frames = bytearray(audit.PCAP)
    for server in range(2 if dual else 1):
        for i, (reverse, port, data) in enumerate(events):
            offset = int(bool(server) != reverse)
            frames.extend(struct.pack("<II", (times or {}).get(i, i * 3), offset))
            frames.extend(record(data, reverse, port)[8:])
    return bytes(frames)


def archive(change=None):
    traces = [capture(owner(10), dual=True), capture(owner(20)), capture(stock()), capture(stock(40))]
    obs = hosted(before_blocks=True)["OBS"]
    for row in obs["rows"]:
        if row["id"] in ("TD_COAP_OBS_05", "TD_COAP_OBS_07", "TD_COAP_OBS_08") and row["server"] == "coap-rs":
            row["status"] = "SKIP"
    obs["schema"] = "plugtest-census/8"
    for row in obs["rows"]:
        if row["id"] in ("TD_COAP_OBS_04", "TD_COAP_OBS_06", "TD_COAP_OBS_11") and row["server"] == "coap-rs":
            row["status"] = "SKIP"
    for row in obs["rows"]:
        if row["id"] == "TD_COAP_OBS_12" and row["server"] == "coap-rs":
            row["status"] = "FAIL"
    if change:
        change(traces, obs)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("validation-source.json", json.dumps(dict(
            suite_source=SUITE, suite_dirty=True, library_revision=LIBRARY, source=LIBRARY, dirty=False)))
        if obs:
            z.writestr(audit.census.PREFIX + "OBS.json", json.dumps(obs))
        for (name, _, _), raw in zip(audit.CASES, traces, strict=True):
            if raw is not None:
                z.writestr(audit.ROOT + name + ".pcap", raw)
    raw = buf.getvalue()
    return raw, audit.digest(raw), SUITE, LIBRARY, "123.2"


class CancelReplay(unittest.TestCase):
    def test_reset_roster_is_explicit(self):
        def current(_, obs):
            obs["schema"] = "plugtest-census/10"
            for row in obs["rows"]:
                if row["id"] == "TD_COAP_OBS_06" and row["server"] == "coap-rs":
                    row["status"] = "FAIL"

        with self.assertRaises(ValueError):
            audit.audit(*archive(current))
        with self.assertRaises(ValueError):
            audit.audit(*archive(), receipt_version=10)
        self.assertEqual(audit.audit(*archive(current), receipt_version=10)["rows"],
                         audit.audit(*archive())["rows"])

        def loss(_, obs):
            obs["schema"] = "plugtest-census/12"
            for row in obs["rows"]:
                if row["server"] == "coap-rs" and row["id"] in ("TD_COAP_OBS_06", "TD_COAP_OBS_11"):
                    row["status"] = "FAIL"

        with self.assertRaises(ValueError):
            audit.audit(*archive(loss), receipt_version=10)
        self.assertEqual(audit.audit(*archive(loss), receipt_version=12)["rows"],
                         audit.audit(*archive())["rows"])

    def test_recovers_without_erasing_registration_failure(self):
        rows = audit.audit(*archive())["rows"]
        self.assertEqual([r["status"] for r in rows], ["WIRE_VERIFIED"] * 2 + ["WIRE_FAILURE"] * 2)
        self.assertEqual([r["receipt"] for r in rows], [None, None, "FAIL", None])
        self.assertEqual([r["trial"] for r in rows], ["focused", "focused", "census", "focused"])
        self.assertEqual([r.get("receipt_agrees") for r in rows], [None, None, True, None])
        for r in rows[2:]:
            self.assertFalse(r["stock_fault_signature"])
            self.assertEqual(r["registrations"], ["NON", "NON"])
            self.assertEqual(r["missing_format"], [1, 2, 4, 9, 10, 12])
            self.assertEqual(r["publisher_puts"], 8)
            self.assertEqual(r["acknowledged_notifications"], 4)
        facts, _ = audit.replay(capture(stock(failed=False)), "coaptic", "coap-rs")
        self.assertEqual(facts["registrations"], ["ACK", "ACK"])
        self.assertEqual(facts["missing_format"], [])

    def test_exact_stock_failure_has_additional_evidence(self):
        events = stock()
        for i, seq, mid in ((3, 0, 0), (5, 1, 1), (10, 2, 2), (21, 5, 0), (23, 6, 3), (28, 7, 4)):
            r = wire.decode(events[i][2])
            etag = b"\xf4\x0f\x71\xf6" if r.body == b"obs-1" else b"\xf4\x0f\x70\xf6"
            sequence = bytes([33, seq]) if seq else b"\x20"
            options = b"\x44" + etag + sequence + b"\xd1\x09\x05"
            message_id = mid.to_bytes(2, "big") if mid else r.mid
            events[i] = True, 31000, wire.response(r.type, 69, message_id, r.token, r.body, options)
            if mid:
                index = i + (2 if i in (5, 23) else 1)
                events[index] = False, 31000, wire.header(wire.ACK, 0, message_id)

        def matches():
            facts, _ = audit.replay(capture(events), "coaptic", "coap-rs")
            return facts["stock_fault_signature"]

        self.assertTrue(matches())
        original = events[21][2]
        for marker, replacement in ((b"\x21\x05", b"\x20"), (b"\xf4", b"\xf5"), (b"\xd1\x09\x05", b"")):
            events[21] = True, 31000, original.replace(marker, replacement)
            self.assertFalse(matches())

    def test_focused_control_cannot_replace_scheduled_execution(self):
        def success(traces, obs):
            traces[2:] = [capture(stock(seed, failed=False)) for seed in (30, 40)]
            for row in obs["rows"]:
                if row["id"] == "TD_COAP_OBS_12":
                    row["status"] = "PASS"

        def missing(traces, obs):
            success(traces, obs)
            obs["rows"] = [r for r in obs["rows"] if
                           not (r["id"] == "TD_COAP_OBS_12" and r["client"] == "coap-rs")]

        self.assertEqual(audit.exit_status(audit.audit(*archive(success))), 0)
        result = audit.audit(*archive(missing))
        self.assertIn("MISSING", [r["status"] for r in result["scheduled"]])
        self.assertEqual(result["rows"][1]["status"], "WIRE_VERIFIED")
        self.assertEqual(audit.exit_status(result), 1)
        with self.assertRaisesRegex(ValueError, "missing hosted OBS"):
            audit.audit(*archive(lambda traces, obs: obs.clear()))

    def test_no_stimulus_no_credit(self):
        for events, dual, pair in ((stock(), False, ("coaptic", "coap-rs")),
                                   (owner(20), False, ("coap-rs", "coaptic")),
                                   (owner(10), True, ("coaptic", "coaptic"))):
            for i in range(len(events)):
                with self.assertRaises(ValueError):
                    audit.replay(capture(events[:i] + events[i+1:], dual), *pair)
        for data in (capture(owner(10)), capture(stock(), times={16: 45}),
                     capture(stock(), times={15: 47, 16: 47}), capture(stock(), times={8: 6})):
            with self.assertRaises(ValueError):
                audit.replay(data, "coaptic", "coap-rs")
        with self.assertRaises(ValueError):
            audit.replay(capture(owner(20), times={8: 23}), "coap-rs", "coaptic")
        raw = capture(owner(10), True)
        with self.assertRaises(ValueError):
            audit.replay(raw[:-1] + bytes([raw[-1] ^ 1]), "coaptic", "coaptic")

    def test_corrupt_option_body_token_or_ack(self):
        for i in range(30):
            events = stock()
            reverse, port, data = events[i]
            events[i] = reverse, port, data[:-1] + bytes([data[-1] ^ 1])
            with self.assertRaises((ValueError, wire.Mismatch), msg=str(i)):
                audit.replay(capture(events), "coaptic", "coap-rs")
        for i, old, new in ((2, b"\x61\x01", b"\x61\x00"), (1, b"\x60", b"\x60\x00"),
                            (7, b"\xc0", b"\x60\x60"), (0, b"\x60", b"\x61\x01")):
            events = owner(20)
            reverse, port, data = events[i]
            events[i] = reverse, port, data.replace(old, new)
            with self.assertRaises((ValueError, wire.Mismatch)):
                audit.replay(capture(events), "coap-rs", "coaptic")

    def test_missing_and_disagreeing_evidence_stays_visible(self):
        def change(traces, obs):
            traces[0] = None
            traces[1] = audit.PCAP
            traces[2] = capture(stock(30, failed=False))
        rows = audit.audit(*archive(change))["rows"]
        self.assertEqual([r["status"] for r in rows[:2]], ["MISSING_CAPTURE", "TRACE_MISMATCH"])
        self.assertEqual((rows[2]["receipt"], rows[2]["status"]), ("FAIL", "WIRE_VERIFIED"))
        self.assertFalse(rows[2]["receipt_agrees"])

    def test_rejects_retimed_history_and_wrong_acquisition(self):
        def copy(traces, obs):
            events = [(rev, port + 1, data) for rev, port, data in stock()]
            traces[3] = capture(events, times={1: 2})
        with self.assertRaisesRegex(ValueError, "reused"):
            audit.audit(*archive(copy))
        def copy_recovery(traces, obs):
            traces[3] = capture(stock(40)[:20] + stock()[20:])
        with self.assertRaisesRegex(ValueError, "reused"):
            audit.audit(*archive(copy_recovery))
        for acquisition in (None, "123.1"):
            with self.assertRaises(ValueError):
                audit.audit(*archive()[:-1], acquisition)
