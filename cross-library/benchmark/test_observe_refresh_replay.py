"""Adversarial OBS_04 histories, sender clocks and receipt attribution."""
import io
import json
import struct
import unittest
import zipfile

import observe_refresh_replay as audit
from observe_block_replay import PCAP
from test_observe_block_replay import record
from test_plugtest_census import LIBRARY, SUITE, hosted
import wire


def trace(seed, *, client=False, stock=False, failed=False, repeat=False):
    port = 31000 + seed
    token = (port if client else seed).to_bytes(8, "big")
    events = []
    for phase in (0, 1):
        base = bytes([seed, phase])
        events.append((False, port, wire.header(wire.CON, 1, base, token) + b"\x60\x53obs"))
        for i in (0, 1, 2):
            kind = wire.CON if i else wire.NON if failed else wire.ACK
            mid = bytes([seed, i + 2 + (0 if repeat else 2 * phase)]) if i else base
            options = b"\x61" + bytes([i]) if i else b"\x60"
            if not failed:
                options += b"\x60"
            body = b"obs-1" if (i == 1) != (stock and phase == 1) else b"obs-0"
            events.append((True, port, wire.response(kind, 69, mid, token, body, options)))
            if i:
                events.append((False, port, wire.header(wire.ACK, 0, mid)))
    if stock:
        for n, i in enumerate(range(0, 24, 4), 1):
            mid = bytes([seed, n])
            tag = bytes([n])
            body = b"obs-1" if n % 2 == 0 else b"obs-0"
            req = wire.header(wire.CON, 3, mid, tag) + b"\xb3obs\x10\xff" + body
            events.insert(i, (False, 32000, req))
            events.insert(i + (2 if n in (2, 5) else 1), (True, 32000, wire.header(wire.ACK, 68, mid, tag)))
    return events


def capture(events, dual=False, *, gap=162_000_000, skew=None):
    raw = bytearray(PCAP)
    size = len(events) // 2
    for tap in range(2 if dual else 1):
        for i, (reverse, port, data) in enumerate(events):
            # The server boots and acknowledges the seed PUT *before* waiting.
            after = i >= (14 if size == 12 else size)
            us = gap * after + (i - size * after) * 100_000 + 10
            if dual and not tap:
                us += 2 if reverse else -2
            us += (skew or {}).get((tap, i), 0)
            raw.extend(struct.pack("<II", *divmod(us, 1_000_000)))
            raw.extend(record(data, reverse, port)[8:])
    return bytes(raw)


def archive(edit=None):
    obs = hosted(before_blocks=True)["OBS"]
    obs["schema"] = "plugtest-census/14"
    for row in obs["rows"]:
        if row["id"] in ("TD_COAP_OBS_05", "TD_COAP_OBS_07", "TD_COAP_OBS_08") and row["server"] == "coap-rs":
            row["status"] = "SKIP"
    cases = [trace(10), trace(20, client=True), trace(30, stock=True),
             trace(40), trace(50, client=True)]
    if edit:
        edit(cases, obs)
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        z.writestr("validation-source.json", json.dumps(dict(
            suite_source=SUITE, suite_dirty=True, library_revision=LIBRARY, source=LIBRARY, dirty=False)))
        z.writestr(audit.census.PREFIX + "OBS.json", json.dumps(obs))
        for (name, c, s, _), events in zip(audit.CASES, cases, strict=True):
            if events:
                z.writestr(audit.ROOT + name + ".pcap", capture(events, c == s))
    raw = out.getvalue()
    return raw, audit.digest(raw), SUITE, LIBRARY, "123.2"


class RefreshReplay(unittest.TestCase):
    def test_direction_and_independent_control(self):
        result = audit.audit(*archive())
        self.assertEqual(audit.exit_status(result), 0)
        rows = result["rows"]
        self.assertEqual([r["receipt"] for r in rows], ["PASS"] * 3 + [None] * 2)
        self.assertEqual([r["packets"] for r in rows], [24, 12, 24, 24, 12])
        self.assertEqual(rows[2]["publisher_puts"], 6)
        for i, j in ((0, 1), (1, 2), (0, 2)):
            def swap(cases, _):
                cases[i], cases[j] = cases[j], cases[i]
            self.assertEqual(audit.exit_status(audit.audit(*archive(swap))), 1)

    def test_both_phases_are_independent_even_if_receipt_fails(self):
        for start in (0, 6):
            def copy(cases, _):
                cases[3][start:start + 6] = cases[0][start:start + 6]
            with self.assertRaises(audit.ReusedHistory):
                audit.audit(*archive(copy))
        seen = set()
        events = trace(2)
        audit.replay(capture(events, True), "coaptic", "coaptic", seen=seen)
        with self.assertRaises(audit.ReusedHistory):
            audit.replay(capture(events, True, gap=10), "coaptic", "coaptic", seen=seen)

    def test_credits_and_omissions(self):
        def missing(cases, obs):
            cases[0] = []
            obs["rows"] = [row for row in obs["rows"] if row["id"] != "TD_COAP_OBS_04"]
        result = audit.audit(*archive(missing))
        self.assertEqual(result["rows"][0]["status"], "MISSING_CAPTURE")
        self.assertEqual(result["rows"][1]["receipt"], "MISSING")
        self.assertEqual(audit.exit_status(result), 1)

        def rejected(cases, obs):
            for row in obs["rows"]:
                if row["id"] == "TD_COAP_OBS_04":
                    row["status"] = "FAIL"
        result = audit.audit(*archive(rejected))
        self.assertEqual(result["rows"][0]["status"], "WIRE_VERIFIED")
        self.assertEqual(audit.exit_status(result), 1)

    def test_copy_of_a_tap_or_early_refresh_is_insufficient(self):
        for skew in ({(0, 2): -3}, {(1, 0): -3}, {(0, 6): -1_800_000}):
            with self.subTest(skew=skew), self.assertRaises(ValueError):
                audit.replay(capture(trace(1), True, skew=skew), "coaptic", "coaptic")
        with self.assertRaisesRegex(ValueError, "restart PUT"):
            audit.replay(capture(trace(2, stock=True), gap=161_000_000), "coaptic", "coap-rs")

    def test_copied_phase_rejected_before_publisher_grading(self):
        for src, dst in ((0, 0), (6, 12)):
            for first in (5, 6):
                for last in (9, 10):
                    for alias in (False, True):
                        def copied(cases, _):
                            for i, j in enumerate((2, 3, first, 7, last, 11)):
                                cases[2][dst + j] = cases[0][src + i]
                            port = cases[0][src][1] if alias else 32000
                            cases[2][dst] = False, port, b"bad!"
                        with self.subTest(phase=src, order=(first, last), alias=alias):
                            with self.assertRaises(audit.ReusedHistory):
                                audit.audit(*archive(copied))

        for i in (5, 9, 17, 21):
            def repeated(cases, _):
                cases[2][i + 1] = cases[2][i]
            with self.subTest(duplicate=i):
                self.assertEqual(audit.audit(*archive(repeated))["rows"][2]["status"], "TRACE_MISMATCH")

    def test_copied_server_half_survives_client_corruption(self):
        seen = set()
        raw = capture(trace(1), True)
        audit.replay(raw, "coaptic", "coaptic", seen=seen)
        other = capture(trace(2), True)
        boundary = len(capture(trace(2)))
        with self.assertRaises(audit.ReusedHistory):
            audit.replay(other[:boundary] + raw[boundary:], "coaptic", "coaptic", seen=seen)

    def test_dual_timestamp_tie_is_inconclusive_unless_wire_failed(self):
        for failed in (False, True):
            raw = capture(trace(1, failed=failed), True, skew={(0, 2): -2})
            result = audit.replay(raw, "coaptic", "coaptic")
            self.assertTrue(result["timing_limits"])
            self.assertEqual(result["status"], "WIRE_FAILURE" if failed else "UNRESOLVED_TIMING")
            self.assertEqual(len(result["missing_format"]), 6 if failed else 0)

    def test_within_phase_reuse_fails_even_after_long_gap(self):
        events = trace(20, client=True)
        for i in (10, 11):
            reverse, port, data = events[i]
            events[i] = reverse, port, data[:2] + events[8][2][2:4] + data[4:]
        raw = capture(events, skew={(0, i): audit.EXCHANGE_US for i in (10, 11)})
        result = audit.replay(raw, "coap-rs", "coaptic")
        self.assertEqual(result["repeated_within_phase"], [6])
        self.assertEqual(result["status"], "WIRE_FAILURE")

    def test_sender_not_receiver_reuse_and_resolution(self):
        for delta, status in ((-1, "WIRE_FAILURE"), (0, "UNRESOLVED_TIMING"), (1, "WIRE_VERIFIED")):
            raw = capture(trace(3, repeat=True), True, gap=audit.EXCHANGE_US + delta, skew={(0, 2): 20})
            result = audit.replay(raw, "coaptic", "coaptic")
            self.assertEqual(result["status"], status)
            self.assertEqual(len(result["repeated_server_mids"]), 2)

    def test_metadata_failure_remains_when_time_is_ambiguous(self):
        def failed(cases, _):
            cases[2] = trace(30, stock=True, failed=True, repeat=True)
        result = audit.audit(*archive(failed))
        row = result["rows"][2]
        self.assertTrue(row["pass_contradicted"])
        self.assertEqual(len(row["missing_format"]), 6)
        self.assertTrue(all(pair["early"] for pair in row["repeated_server_mids"]))
        self.assertEqual(row["registrations"], ["NON"] * 2)
        self.assertEqual(audit.exit_status(result), 1)
        raw = capture(trace(2, stock=True, failed=True, repeat=True), gap=audit.EXCHANGE_US)
        result = audit.replay(raw, "coaptic", "coap-rs")
        self.assertTrue(result["timing_limits"])
        self.assertEqual(result["status"], "WIRE_FAILURE")

    def test_no_wrong_token_ack_body_seed_or_publisher(self):
        for i in range(24):
            events = trace(4, stock=True)
            reverse, port, data = events[i]
            events[i] = reverse, port, data[:-1] + bytes([data[-1] ^ 1])
            with self.subTest(i=i), self.assertRaises((ValueError, wire.Mismatch)):
                audit.replay(capture(events), "coaptic", "coap-rs")
        for events in (trace(4)[:-1], trace(4) + trace(4)[:1]):
            with self.assertRaises(ValueError):
                audit.replay(capture(events), "coap-rs", "coaptic")
