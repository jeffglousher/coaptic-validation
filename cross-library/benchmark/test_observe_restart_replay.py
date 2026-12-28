"""Synthetic restart histories, independent of the endpoint libraries."""
import io
import json
import unittest
import zipfile

import observe_cancel_replay as cancel
import observe_restart_replay as audit
from test_observe_cancel_replay import capture, owner, stock
from test_plugtest_census import LIBRARY, SUITE, hosted
import wire


def restart(seed, *, rejected=False, failed=False):
    events = owner(seed, failed)
    mid = bytes([seed, 3])
    tag = bytes([seed])
    options = b"\x61\x03" if failed else b"\x61\x03\x60"
    events[6] = True, 31000, wire.response(wire.CON, 69, mid, tag, b"obs-1", options)
    events[7] = False, 31000, wire.header(wire.ACK if rejected else wire.RST, 0, mid)
    return events[:8] if rejected else events


def published(seed=40, failed=True):
    events = restart(seed, failed=failed)
    if failed:
        for i, seq, mid in ((1, 0, 0), (2, 1, 1), (4, 2, 2), (6, 3, 3),
                            (9, 6, 0), (10, 7, 4), (12, 8, 5)):
            r = wire.decode(events[i][2])
            etag = b"\xf4\x0f\x71\xf6" if r.body == b"obs-1" else b"\xf4\x0f\x70\xf6"
            sequence = bytes([33, seq]) if seq else b"\x20"
            options = b"\x44" + etag + sequence + b"\xd1\x09\x05"
            message_id = mid.to_bytes(2, "big") if mid else r.mid
            events[i] = True, 31000, wire.response(r.type, 69, message_id, r.token, r.body, options)
            if mid:
                kind = wire.RST if i == 6 else wire.ACK
                events[i+1] = False, 31000, wire.header(kind, 0, message_id)
    for n, i in enumerate((0, 4, 8, 12, 16, 18, 20, 24, 28), 1):
        mid, tag = bytes([2, n]), bytes([n])
        body = b"obs-0" if n % 2 else b"obs-1"
        request = wire.header(wire.CON, 3, mid, tag) + b"\xb3obs\x10\xff" + body
        events.insert(i, (False, 32000, request))
        events.insert(i + (2 if n in (2, 4, 9) else 1), (True, 32000, wire.header(wire.ACK, 68, mid, tag)))
    return events


def archive(change=None):
    traces = [capture(restart(10), dual=True), capture(restart(20, rejected=True)),
              capture(restart(30, rejected=True)), capture(published()), capture(published(50))]
    obs = hosted(before_blocks=True)["OBS"]
    for row in obs["rows"]:
        if row["id"] in ("TD_COAP_OBS_05", "TD_COAP_OBS_07", "TD_COAP_OBS_08") and row["server"] == "coap-rs":
            row["status"] = "SKIP"
    obs["schema"] = "plugtest-census/10"
    for row in obs["rows"]:
        if row["id"] in ("TD_COAP_OBS_04", "TD_COAP_OBS_11") and row["server"] == "coap-rs":
            row["status"] = "SKIP"
    for row in obs["rows"]:
        if row["id"] == "TD_COAP_OBS_06" and row["client"] != row["server"]:
            row["status"] = "FAIL"
    if change:
        change(traces, obs)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("validation-source.json", json.dumps(dict(
            suite_source=SUITE, suite_dirty=True, library_revision=LIBRARY, source=LIBRARY, dirty=False)))
        if obs:
            z.writestr(audit.census.PREFIX + "OBS.json", json.dumps(obs))
        for (name, *_), raw in zip(audit.CASES, traces, strict=True):
            if raw is not None:
                z.writestr(audit.ROOT + name + ".pcap", raw)
    raw = buf.getvalue()
    return raw, audit.digest(raw), SUITE, LIBRARY, "123.2"


class RestartReplay(unittest.TestCase):
    def test_loss_roster_requires_an_explicit_version(self):
        def loss(_, obs):
            obs["schema"] = "plugtest-census/12"
            for row in obs["rows"]:
                if row["id"] == "TD_COAP_OBS_11" and row["server"] == "coap-rs":
                    row["status"] = "FAIL"

        with self.assertRaises(ValueError):
            audit.audit(*archive(loss))
        with self.assertRaises(ValueError):
            audit.audit(*archive(), receipt_version=12)
        self.assertEqual(audit.audit(*archive(loss), receipt_version=12)["rows"],
                         audit.audit(*archive())["rows"])

    def test_distinguishes_two_failures_from_controls(self):
        data = audit.audit(*archive())
        self.assertEqual(audit.exit_status(data), 1)
        rows = data["rows"]
        self.assertEqual([r["receipt"] for r in rows], [None, "FAIL", None, "FAIL", None])
        self.assertEqual([r["status"] for r in rows], ["WIRE_VERIFIED"] + ["WIRE_FAILURE"] * 4)
        self.assertEqual([r.get("receipt_agrees") for r in rows], [None, True, None, True, None])
        for r in rows[1:3]:
            self.assertEqual((r["old_notification"], r["recovered"]), ("ACK", False))
            self.assertIsNone(r["reset_to_recovery_us"])
        for r in rows[3:]:
            self.assertEqual((r["old_notification"], r["recovered"]), ("RST", True))
            self.assertEqual(r["missing_format"], [1, 2, 4, 6, 9, 10, 12])
            self.assertEqual(r["publisher_puts"], 9)
            self.assertTrue(r["stock_fault_signature"])

    def test_refuses_missing_or_substituted_publisher(self):
        # With every Changed preceding its notification, two internally
        # consistent histories could otherwise name different servers.
        for reader, events, swaps in [(audit, published(), (5, 13, 29)), (cancel, stock(), (5, 23))]:
            for i in swaps:
                events[i], events[i+1] = events[i+1], events[i]
            raw = capture(events)
            reader.replay(raw, "coaptic", "coap-rs")
            for rev in (True, False):
                def ports(server):
                    return (server if rev else 31000).to_bytes(2, "big") + (31000 if rev else server).to_bytes(2, "big")
                raw = raw.replace(ports(5683), ports(5684))
            with self.assertRaisesRegex(ValueError, "share one server"):
                reader.replay(raw, "coaptic", "coap-rs")
        events = published()
        for i in range(len(events)):
            with self.subTest(i=i), self.assertRaises(ValueError):
                audit.replay(capture(events[:i] + events[i+1:]), "coaptic", "coap-rs")
        for i in (0, 15, 16, 17, 20, 21, 31):
            changed = events.copy()
            server, port, p = changed[i]
            changed[i] = server, port, p[:-1] + bytes([p[-1] ^ 1])
            with self.subTest(i=i), self.assertRaises((ValueError, wire.Mismatch)):
                audit.replay(capture(changed), "coaptic", "coap-rs")
        for i in (17, 19, 21):
            with self.assertRaises(ValueError):
                audit.replay(capture(events, times={i+1: i*3}), "coaptic", "coap-rs")

    def test_early_ack_and_truncated_recovery_are_distinct(self):
        for e in (restart(20)[:8], restart(20, rejected=True) + restart(20)[8:]):
            with self.assertRaises(ValueError):
                audit.replay(capture(e), "coap-rs", "coaptic")
        good = published(failed=False)
        facts, _ = audit.replay(capture(good), "coaptic", "coap-rs")
        self.assertEqual(facts["registrations"], ["ACK", "ACK"])
        self.assertFalse(facts["stock_fault_signature"])
        self.assertEqual(facts["missing_format"], [])

    def test_requires_sender_scoped_fresh_mids(self):
        for src, dst, valid in ((0, 8, False), (6, 10, False), (4, 12, False), (6, 8, True)):
            e = restart(10)
            for i in (dst, dst + 1):
                reverse, port, data = e[i]
                e[i] = reverse, port, data[:2] + e[src][2][2:4] + data[4:]
            if valid:
                audit.replay(capture(e, dual=True), "coaptic", "coaptic")
            else:
                with self.assertRaises(ValueError):
                    audit.replay(capture(e, dual=True), "coaptic", "coaptic")

    def test_controls_cannot_replace_scheduled_evidence(self):
        def missing(t, obs):
            t[3] = None
            obs["rows"] = [r for r in obs["rows"] if r["id"] != "TD_COAP_OBS_06"]
        result = audit.audit(*archive(missing))
        self.assertEqual(result["rows"][3]["status"], "MISSING_CAPTURE")
        self.assertEqual([r["status"] for r in result["scheduled"]], ["MISSING"] * 3)
        self.assertFalse(result["rows"][1]["receipt_agrees"])
        with self.assertRaises(ValueError):
            audit.audit(*archive(lambda _, obs: obs.clear()))

    def test_retimed_copy_and_wrong_source_are_refused(self):
        def copy(t, _):
            t[4] = capture(published(), times={31: 99})
        with self.assertRaisesRegex(ValueError, "reused owner history"):
            audit.audit(*archive(copy))
        def recovery(t, _):
            t[4] = capture(published(50)[:22] + published()[22:])
        with self.assertRaisesRegex(ValueError, "reused owner history"):
            audit.audit(*archive(recovery))
        raw, pin, suite, core, run = archive()
        for args in ((raw, pin, suite, core, None), (raw, pin, suite, core, "123.1"),
                     (raw, pin, core, suite, run), (raw, "0" * 64, suite, core, run)):
            with self.assertRaises(ValueError):
                audit.audit(*args)
