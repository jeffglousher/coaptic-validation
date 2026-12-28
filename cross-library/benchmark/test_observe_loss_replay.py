"""Synthetic histories for both OBS_11 loss directions and competing PUTs."""
import io
import json
import struct
import unittest
import zipfile

import observe_loss_replay as audit
from observe_block_replay import PCAP
from test_observe_block_replay import record
from test_plugtest_census import LIBRARY, SUITE, hosted
import wire


def trace(seed, *, stock=False, failed=False):
    tag = (31000 if seed in (20, 30) else seed).to_bytes(8, "big")
    mid = bytes([seed, 0])
    frames = [(False, 31000, wire.header(wire.CON, 1, mid, tag) + b"\x60\x53obs")]
    for n in range(7):
        msg = bytes([seed, n])
        options = (b"\x61" + bytes([n]) if n else b"\x60") + (b"" if failed else b"\x60")
        body = b"obs-1" if n % 2 else b"obs-0"
        kind = wire.CON if n else wire.NON if failed else wire.ACK
        note = (True, 31000, wire.response(kind, 69, msg, tag, body, options))
        ack = (False, 31000, wire.header(wire.ACK, 0, msg))
        frames.append(note)
        if not failed and n in (3, 4):
            if n == 4:
                frames.append(ack)
            frames.append(note)
        if n and (not failed or n != 3):
            frames.append(ack)
    if failed:
        frames[10], frames[11] = frames[11], frames[10]
    if stock:
        puts = (0, 4, 8, 12, 15, 19, 22) if failed else (0, 4, 8, 12, 17, 23, 26)
        for n, i in enumerate(puts, 1):
            mid = bytes([2, n])
            token = bytes([n])
            body = b"obs-1" if n % 2 == 0 else b"obs-0"
            data = wire.header(wire.CON, 3, mid, token) + b"\xb3obs\x10\xff" + body
            frames.insert(i, (False, 32000, data))
            frames.insert(i + (2 if n in (2, 4) else 1),
                          (True, 32000, wire.header(wire.ACK, 68, mid, token)))
    return frames


def capture(events, *, shift=None):
    result = bytearray(PCAP)
    time = 0
    for i, (reverse, port, payload) in enumerate(events):
        time += (shift or {}).get(i, 5100000 if len(events) == 27 and i in (15, 19) else 100000)
        result.extend(struct.pack("<II", *divmod(time, 1000000)))
        result.extend(record(payload, reverse, port)[8:])
    return bytes(result)


def archive(edit=None, shifts=None):
    obs = hosted(before_blocks=True)["OBS"]
    for row in obs["rows"]:
        if row["id"] in ("TD_COAP_OBS_05", "TD_COAP_OBS_07", "TD_COAP_OBS_08") and row["server"] == "coap-rs":
            row["status"] = "SKIP"
    obs["schema"] = "plugtest-census/12"
    for row in obs["rows"]:
        if row["id"] == "TD_COAP_OBS_04" and row["server"] == "coap-rs":
            row["status"] = "SKIP"
        if row["id"] == "TD_COAP_OBS_11" and row["client"] != row["server"]:
            row["status"] = "FAIL"
    cases = [trace(10), trace(20), trace(30), trace(40, stock=True, failed=True),
             trace(50, stock=True, failed=True)]
    if edit:
        edit(cases, obs)
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        z.writestr("validation-source.json", json.dumps(dict(
            suite_source=SUITE, suite_dirty=True, library_revision=LIBRARY, source=LIBRARY, dirty=False)))
        z.writestr(audit.census.PREFIX + "OBS.json", json.dumps(obs))
        for (name, *_), events in zip(audit.CASES, cases, strict=True):
            if events:
                z.writestr(audit.ROOT + name + ".pcap", capture(events, shift=(shifts or {}).get(name)))
    raw = out.getvalue()
    return raw, audit.digest(raw), SUITE, LIBRARY, "123.2"


class LossReplay(unittest.TestCase):
    def test_application_failure_survives_wire_success(self):
        result = audit.audit(*archive())
        self.assertEqual(audit.exit_status(result), 1)
        self.assertEqual([r["receipt"] for r in result["rows"]], [None, "FAIL", None, "FAIL", None])
        self.assertEqual([r["status"] for r in result["rows"]], ["WIRE_VERIFIED"] * 3 + ["WIRE_FAILURE"] * 2)
        for r in result["rows"][3:]:
            self.assertTrue(r["overlapping_notifications"])
            self.assertEqual(r["publisher_puts"], 7)
            self.assertEqual(r["registration"], "NON")
            self.assertEqual(len(r["missing_format"]), 7)

    def test_copied_exchange_or_partial_history(self):
        for start, end in ((0, 17), (0, 6), (6, 9), (9, 13), (13, 17)):
            def copy(cases, obs):
                # Hold the port-derived token constant across two acquisitions.
                cases[2][start:end] = cases[1][start:end]
            with self.assertRaises(ValueError):
                audit.audit(*archive(copy))

        shifts = {"obs-11-coap-rs": {7: 5000000}, "obs-11-coap-rs-server": {19: 5000000}}
        result = audit.audit(*archive(shifts=shifts))
        self.assertEqual(result["rows"][1]["status"], "UNRESOLVED_TIMING")
        self.assertEqual(result["rows"][3]["status"], "WIRE_FAILURE")
        self.assertTrue(result["rows"][3]["timing_limits"])
        for delay in (5000000, 5000001):
            shifts["obs-11-coap-rs"][7] = delay
            with self.assertRaises(audit.ReusedHistory):
                audit.audit(*archive(lambda cases, obs: cases.__setitem__(2, cases[1]), shifts))

    def test_role_swaps_are_not_wire_success(self):
        def swap(cases, obs):
            cases[0], cases[1] = cases[1], cases[0]
        reports = audit.audit(*archive(swap))["rows"]
        self.assertEqual([r["status"] for r in reports[:2]], ["TRACE_MISMATCH"] * 2)

    def test_missing_and_contradicted_capture(self):
        def missing(cases, obs):
            cases[1] = None
            for row in obs["rows"]:
                if row["id"] == "TD_COAP_OBS_11":
                    row["status"] = "PASS"
        r = audit.audit(*archive(missing))
        self.assertEqual(r["rows"][1]["status"], "MISSING_CAPTURE")
        self.assertTrue(r["rows"][3]["pass_contradicted"])
        self.assertEqual(audit.exit_status(r), 1)

    def test_complete_traces_and_individual_omissions(self):
        for stock, failed in ((False, False), (True, False), (True, True)):
            server = "coap-rs" if stock else "coaptic"
            t = trace(5, stock=stock, failed=failed)
            facts, _ = audit.replay(capture(t), "coaptic", server)
            self.assertEqual(facts["overlapping_notifications"], failed)
            for i in range(len(t)):
                with self.assertRaises(ValueError):
                    audit.replay(capture(t[:i] + t[i+1:]), "coaptic", server)
                moved = t.copy()
                rev, _, data = moved[i]
                moved[i] = (rev, 33000, data)
                with self.assertRaises(ValueError):
                    audit.replay(capture(moved), "coaptic", server)

    def test_retry_deadlines_and_interlocking_updates(self):
        t = trace(2, stock=True)
        facts, _ = audit.replay(capture(t, shift={15: 4899999, 21: 4899999}), "coaptic", "coap-rs")
        self.assertEqual(facts["retry_us"], [4999999, 4999999])
        for shift in ({15: 4900000}, {21: 4900000}, {26: 90000}, {28: 1800000}):
            result, _ = audit.replay(capture(t, shift=shift), "coaptic", "coap-rs")
            self.assertTrue(result["timing_limits"])
        for shift in ({15: 4900001}, {21: 4900001}, {26: 89999}, {28: 1800001}):
            with self.assertRaises(ValueError):
                audit.replay(capture(t, shift=shift), "coaptic", "coap-rs")
        t = trace(2, stock=True, failed=True)
        for shift in ({15: 4900000}, {19: 5000000}, {22: 90000}):
            result, _ = audit.replay(capture(t, shift=shift), "coaptic", "coap-rs")
            self.assertTrue(result["timing_limits"])

    def test_query_changed_datagram_or_ack(self):
        t = trace(2, stock=True)
        for i in range(len(t)):
            bad = t.copy()
            reverse, port, data = t[i]
            bad[i] = reverse, port, data[:-1] + bytes([data[-1] ^ 1])
            with self.assertRaises((ValueError, wire.Mismatch)):
                audit.replay(capture(bad), "coaptic", "coap-rs")
        for i in (0, 2, 4, 8, 12, 17, 23, 26):
            bad = t.copy()
            reverse, port, data = t[i]
            bad[i] = reverse, port, (data + b"\x41x" if i == 2 else data[:-6] + b"\x31x" + data[-6:])
            with self.assertRaises((ValueError, wire.Mismatch)):
                audit.replay(capture(bad), "coaptic", "coap-rs")

    def test_wrong_group_identity_or_roster(self):
        args = archive()
        for values in ((*args[:-1], "123.3"), (*args[:-1], None),
                       archive(lambda _, obs: obs.update(schema="plugtest-census/10"))):
            with self.assertRaises(ValueError):
                audit.audit(*values)
