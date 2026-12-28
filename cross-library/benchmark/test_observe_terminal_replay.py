"""Synthetic controls for the terminal Observe reader. No endpoint is simulated in the census."""
import io
import json
import struct
import unittest
import zipfile

import observe_terminal_replay as replay
from observe_block_replay import PCAP
from test_observe_block_replay import record
from test_plugtest_census import LIBRARY, SUITE, hosted
import wire


def scenario(seed, deleted, *, stock=False, client=False, bad=False, continued=()):
    port = 30000 + seed
    ids = iter(bytes([seed, i]) for i in range(1, 64))
    first = (port if client else seed).to_bytes(8, "big")
    new = (2 if client else seed + 100).to_bytes(8, "big")
    events = []

    def add(data, *, inbound=False, publisher=False):
        events.append((inbound, 33000 if publisher else port, data))

    def publish(step):
        if not stock:
            return
        mid, tag = next(ids), bytes([step])
        if step == 4 and deleted:
            query = wire.header(wire.CON, 4, mid, tag) + b"\xb3obs"
            code = 66
        else:
            fmt = b"\x11\x2a" if step == 4 else b"\x10"
            body = b"obs-1" if step % 2 == 0 else b"obs-0"
            query = wire.header(wire.CON, 3, mid, tag) + b"\xb3obs" + fmt + b"\xff" + body
            code = 68
        add(query, publisher=True)
        add(wire.header(wire.ACK, code, mid, tag), inbound=True, publisher=True)

    def change(tag, seq, value):
        mid = next(ids)
        options = b"\x61" + bytes([seq]) + (b"" if bad else b"\x60")
        add(wire.response(wire.CON, 69, mid, tag, value, options), inbound=True)
        add(wire.header(wire.ACK, 0, mid))

    def phase(tag, base):
        mid = next(ids)
        add(wire.header(wire.CON, 1, mid, tag) + b"\x60\x53obs")
        opts = b"\x60" if bad else b"\x60\x60"
        add(wire.response(wire.NON if bad else wire.ACK, 69, mid, tag, b"obs-0", opts), inbound=True)
        for i in (1, 2):
            publish(base + i)
            change(tag, i, b"obs-1" if i == 1 else b"obs-0")

    publish(1)
    phase(first, 1)
    publish(4)
    if not bad:
        mid = next(ids)
        add(wire.header(wire.CON, 132 if deleted else 134, mid, first), inbound=True)
        add(wire.header(wire.ACK, 0, mid))
    elif not deleted:
        change(first, 3, b"obs-1")
    mid = next(ids)
    tag = (1 if client else seed + 200).to_bytes(8, "big")
    add(wire.header(wire.CON, 1, mid, tag) + b"\xb3obs")
    reply = (wire.header(wire.ACK, 132, mid, tag) if deleted else
             wire.response(wire.ACK, 69, mid, tag, b"obs-1", b"\xc1\x2a\x21\x05"))
    add(reply, inbound=True)
    for step in (5, 6, 7):
        publish(step)
        if step in continued:
            change(first, step, b"obs-0" if step % 2 else b"obs-1")
    phase(new, 7)
    return events


def capture(events, dual=False, *, shifts=None):
    out = bytearray(PCAP)
    for tap in range(2 if dual else 1):
        for i, (inbound, port, data) in enumerate(events):
            us = i * 1_100_000 + 20 + (shifts or {}).get((tap, i), 0)
            if dual and not tap:
                us += 2 if inbound else -2
            if len(events) == 16 and i >= 10:
                us += 2_000_000
            out.extend(struct.pack("<II", *divmod(us, 1_000_000)))
            out.extend(record(data, inbound, port)[8:])
    return bytes(out)


def archive(change=None):
    group = hosted(before_blocks=True)["OBS"]
    group["schema"] = "plugtest-census/16"
    for row in group["rows"]:
        if row["id"] == "TD_COAP_OBS_05" and row["server"] == "coap-rs":
            row["status"] = "SKIP"
    files = {}
    for seed, (name, td, c, s, _) in enumerate(replay.CASES, 11):
        events = scenario(seed, td.endswith("07"), client=c == "coap-rs", stock=s == "coap-rs")
        files[name] = capture(events, c == s)
    if change:
        change(group, files)
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        z.writestr("validation-source.json", json.dumps(dict(
            suite_source=SUITE, suite_dirty=True, library_revision=LIBRARY, source=LIBRARY, dirty=False)))
        z.writestr(replay.census.PREFIX + "OBS.json", json.dumps(group))
        for name, data in files.items():
            z.writestr(replay.ROOT + name + ".pcap", data)
    raw = out.getvalue()
    return raw, replay.digest(raw), SUITE, LIBRARY, "123.2"


def stock(events, deleted=True, **kwargs):
    return replay.replay(capture(events, **kwargs), "TD_COAP_OBS_07" if deleted else "TD_COAP_OBS_08",
                         "coaptic", "coap-rs")


class Terminal(unittest.TestCase):
    def test_distinct_focused_and_scheduled_routes(self):
        report = replay.audit(*archive())
        self.assertEqual(replay.exit_status(report), 0)
        self.assertEqual([r["trial"] for r in report["rows"]].count("census"), 6)
        self.assertEqual(len(report["rows"]), 10)
        for r in report["rows"]:
            self.assertEqual(r["terminal"], "4.04" if r["id"].endswith("07") else "4.06")

    def test_missing_or_wrong_terminal_and_continued_updates(self):
        for deleted in (False, True):
            for later in ((), (5,), (6, 7), (5, 6, 7)):
                events = scenario(34, deleted, stock=True, bad=True, continued=later)
                result = stock(events, deleted)
                self.assertEqual(result["status"], "WIRE_FAILURE")
                self.assertEqual(result["terminal"], "absent" if deleted else "2.05")
                self.assertEqual(result["continued_on"], list(later))
                self.assertEqual(result["registrations"], ["NON", "NON"])
        result = stock(scenario(34, True, stock=True, continued=(6,)))
        self.assertEqual(result["issues"], ["old observer notified on PUT 6"])

    def test_missing_or_reordered_frames_and_wrong_mutation(self):
        for deleted in (True, False):
            trace = scenario(7, deleted, stock=True)
            for i in range(len(trace)):
                with self.assertRaises(ValueError):
                    stock(trace[:i] + trace[i + 1:], deleted)
                altered = trace.copy()
                direction, port, packet = altered[i]
                altered[i] = (direction, port + 1, packet)
                with self.assertRaises(ValueError):
                    stock(altered, deleted)
            with self.assertRaises(ValueError):
                stock(trace, not deleted)
            for i in (4, 8, 12, 26, 30):
                trace[i + 1], trace[i + 2] = trace[i + 2], trace[i + 1]
            self.assertEqual(stock(trace, deleted)["status"], "WIRE_VERIFIED")
            trace[4], trace[8] = trace[8], trace[4]
            with self.assertRaises(ValueError):
                stock(trace, deleted)

    def test_readback_freshness_and_unrelated_fields(self):
        for age, valid in ((b"", True), (b"\x20", True), (b"\x24\x01\x02\x03\x04", True),
                           (b"\x20\x00", False), (b"\x25abcde", False), (b"\x30", False)):
            trace = scenario(19, False, stock=True)
            rev, port, data = trace[17]
            trace[17] = (rev, port, data.replace(b"\x2a\x21\x05\xff", b"\x2a" + age + b"\xff"))
            if valid:
                self.assertEqual(stock(trace, False)["status"], "WIRE_VERIFIED")
            else:
                with self.assertRaises((wire.Mismatch, ValueError)):
                    stock(trace, False)

    def test_all_quiet_intervals_and_tap_clocks(self):
        events = scenario(9, True, stock=True)
        for i in (19, 21, 23):
            with self.assertRaises(ValueError):
                stock(events, shifts={(0, i): 100_001})
            self.assertEqual(stock(events, shifts={(0, i): 100_000})["status"], "UNRESOLVED_TIMING")
        own = scenario(9, True)
        with self.assertRaisesRegex(ValueError, "client post-change interval"):
            replay.replay(capture(own, True, shifts={(0, 9): 1_000_000}), "TD_COAP_OBS_07", "coaptic", "coaptic")
        tied = capture(own, True, shifts={(0, 9): 99_996})
        result = replay.replay(tied, "TD_COAP_OBS_07", "coaptic", "coaptic")
        self.assertEqual(result["status"], "UNRESOLVED_TIMING")
        self.assertEqual(result["timing_limits"], ["client post-change interval"])
        with self.assertRaises(ValueError):
            replay.replay(capture(own, True, shifts={(0, 7): 3}), "TD_COAP_OBS_07", "coaptic", "coaptic")
        with self.assertRaises(ValueError):
            replay.replay(capture(own, True, shifts={(1, 9): 100_001, (0, 9): 100_001}),
                          "TD_COAP_OBS_07", "coaptic", "coaptic")

    def test_delivery_and_wire_results_do_not_override_one_another(self):
        def edit(group, files):
            for row in group["rows"]:
                if row["id"] == "TD_COAP_OBS_07":
                    row["status"] = "FAIL"
            files["obs-08-coap-rs-server"] = capture(scenario(30, False, stock=True, bad=True))

        result = replay.audit(*archive(edit))
        rows = result["rows"]
        self.assertEqual((rows[0]["status"], rows[0]["receipt"]), ("WIRE_VERIFIED", "FAIL"))
        self.assertTrue(rows[7]["pass_contradicted"])
        self.assertEqual(replay.exit_status(result), 1)

    def test_missing_capture_or_group_row_and_wrong_attempt(self):
        def edit(group, files):
            group["rows"] = [r for r in group["rows"] if r["id"] != "TD_COAP_OBS_08"]
            del files["obs-07-coaptic-scheduled"]

        args = archive(edit)
        with self.assertRaises(ValueError):
            replay.audit(*args[:-1], "123.1")
        result = replay.audit(*args)
        self.assertEqual(result["rows"][0]["status"], "MISSING_CAPTURE")
        self.assertEqual(result["rows"][5]["receipt"], "MISSING")
        self.assertEqual(replay.exit_status(result), 1)

    def test_wrong_stock_client_tokens(self):
        for i in (1, 2):
            old = i.to_bytes(8, "big")
            events = scenario(8, True, client=True)
            changed = [(rev, port, data[:4] + (55).to_bytes(8, "big") + data[12:]
                        if data[4:12] == old else data) for rev, port, data in events]
            with self.assertRaisesRegex(ValueError, "token series"):
                replay.replay(capture(changed), "TD_COAP_OBS_07", "coap-rs", "coaptic")

    def test_damaged_tap_or_publisher_cannot_hide_copied_phases(self):
        def tap(_, files):
            target = "obs-07-coaptic-scheduled"
            other = files["TD_COAP_OBS_07-coaptic"]
            half = (len(other) + len(PCAP)) // 2
            files[target] = files[target][:half] + other[half:]

        def publisher(_, files):
            original = scenario(42, True, stock=True)
            damaged = original.copy()
            damaged[0] = damaged[4]
            files["obs-07-coap-rs-server"] = capture(damaged)
            # Copy only the final phase into an otherwise different trial.
            files["obs-08-coap-rs-server"] = capture(scenario(41, False, stock=True)[:-10] + original[-10:])

        for change in (tap, publisher):
            with self.assertRaises(replay.ReusedHistory):
                replay.audit(*archive(change))

    def test_copied_phase_and_reused_sender_mid(self):
        def edit(group, files):
            files["obs-07-coaptic-scheduled"] = files["TD_COAP_OBS_07-coaptic"]

        with self.assertRaises(replay.ReusedHistory):
            replay.audit(*archive(edit))
        trace = scenario(8, True, stock=True)
        for i in (28, 29):
            rev, port, data = trace[i]
            trace[i] = (rev, port, data[:2] + trace[6][2][2:4] + data[4:])
        self.assertEqual(stock(trace)["status"], "WIRE_FAILURE")
