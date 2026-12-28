"""Synthetic evidence for OBS_05. This never supplies endpoint credit."""
import io
import json
import struct
import unittest
import zipfile

import observe_off_replay as off
from test_observe_block_replay import record
from test_plugtest_census import LIBRARY, SUITE, hosted
from observe_block_replay import PCAP
import wire


def scenario(seed=1, *, stock=False, client=False, continued=(), fast=False):
    events = []
    old, new, pub = 21000 + seed, 31000 + seed, 41000 + seed
    tag = (old if client else seed).to_bytes(8, "big")
    fresh = (new if client else 500 + seed).to_bytes(8, "big")
    ids = iter(i.to_bytes(2, "big") for i in range(seed * 100, seed * 100 + 80))

    def emit(t, port, data, reverse=False):
        events.append((t, port, data, reverse))

    def publish(t, step):
        if stock:
            mid, tk = next(ids), bytes([step])
            body = b"obs-0" if step % 2 else b"obs-1"
            emit(t, pub, wire.header(wire.CON, 3, mid, tk) + b"\xb3obs\x10\xff" + body)
            emit(t + 1, pub, wire.header(wire.ACK, 68, mid, tk), True)

    def note(t, port, token, seq, ack=True):
        mid = next(ids)
        body = b"obs-1" if seq % 2 else b"obs-0"
        opts = b"\x61" + bytes([seq]) + b"\x60"
        emit(t, port, wire.response(wire.CON, 69, mid, token, body, opts), True)
        if ack:
            emit(t + 1, port, wire.header(wire.ACK, 0, mid))

    def register(t, port, token):
        mid = next(ids)
        emit(t, port, wire.header(wire.CON, 1, mid, token) + b"\x60\x53obs")
        emit(t + 1, port, wire.response(wire.ACK, 69, mid, token, b"obs-0", b"\x60\x60"), True)

    publish(0, 1)
    register(100, old, tag)
    for i in (1, 2):
        publish(1000 * i, i + 1)
        note(1000 * i + 100, old, tag, i)
    last = 3000
    for i in range(5):
        publish(last + 100, i + 4)
        last += 200 if i == 0 or fast else 2_500_000 << (i - 1)
        note(last, old, tag, 3 + i, False)
    for step in range(9, 14):
        start = 97_000_000 + (step - 9) * 1_100_000
        if step == 12:
            register(start - 1000, new, fresh)
        publish(start, step)
        if step in continued:
            note(start + 100, old, tag, step - 1, False)
        if step >= 12:
            note(start + 200, new, fresh, step - 11)
    return events


def capture(events):
    data = bytearray(PCAP)
    for us, port, packet, reverse in events:
        data.extend(struct.pack("<II", *divmod(us, 1_000_000)))
        data.extend(record(packet, reverse, port)[8:])
    return bytes(data)


def archive(change=None):
    group = hosted(before_blocks=True)["OBS"]
    traces = {name: scenario(i, stock=s == "coap-rs", client=c == "coap-rs")
              for i, (name, c, s, _) in enumerate(off.CASES, 1)}
    if change:
        change(group, traces)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("validation-source.json", json.dumps(dict(
            suite_source=SUITE, suite_dirty=True, library_revision=LIBRARY, source=LIBRARY, dirty=False)))
        z.writestr(off.census.PREFIX + "OBS.json", json.dumps(group))
        for name, events in traces.items():
            z.writestr(off.ROOT + name + ".pcap", capture(events))
    raw = buf.getvalue()
    return raw, off.digest(raw), SUITE, LIBRARY, "123.2"


def shift(events, i, t):
    events[i] = (t, *events[i][1:])


def check(events, stock=False):
    return off.replay(capture(events), "coaptic", "coap-rs" if stock else "coaptic")


class Off(unittest.TestCase):
    def test_both_clients_and_both_servers(self):
        result = off.audit(*archive())
        self.assertEqual(off.exit_status(result), 0)
        self.assertEqual([r["packets"] for r in result["rows"]], [17, 17, 43, 17, 17])
        for i in (5, 9, 13, 36, 40):
            events = scenario(stock=True)
            # Notification can precede the PUT ACK except during delayed retries.
            a, b = events[i:i + 2]
            events[i:i + 2] = [(a[0], *b[1:]), (b[0], *a[1:])]
            self.assertEqual(check(events, True)["status"], "WIRE_VERIFIED")

    def test_early_sends_and_old_route_during_fresh_recovery(self):
        def continued(_, traces):
            traces["obs-05-coap-rs-server"] = scenario(3, stock=True, fast=True, continued=range(9, 14))
        result = off.audit(*archive(continued))
        self.assertEqual(off.exit_status(result), 1)
        row = result["rows"][2]
        self.assertTrue(row["pass_contradicted"])
        self.assertEqual(row["continued_on"], [9, 10, 11, 12, 13])
        self.assertEqual(row["suspended_intervals_us"], [200] * 4)
        for step in range(9, 14):
            row = check(scenario(stock=True, continued=(step,)), True)
            self.assertEqual(row["status"], "WIRE_FAILURE")
            self.assertEqual(row["continued_on"], [step])

    def test_final_timeout_cannot_include_probe_time(self):
        for delta, expected in [(-17, None), (-1, "UNRESOLVED_TIMING"), (0, "UNRESOLVED_TIMING"),
                                (1, "UNRESOLVED_TIMING"), (16, "UNRESOLVED_TIMING"), (17, "WIRE_VERIFIED")]:
            events = scenario()
            shift(events, 11, events[10][0] + 42_500_000 + delta)
            if expected is None:
                with self.assertRaises(ValueError):
                    check(events)
            else:
                self.assertEqual(check(events)["status"], expected)
        events = scenario()
        shift(events, 9, events[9][0] + 500_000)
        self.assertEqual(check(events)["status"], "WIRE_FAILURE")

    def test_publisher_and_probe_clocks(self):
        for i, j, gap in [(16, 14, 1_000_001), (27, 14, 95_999_999),
                          (29, 28, 999_999), (31, 30, 999_999), (33, 32, 999_999)]:
            events = scenario(stock=True)
            shift(events, i, events[j][0] + gap)
            with self.subTest(index=i), self.assertRaises(ValueError):
                check(events, True)
        events = scenario(stock=True)
        shift(events, 16, events[14][0] + 1_000_000)
        self.assertEqual(check(events, True)["status"], "UNRESOLVED_TIMING")

    def test_every_frame_is_required(self):
        events = scenario(stock=True)
        for i in range(len(events)):
            with self.subTest(i=i), self.assertRaises(ValueError):
                check(events[:i] + events[i + 1:], True)
        for i in range(17):
            data = scenario()
            t, port, packet, reverse = data[i]
            data[i] = (t, port, packet, not reverse)
            with self.subTest(route=i), self.assertRaises(ValueError):
                check(data)

    def test_token_mid_content_and_ack(self):
        for i, j in ((7, 2), (8, 4), (9, 13), (10, -1), (5, 3)):
            data = scenario()
            t, port, packet, reverse = data[i]
            wrong = bytearray(packet)
            if j == 2:
                wrong[2:4] = data[6][2][2:4]
            else:
                wrong[j] ^= 1
            data[i] = (t, port, wrong, reverse)
            with self.subTest(frame=i), self.assertRaises((ValueError, wire.Mismatch)):
                check(data)
        data = scenario()
        t, port, packet, reverse = data[1]
        data[1] = (t, port, packet.replace(b"\x60\x60\xff", b"\x60\xff"), reverse)
        self.assertEqual(check(data)["status"], "WIRE_FAILURE")

    def test_no_credit_from_focused_or_wrong_roster(self):
        name = off.CASES[0][0]
        result = off.audit(*archive(lambda _, t: t.pop(name)))
        self.assertEqual(result["rows"][0]["status"], "MISSING_CAPTURE")
        self.assertEqual(off.exit_status(result), 1)
        raw, pin, suite, library, run = archive()
        with self.assertRaises(ValueError):
            off.audit(raw, pin, suite, library, "123.3")
        with self.assertRaises(ValueError):
            off.audit(*archive(lambda g, _: g.update(schema="plugtest-census/16")))
        def fail(group, _):
            for row in group["rows"]:
                if row["id"] == off.TD:
                    row["status"] = "FAIL"
        self.assertEqual(off.exit_status(off.audit(*archive(fail))), 1)

    def test_same_server_and_per_endpoint_message_ids(self):
        events = scenario(stock=True)
        # Shift every observer packet to an unrelated loopback server.
        data = bytearray(capture(events))
        offset = len(PCAP)
        for _, port, packet, reverse in events:
            if port != 41001:
                struct.pack_into("!H", data, offset + 36 + (0 if reverse else 2), 5684)
            offset += 44 + len(packet)
        with self.assertRaisesRegex(ValueError, "another server"):
            off.replay(bytes(data), "coaptic", "coap-rs")
        data = scenario()
        for i in (13, 14):
            t, port, packet, reverse = data[i]
            data[i] = t, port, packet[:2] + data[2][2][2:4] + packet[4:], reverse
        self.assertEqual(check(data)["status"], "WIRE_VERIFIED")

    def test_scaled_interval_boundary(self):
        for diff, expected in [(3, "WIRE_VERIFIED"), (1, "UNRESOLVED_TIMING"),
                               (-2, "UNRESOLVED_TIMING"), (-3, "WIRE_FAILURE")]:
            data = scenario()
            for i in range(8, 11):
                shift(data, i, data[i][0] + 150_000 - diff)
            self.assertEqual(check(data)["status"], expected)

    def test_damaged_publisher_cannot_mask_a_copied_phase(self):
        for source, target, corrupt, duplicate in (
            (range(6), (2, 3, 6, 7, 10, 11), 5, 3),
            (range(6, 11), (14, 17, 20, 23, 26), 16, 20),
            (range(11, 17), (33, 34, 37, 38, 41, 42), 36, 34),
        ):
            def copy(_, t):
                src = t[off.CASES[0][0]]
                dst = t[off.CASES[2][0]]
                for i, j in zip(source, target, strict=True):
                    dst[j] = src[i]
                dst[corrupt] = dst[duplicate]
            with self.subTest(index=corrupt), self.assertRaises(off.ReusedHistory):
                off.audit(*archive(copy))

    def test_old_traffic_after_ack_cannot_hide_copied_recovery(self):
        for late, after in (((12,), (12,)), ((13,), (13,)), ((12, 13), (12, 13)),
                            ((12, 13), (12,)), ((12, 13), (13,))):
            def copy(_, traces):
                src = traces[off.CASES[0][0]]
                dst = scenario(3, stock=True, continued=late)
                traces[off.CASES[2][0]] = dst
                for step in after:
                    index = 37 if step == 12 else len(dst) - 3
                    dst.insert(index + 2, dst.pop(index))
                first = 37 + int(12 in late and 12 not in after)
                last = 41 + int(12 in late) + int(13 in late and 13 not in after)
                for i, j in enumerate((33, 34, first, first + 1, last, last + 1), 11):
                    dst[j] = src[i]
                dst[36] = dst[34]
            with self.subTest(late=late, after=after), self.assertRaises(off.ReusedHistory):
                off.audit(*archive(copy))

    def test_suspended_history_independent_of_get_and_recovery(self):
        def duplicate(_, t):
            src = t[off.CASES[0][0]]
            dst = t[off.CASES[3][0]]
            dst[6:11] = src[6:11]
        with self.assertRaises(off.ReusedHistory):
            off.audit(*archive(duplicate))

    def test_damaged_copy_in_either_phase_rejected(self):
        for start in (0, 11):
            def copy(_, t):
                source = t[off.CASES[0][0]]
                dest = t[off.CASES[3][0]]
                for i in range(start, start + 6):
                    dest[i] = (dest[i][0] + 1, dest[i][1], source[i][2], dest[i][3])
                dest.pop(7)
            with self.assertRaises(off.ReusedHistory):
                off.audit(*archive(copy))
