"""Independent packet fixtures for the current Q-Block process profile."""
from copy import deepcopy
import socket
import unittest
from unittest.mock import patch

import qualify
import qblock_verified as q
import run


def get(num, width, mid, token, non=True):
    value = (num * 16 + width + (0 if num == 1 else 8)).to_bytes(1, "big")
    return run.coap_message(1, mid, token, [(11, b"large"), (31, value)], non=non)


def block(num, width, token, *, mid=None, size=2000, version=b"v", mark=None, kind=1):
    size_bytes = 16 << width
    start = num * size_bytes
    more = start + size_bytes < 2000 if mark is None else mark
    attrs = [(4, version)]
    if size is not None:
        attrs.append((28, size.to_bytes(2, "big")))
    attrs.append((31, bytes([num * 16 + 8 * more + width])))
    packet = run.coap_message(69, mid or 20 + num, token, attrs, run.LARGE[start:start + size_bytes])
    return bytes([packet[0] | (kind << 4)]) + packet[1:]


def capture(schedule, *, con=False):
    width = {"plain": 6, "reorder": 6, "window": 3, "repair": 4, "permanent": 4}[schedule]
    events = []

    def add(incoming, packet, action="forward", sent=None):
        event = dict(direction="request" if incoming else "response", action=action,
                     hex=packet.hex(), forwarded_hex=(sent or packet).hex())
        if action != "release":
            event["time_ns"] = (len(events) + 1) * 1000
            route = (1, 2, 3) if incoming else (2, 1, 4)
            for key, port in zip(("source", "destination", "relay"), route):
                event[key] = ["127.0.0.1", 3000 + port]
        events.append(event)

    add(True, get(0, 6, 10, b"a", not con), sent=get(0, width, 10, b"a", not con))
    if con:
        add(False, b"\x60\x00\x00\x0a")
    if schedule == "reorder":
        add(False, block(0, 6, b"a"), "hold")
        add(False, block(1, 6, b"a"))
        add(False, block(0, 6, b"a"), "release")
        return events
    for i in range(1 + 1999 // (16 << width)):
        if i == 10:
            add(True, get(10, 3, 11, b"b"))
        add(False, block(i, width, b"a" if i < 10 else b"b"), "drop" if i == 1 and width == 4 else "forward")
    if width == 4:
        add(True, get(1, 4, 11, b"b"))
        add(False, block(1, 4, b"b", mid=31), "drop" if schedule == "permanent" else "forward")
    return events


def change(event, packet):
    event["hex"] = event["forwarded_hex"] = packet.hex()


class Verified(unittest.TestCase):
    def test_frozen_module_is_isolated(self):
        original = run.qblock1_missing
        current = qualify.runner()
        self.assertIs(current.qblock1_missing, q.qblock1_missing)
        self.assertIs(current.qblock2_window, q.qblock2_window)
        self.assertIs(current.qblock2_ipv6_loss, q.qblock2_ipv6_loss)
        self.assertIs(run.qblock1_missing, original)
        self.assertIsNot(original, q.qblock1_missing)

    def test_request_correlation_and_delivery(self):
        for schedule in ("repair", "permanent", "window", "plain", "reorder"):
            for con in (False, True):
                trace = capture(schedule, con=con)
                proof = q.grade(trace, schedule, not con)
                self.assertEqual(proof["repeated_tokens"], 0)
                if schedule == "permanent":
                    self.assertEqual(proof["partial_bytes"], 1744)
                    self.assertNotIn("length", proof)
                else:
                    self.assertEqual(proof["length"], 2000)
                if con:
                    with self.assertRaises(AssertionError):
                        q.grade(trace[:1] + trace[2:], schedule)
                altered = deepcopy(trace)
                altered[1]["forwarded_hex"] = "00"
                with self.assertRaises(AssertionError):
                    q.grade(altered, schedule, not con)

    def test_timer_claim_is_independent(self):
        trace = capture("repair")
        trace[-2]["time_ns"] = trace[-3]["time_ns"] + 1
        result = q.grade(trace, "repair", True)
        self.assertEqual(result["retry_gaps_ns"], [1])
        self.assertIn("NOT TESTED", result["timing"])
        for pos, replacement in ((1, block(0, 4, b"b")), (2, block(1, 4, b"b")),
                                 (-1, block(1, 4, b"a", mid=31)), (-2, get(2, 4, 11, b"b"))):
            broken = deepcopy(trace)
            change(broken[pos], replacement)
            with self.assertRaises(AssertionError):
                q.grade(broken, "repair", True)

    def test_con_train_requires_matched_ack_in_both_directions(self):
        trace = capture("plain", con=True)
        change(trace[1], block(0, 6, b"a", mid=10, kind=2))
        change(trace[2], block(1, 6, b"a", kind=0))
        ack = dict(trace[0], time_ns=4000)
        change(ack, b"\x60\x00\x00\x15")
        self.assertEqual(q.grade(trace[:3] + [ack], "plain")["blocks"], 2)
        with self.assertRaises(AssertionError):
            q.grade(trace[:3], "plain")
        change(ack, b"\x60\x00\x00\x16")
        with self.assertRaises(AssertionError):
            q.grade(trace[:3] + [ack], "plain")

    def test_no_missing_changed_or_duplicate_window_member(self):
        good = capture("window")
        for pos, packet in [(1, block(0, 3, b"b")), (9, block(8, 3, b"a", size=None)),
                            (12, block(10, 3, b"b", mark=False)), (9, block(7, 3, b"a", mid=28)),
                            (11, get(9, 3, 11, b"b")), (12, block(10, 3, b"b", version=b"v"*9)),
                            (13, block(11, 3, b"b", size=1999)), (14, block(12, 3, b"b", mid=20))]:
            trace = deepcopy(good)
            change(trace[pos], packet)
            with self.subTest(pos=pos), self.assertRaises(AssertionError):
                q.grade(trace, "window", True)
        for action in ("drop", "hold", "release"):
            bad = deepcopy(good)
            bad[3]["action"] = action
            with self.assertRaises(AssertionError):
                q.grade(bad, "window", True)
        trace = deepcopy(good)
        trace.append(dict(trace.pop(11), time_ns=25000))
        with self.assertRaises(AssertionError):
            q.grade(trace, "window", True)

    def test_application_and_route_proofs(self):
        result = dict(event='response', code=69, exit_code=0, payload_hex=run.LARGE.hex())
        good = capture("window")
        self.assertEqual(q.checked(good, "window", True, result)["application"], result)
        with self.assertRaises(run.QBlockConGradeError) as caught:
            q.checked(good, "window", True, dict(result, payload_hex=""))
        self.assertEqual(caught.exception.evidence["trace"], good)
        for field, value in (("source", ["127.0.0.1", 3210]), ("time_ns", 1), ("action", "duplicate")):
            trace = deepcopy(good)
            trace[2][field] = value
            with self.assertRaises(AssertionError):
                q.grade(trace, "window", True)

    def test_profile_and_truncated_marker(self):
        trace = capture("plain", con=True)
        change(trace[0], bytes.fromhex(trace[0]["hex"]) + b"\xff")
        with self.assertRaises(AssertionError):
            q.grade(trace, "plain")
        with patch.object(q, "qblock2_interop") as grade:
            cli = qualify.runner("registered-server")
            cli.qblock2_interop("client", "registered-server")
            grade.assert_called_with("client", "registered-server", non_train=True)
            cli.qblock2_interop("client", "other")
            grade.assert_called_with("client", "other", non_train=False)

    def test_failure_preserves_first_excess_event_and_rejects_spurious_release_fields(self):
        trace = capture("reorder", con=True)
        trace[-1]["time_ns"] = 1
        with self.assertRaises(AssertionError):
            q.grade(trace, "reorder")
        with self.assertRaises(run.QBlockConGradeError) as failed:
            q.checked(trace * 26, "reorder", False)
        self.assertEqual(failed.exception.evidence["trace_count"], 130)
        self.assertEqual(failed.exception.evidence["trace"][128], trace[3])
        self.assertFalse(failed.exception.evidence["truncated"])

    def test_only_the_live_relay_and_interval(self):
        trace = capture("window")
        endpoints = dict(front=["127.0.0.1", 3004], back=["127.0.0.1", 3003],
                         server=["127.0.0.1", 3002], family="AF_INET")
        def verify(endpoints, elapsed):
            return q.route(trace, endpoints, (0, 20000), {"host_total_ns": elapsed}, 3002, False)
        self.assertEqual(verify(endpoints, 19000)["client"][1], 3001)
        with self.assertRaises(AssertionError):
            verify(endpoints, 100)
        with self.assertRaises(AssertionError):
            verify(dict(endpoints, front=["127.0.0.1", 7000]), 19000)
        with self.assertRaises(AssertionError):
            verify(dict(endpoints, server=["::1", 3002, 0, 0]), 19000)
        with patch.object(run, "Server") as server:
            server.proc.poll.return_value = 1
            with self.assertRaises(AssertionError):
                q.live(server)
            server.proc.poll.return_value = None
            server.stdout_after_ready = b"fatal"
            with self.assertRaises(AssertionError):
                q.live(server)

    def test_protocol_refusal_preserves_evidence(self):
        result = dict(event="error", exit_code=1, message="request timed out")
        trace = capture("permanent")
        self.assertFalse(q.checked(trace, "permanent", True, result)["complete"])
        with self.assertRaises(run.QBlockConGradeError) as failed:
            q.checked(trace, "permanent", True, dict(result, message="invalid timeout setting"))
        self.assertEqual(failed.exception.evidence["trace"], trace)

    def test_non_uploads_use_unique_tokens_and_readback(self):
        for window in (False, True):
            with patch("qblock_verified.socket.socket") as factory:
                sock = factory.return_value
                sock.sendto.side_effect = lambda data, address: len(data)
                sock.recvfrom.side_effect = socket.timeout
                a = run.coap_message(95, 10, b"\x0a", [(19, b"\x98")], non=True) if window else (
                    run.coap_message(136, 10, b"\x03", [(12, b"\x01\x10")], b"\x01", non=True))
                responses = [a, b"\x61\x45\x00\xc8\xc8\xff0:0",
                             run.coap_message(128, 11, b"\x0b" if window else b"\x02", [], non=True),
                             b"\x61\x45\x00\xc9\xc9\xff0:1"]
                with patch("run.await_datagram", side_effect=responses):
                    proof = q.exercise_upload(sock, ("127.0.0.1", 1234), window, [])
                parts = [call.args[0] for call in sock.sendto.call_args_list if call.args[0][1] == 2]
                self.assertTrue(all(p[0] == 0x51 for p in parts))
                self.assertEqual(len({p[4] for p in parts}), len(parts))
                self.assertEqual(len(parts), 11 if window else 3)
                invalid = responses.copy()
                invalid[2] = run.coap_message(128, 11, bytes([11 if window else 2]), [(19, bytes([7]))], non=True)
                with patch("run.await_datagram", side_effect=invalid), self.assertRaisesRegex(AssertionError, "SZX"):
                    q.exercise_upload(sock, ("127.0.0.1", 1234), window, [])
                self.assertEqual(proof["accepted"], 0)
                self.assertEqual(proof["calls"], 1)
                self.assertEqual(len({run.decoded_options(p)[292][0] for p in parts}), 1)


if __name__ == "__main__":
    unittest.main()
