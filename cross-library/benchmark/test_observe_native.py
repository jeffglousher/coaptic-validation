"""Adversarial synthetic traces for the native Observe oracle."""
import unittest

import observe_native as native
from test_observe_peer import client, server


def insert(trace, index, **fields):
    event = dict(trace[index], **fields)
    for following in trace[index:]:
        following["start"] += event["elapsed"]
    trace.insert(index, event)


def explicit():
    row = client()
    trace = row["trace"]
    trace[17]["value"] = "60002e05"
    insert(trace, 12, action="rx", value="420171589031610157636f756e746572")
    insert(trace, 13, action="tx", value="624571589031ff32")
    return row


def separate(ack=""):
    row = server()
    trace = row["trace"]
    trace[1]["wire"] = "51450040b144af63ad4c20d10901ff30"  # NON + ETag + Observe + Size2
    insert(trace, 2, action="ack_wait", who="watch", port=28000,
           wire=ack, elapsed=1000 if ack else 2*native.o.NS)
    return row


class NativeObserveTests(unittest.TestCase):
    def test_missing_ack_preserves_later_observations(self):
        verdict = native.server_result(separate())
        self.assertEqual(verdict["status"], "FAIL")
        self.assertEqual(verdict["missing_ack_mids"], [64])
        self.assertEqual(verdict["serials"], [[0, 1, 2], [0, 1]])
        self.assertTrue(verdict["explicit"] and verdict["reset"])
        self.assertEqual(verdict["final"], "5")
        self.assertEqual(len(verdict["quiet_ns"]), 2)

    def test_piggybacked_and_both_separate_orders(self):
        self.assertEqual(native.server_result(server())["status"], "PASS")
        row = separate("60000040")
        self.assertEqual(native.server_result(row)["status"], "PASS")
        trace = row["trace"]
        trace[2]["action"] = "receive"
        trace[1]["wire"], trace[2]["wire"] = trace[2]["wire"], trace[1]["wire"]
        self.assertEqual(native.server_result(row)["status"], "PASS")
        trace[2]["wire"] = "41450040b144af63ad4c20d10901ff30"
        insert(trace, 3, action="send", who="watch", port=28000, wire="60000040")
        self.assertEqual(native.server_result(row)["status"], "PASS")

    def test_registration_and_cancellation_evidence(self):
        for index, change in (
            (1, dict(wire="51450040b144af63ad4c20d10908ff30")),
            (2, dict(elapsed=2*native.o.NS-1)),
            (2, dict(wire="60000041")),
            (5, dict(wire="41450040b16101ff31")),
            (9, dict(wire="4145da33b16101ff32")),
            (15, dict(elapsed=native.o.QUIET-1)),
            (17, dict(wire="61450045b260ff32")),
            (21, dict(wire="6000da34")),
            (24, dict(wire="4145da35b26102ff35")),
            (26, dict(wire="61450048b3ff34")),
        ):
            row = separate()
            row["trace"][index].update(change)
            with self.subTest(index=index), self.assertRaises(ValueError):
                native.server_result(row)

    def test_explicit_and_immediate_reset_are_different(self):
        row = explicit()
        result = native.client_result(row)
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["immediate_reset"], "FAIL")
        self.assertEqual(result["post_cancel"], ["ACK", "ACK"])
        row["trace"][17]["value"] = "70002e04"
        self.assertEqual(native.client_result(row)["post_cancel"], ["RST", "ACK"])
        row["trace"][19]["value"] = "70002e05"
        self.assertEqual(native.client_result(row)["immediate_reset"], "PASS")
        with self.assertRaises(ValueError):
            native.client_result(client())

    def test_explicit_exchange_and_application_evidence(self):
        for index, change in (
            (5, dict(value="UPDATE 69 9031 16777213 39")),
            (12, dict(value="420171569031610157636f756e746572")),
            (12, dict(value="420171579031610157636f756e746572")),
            (12, dict(value="420171589032610157636f756e746572")),
            (12, dict(value="4201715890316057636f756e746572")),
            (13, dict(value="62457158903160ff32")),
            (14, dict(value="CANCEL 1")),
            (15, dict(elapsed=native.o.GUARD-1)),
            (17, dict(value="70002e05")),
            (19, dict(peer=29002)),
            (20, dict(elapsed=native.o.QUIET-1)),
            (24, dict(value="FINAL 69 9032 None 33")),
            (25, dict(value="COUNT 3")),
            (26, dict(value="1")),
        ):
            row = explicit()
            row["trace"][index].update(change)
            with self.subTest(index=index), self.assertRaises(ValueError):
                native.client_result(row)


if __name__ == "__main__":
    unittest.main()
