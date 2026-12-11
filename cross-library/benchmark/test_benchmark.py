"""Regression checks for the benchmark's evidence decisions."""

from contextlib import contextmanager
import sys
import unittest
from unittest.mock import patch

import benchmark
import wire


class BenchmarkTests(unittest.TestCase):
    def test_canned_client_stdout_without_udp_cannot_pass_pair(self):
        @contextmanager
        def idle_server(_command, _observation):
            with benchmark.datagram_socket() as connection:
                yield connection.getsockname()[1]

        normal_receive = benchmark.receive

        def bounded_receive(conn, observation, _timeout, direction):
            return normal_receive(conn, observation, 0.5, direction)

        inventory = {
            "fake-client": {"adapter": "READY", "command": [sys.executable, "-c",
                                                           "print('RESULT 69 7175616c696669636174696f6e')"]},
            "idle-server": {"adapter": "READY", "command": ["unused"]},
        }
        case = {"id": "I-GET", "kind": "pair", "path": "test", "code": 69, "body": "qualification"}
        with patch.object(benchmark, "server", idle_server), patch.object(benchmark, "receive", bounded_receive):
            result = benchmark.run_cell(case, inventory, "pair", pair=("fake-client", "idle-server"))
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["observed"]["datagrams"], [])

    def test_both_distinct_pair_directions_are_scheduled(self):
        catalog = [{"id": "open", "role": "pair", "pending": "fixture pending"}]
        rows = list(benchmark.run_cases(catalog, {"first": {}, "second": {}}))
        self.assertEqual({(row["client"], row["server"]) for row in rows},
                         {("first", "second"), ("second", "first")})
        self.assertTrue(all(row["status"] == "NOT TESTED" for row in rows))

    def test_uri_segment_options_are_checked(self):
        request = wire.request("nested/test")
        decoded = benchmark.check_request(request, {"path": "nested/test"})
        self.assertEqual(decoded.options, [(11, b"nested"), (11, b"test")])
        with self.assertRaises(wire.Mismatch):
            benchmark.check_request(request, {"path": "test"})

    def test_block2_fixture_detects_wrapped_offset(self):
        blocks = {wire.LARGE_BODY[offset:offset + 16] for offset in range(0, 1024, 16)}
        self.assertEqual(len(blocks), 64)
        with self.assertRaisesRegex(wire.Mismatch, "assembled response"):
            wire.check_response({"code": 69, "representation": "offset-pattern-1024"},
                                69, wire.LARGE_BODY[:256] * 4)

    def test_bound_receive_distinguishes_missing_datagrams(self):
        try:
            conn = benchmark.datagram_socket()
        except OSError as error:
            self.skipTest(str(error))
        with conn:
            with self.assertRaisesRegex(wire.Mismatch, "no test datagram"):
                benchmark.receive(conn, {"datagrams": []}, 0.01, "test")


if __name__ == "__main__":
    unittest.main()
