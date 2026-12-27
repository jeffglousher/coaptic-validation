"""Regression checks for the benchmark's evidence decisions."""

from contextlib import contextmanager
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import benchmark
import wire


class BenchmarkTests(unittest.TestCase):
    def test_server_readiness_releases_transient_sharing_lock(self):
        locked = PermissionError()
        locked.winerror = 32
        with patch.object(Path, "unlink", side_effect=[locked, locked, None]) as unlink, \
                patch.object(benchmark.time, "sleep") as sleep:
            with self.assertRaisesRegex(benchmark.Blocked, "fixture failure"):
                with benchmark.server_readiness() as path:
                    path.write_bytes(b"READY 50020")
                    raise benchmark.Blocked("fixture failure")
        self.assertEqual(unlink.call_count, 3)
        self.assertEqual(sleep.call_count, 2)
        self.assertFalse(path.parent.exists())

    def test_server_readiness_propagates_persistent_or_unrelated_errors(self):
        for code, attempts in ((32, 26), (5, 1), (None, 1)):
            denied = PermissionError()
            if code is not None:
                denied.winerror = code
            with self.subTest(code=code), patch.object(Path, "unlink", side_effect=denied) as unlink, \
                    patch.object(benchmark.time, "sleep") as sleep:
                with self.assertRaises(PermissionError) as raised:
                    with benchmark.server_readiness() as path:
                        path.touch()
                self.assertIs(raised.exception, denied)
                self.assertEqual(unlink.call_count, attempts)
                self.assertEqual(sleep.call_count, attempts - 1)
                self.assertLessEqual(sum(call.args[0] for call in sleep.call_args_list), 0.51)
                self.assertFalse(path.parent.exists())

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

    def test_alias_does_not_establish_independence(self):
        peers = {key: {"command": [key], "adapter": "READY", "executable_sha256": "same"}
                 for key in ("a", "b")}
        row = benchmark.run_cell({"id": "I-GET", "kind": "pair"}, peers, "pair", pair=("a", "b"))
        self.assertEqual(row["status"], "BLOCKED")

    def test_short_get_cannot_change_resource_or_offset(self):
        for suffix in (bytes.fromhex("4178"), bytes.fromhex("c110"), b"\xffbody"):
            with self.subTest(suffix=suffix), self.assertRaises(wire.Mismatch):
                benchmark.check_request(wire.request("test", extra_options=suffix), {"path": "test"})
        with self.assertRaises(wire.Mismatch):
            benchmark.single_block(wire.decode(wire.response(
                wire.ACK, 69, b"ab", b"x", b"qualification", wire.block2_option(1, False, 0))))

    def test_inconsistent_representation_cannot_be_assembled(self):
        def check(options, seen):
            benchmark.check_metadata(wire.decode(wire.response(
                wire.ACK, 69, b"ab", b"x", b"bytes", bytes.fromhex(options))), seen)
        seen = {}
        check("414180", seen)
        check("", seen)
        check("41418100", seen)
        for options in ("414280", "4141812a"):
            with self.assertRaises(wire.Mismatch):
                check(options, seen)

    def test_wrong_artifact_cannot_disguise_native_alias(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "adapters.json"
            path.write_text(json.dumps({"go-coap": {"argv": [sys.executable],
                            "artifact": str(path), "version": "3.6.0"}}))
            inventory = {"go-coap": {}}
            args = SimpleNamespace(adapters=path, bin_dir=Path(tmp))
            lock = {"package": [{"name": k, "version": "1"} for k in ("coap", "coaptic", "coap-lite")]}
            benchmark.implementations(args, inventory, lock)
            self.assertEqual(inventory["go-coap"]["adapter"], "BLOCKED")
            self.assertIn("absolute script", inventory["go-coap"]["reason"])
            for argv, artifact in (([sys.executable, "-B", str(path)], sys.executable),
                                   ([str(path.resolve()), str(path)], str(path)),
                                   ([str(path.resolve())], sys.executable)):
                path.write_text(json.dumps({"go-coap": {"argv": argv,
                                "artifact": artifact, "version": "3.6.0"}}))
                benchmark.implementations(args, inventory, lock)
                self.assertEqual(inventory["go-coap"]["adapter"], "BLOCKED")

    def test_wrong_cargo_target_is_blocked(self):
        record = {"reason": "compiler-artifact", "target": {"name": "coaptic-udp"},
                  "fresh": True, "executable": sys.executable}
        with self.assertRaises(benchmark.Blocked):
            benchmark.cargo_artifacts(json.dumps(record), Path("debug"))

    def test_burst_copy_is_not_retry(self):
        with patch.object(benchmark.time, "monotonic", return_value=10):
            with self.assertRaises(wire.Mismatch):
                benchmark.retry_delay({}, 10)
            benchmark.retry_delay({}, 8)

    def test_wrong_origin_is_rejected(self):
        for option in ("3161", "7101"):
            path = bytes.fromhex("8474657374" if option == "3161" else "4474657374")
            raw = wire.header(wire.CON, 1, b"ab") + bytes.fromhex(option) + path
            with self.assertRaisesRegex(wire.Mismatch, "wrong fixture"):
                benchmark.check_request(raw, {"path": "test"}, 12345)

    def test_canned_sender_fails_receipt_control(self):
        script = ("import socket,sys; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); "
                  "s.sendto(bytes.fromhex('420112423a80b474657374'),"
                  "('127.0.0.1',int(sys.argv[-2].split(':')[1]))); s.close(); "
                  "print('RESULT 69 7175616c696669636174696f6e')")
        result = benchmark.receipt_control({"command": [sys.executable, "-c", script]})
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(len(result["observed"]["datagrams"]), 2)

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
