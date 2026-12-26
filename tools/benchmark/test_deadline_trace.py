"""Synthetic schedules for native deadline replay. No endpoint or clock needed."""
from contextlib import redirect_stdout
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import deadline_trace as trace


def window(delays, service, *, rate=1000, concurrency=1, order=None, grouped=False):
    count = len(delays)
    order = list(range(count)) if order is None else order
    width = concurrency if grouped else 1

    def due(i):
        return (i - i % width) * 10**9 // rate

    elapsed = max(due(i) + a + b for i, a, b in zip(order, delays, service, strict=True))
    missed = sum(d >= (due(i + width) - due(i) if grouped else 10**9 // rate)
                 for i, d in zip(order, delays))
    message = "con" if grouped or concurrency == 1 else "non"
    report = dict(schema="coaptic-native-complete/1", bytes=64, attempted=count, completed=count,
                  requested_operations=count, failed=0, unattempted=0, cancelled_inflight=0,
                  failure=None, concurrency=concurrency, peak_pending=concurrency,
                  rx_body_slots=concurrency, policy="spin", security="unprotected", message_type=message,
                  warmup=0, sent_datagrams=count, received_datagrams=count, total_sent_datagrams=count,
                  core_heap_limit_bytes=8192, app_inline_bytes=4096, verification_heap_bytes=128,
                  udp_scratch_bytes=1473, pending_call_metadata_bytes=352, timing_heap_bytes=24*count,
                  elapsed_ns=elapsed, achieved_ops_per_second=count*1e9/elapsed,
                  scheduled_rate_ops_per_second=rate, scheduled_dispatch_span_ns=due(count-1),
                  pacing_dropped_operations=0, pacing_missed_period_operations=missed,
                  pacing_late_operations=sum(x > 0 for x in delays), pacing_total_lateness_ns=sum(delays),
                  pacing_max_lateness_ns=max(delays), start_delays_ns=delays,
                  dispatch_indices=order, latencies_ns=service)
    if grouped:
        # Two independent CON lanes, exactly one overlapping completion per group.
        pairs = [count//2] * 2
        first = order[::2]
        report.update(start_group_width=2, verified_completions=pairs,
                      overlapping_completions=[sum(i % 2 == lane for i in first) for lane in range(2)],
                      window_metadata_bytes=32, lane_counter_snapshot_bytes=64, peer_keys_bytes=12,
                      client_rx_slots=5, client_tx_slots=5,
                      endpoint_transport=dict(schema="coaptic-local-pairs/1", local_ports=[5684, 5685],
                          server="127.0.0.1:5683", socket_count=2, scratch_bytes=1473,
                          receive_attempt_bound=2, packet_queues=0, workers=0, requested_heap_bytes=0,
                          adapter_inline_bytes=2048, kernel_bytes=None, peak_stack_bytes=None,
                          sent=pairs, received=pairs, measured_sent_datagrams=pairs, measured_received_datagrams=pairs))
    return dict(passed=True, schema="coaptic-native-cost/1", server_kind="coaptic-async" if grouped else "libcoap",
                report=report,
                requested_operations_per_second=rate, admission_diagnostics=False,
                independent_endpoints=grouped, concurrency=concurrency, message_type=message)


class DeadlineTraceTests(unittest.TestCase):
    def test_inclusive_boundary_and_no_double_count(self):
        raw = window([0, 1_000_000, 200, 0, 0], [1, 200, 999_800, 1, 1_000_001])
        out = trace.analyze(raw, rate=1000, operations=5)
        self.assertEqual((out["on_time"], out["late"], out["late_at_dispatch"],
                          out["late_after_dispatch"]), (2, 3, 1, 2))
        self.assertEqual([(r["first"], r["last"], r["next_on_time"]) for r in out["runs"]],
                         [(1, 2, 3), (4, 4, None)])
        first = out["runs"][0]
        self.assertEqual((first["max_start_delay_ns"], first["max_service_ns"], first["max_scheduled_ns"]),
                         (1_000_000, 999_800, 1_000_200))

    def test_next_on_time_can_complete_before_the_late_call(self):
        # Request 1 returns after request 2. It crosses its boundary in flight.
        raw = window([0, 0, 0], [10, 10, 1_000_200], order=[0, 2, 1], concurrency=2)
        out = trace.analyze(raw, rate=1000, operations=3)
        self.assertEqual((out["on_time"], out["late_after_dispatch"]), (2, 1))
        self.assertEqual(out["runs"][0]["next_on_time"], 2)
        self.assertEqual(out["samples"][1]["completion"], 2)

    def test_runs_use_dispatch_not_completion_order(self):
        raw = window([0]*4, [10, 1_000_020, 2, 3], order=[1, 0, 2, 3], concurrency=2)
        out = trace.analyze(raw, rate=1000, operations=4)
        self.assertEqual([v["completion"] for v in out["samples"]], [1, 0, 2, 3])
        self.assertEqual(out["runs"][0]["first"], 0)
        self.assertEqual(out["runs"][0]["next_on_time"], 1)
        self.assertEqual(out["samples"][0]["scheduled_ns"], 1_000_020)

    def test_group_period_carries_fraction_and_checks_lane_ownership(self):
        raw = window([0, 0, 666_666_667, 666_666_666], [1, 666_666_666, 1, 3],
                     order=[1, 0, 3, 2], rate=3, concurrency=2, grouped=True)
        out = trace.analyze(raw, rate=3, operations=4, group_width=2)
        self.assertEqual([s["period_ns"] for s in out["samples"]], [666_666_666]*2 + [666_666_667]*2)
        self.assertEqual([s["outcome"] for s in out["samples"]],
                         ["late_after_dispatch", "on_time", "late_after_dispatch", "late_at_dispatch"])
        with self.assertRaises(ValueError):
            trace.analyze(raw, rate=3, operations=4)
        raw["report"]["endpoint_transport"]["local_ports"] = [5684, 5684]
        with self.assertRaises(ValueError):
            trace.analyze(raw, rate=3, operations=4, group_width=2)

    def test_individual_period_is_truncated_even_if_the_next_slot_rounds_up(self):
        raw = window([0, 0, 333_333_333], [5, 6, 10], rate=3)
        out = trace.analyze(raw, rate=3, operations=3)
        self.assertEqual(out["late_at_dispatch"], 1)
        self.assertEqual(out["samples"][2]["period_ns"], 333_333_333)

    def test_group_refuses_wrong_server_profile(self):
        raw = window([0, 0], [1, 2], concurrency=2, grouped=True)
        with self.assertRaises(ValueError):
            trace.analyze(raw | dict(server_kind="libcoap"), rate=1000, operations=2, group_width=2)

    def test_incomplete_inconsistent_and_unpaired_refused(self):
        raw = window([0, 0], [1, 2])
        for change in (dict(failed=1), dict(pacing_missed_period_operations=1),
                       dict(start_delays_ns=[False, 0]), dict(dispatch_indices=[0, 0]),
                       dict(dispatch_indices=[1, 0]), dict(start_delays_ns=[0])):
            with self.subTest(change=change), self.assertRaises(ValueError):
                trace.analyze(raw | dict(report=raw["report"] | change), rate=1000, operations=2)
        for rate, ops in [(999, 2), (1000, 1), (None, 2), (True, 2)]:
            with self.assertRaises(ValueError):
                trace.analyze(raw, rate=rate, operations=ops)
        for key in ("start_delays_ns", "dispatch_indices"):
            del raw["report"][key]
            with self.assertRaises(ValueError):
                trace.analyze(raw, rate=1000, operations=2)

    def test_file_requires_success_unique_fields_and_exact_bytes(self):
        raw = window([0], [2])
        valid = json.dumps(raw).encode()
        for data in (valid.replace(b'"passed": true', b'"passed": false, "passed": true'),
                     json.dumps(raw | dict(extra=float("nan"))).encode(),
                     json.dumps(raw | dict(passed=False)).encode(), valid + b'\n'):
            with self.assertRaises(ValueError):
                trace.replay(data, sha256(valid if data.endswith(b'\n') else data).hexdigest(),
                             rate=1000, operations=1)

    def test_cli_refuses_overwrite_and_preserves_input(self):
        with TemporaryDirectory() as tmp:
            src, dst = Path(tmp)/"original.json", Path(tmp)/"analysis.json"
            data = json.dumps(window([0, 1], [2, 3])).encode()
            src.write_bytes(data)
            pin = sha256(data).hexdigest()
            args = ["deadline_trace", str(src), "--sha256", pin, "--rate", "1000",
                    "--operations", "2", "--output", str(dst)]
            with patch("sys.argv", args), redirect_stdout(StringIO()):
                trace.main()
                with self.assertRaises(FileExistsError):
                    trace.main()
            self.assertEqual(src.read_bytes(), data)
            result = json.loads(dst.read_bytes())
            self.assertEqual((result["runs"], result["on_time"], result["receipt_sha256"]), ([], 2, pin))
