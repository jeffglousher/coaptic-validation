"""Pacing and service must be paired by Call, including out-of-order replies."""
from itertools import product
import unittest
from group_control import completion_bounds
from native_diagnostic import paired_completions


def fixture(times, delays, period):
    return dict(warmup=0, latencies_ns=times, dispatch_indices=list(range(len(times))),
                start_delays_ns=delays, timing_heap_bytes=24*len(times), elapsed_ns=100,
                pacing_late_operations=sum(d > 0 for d in delays),
                pacing_missed_period_operations=sum(d >= period for d in delays),
                pacing_total_lateness_ns=sum(delays), pacing_max_lateness_ns=max(delays))


class TimingChecks(unittest.TestCase):
    def test_bounds_cover_small_pairings(self):
        for times in product(range(1, 6), repeat=3):
            for delays in product(range(6), repeat=3):
                low, high = completion_bounds(fixture(times, delays, 4), 4)
                actual = sum(a+b >= 4 for a, b in zip(times, delays))
                self.assertLessEqual(low, actual)
                self.assertLessEqual(actual, high)

    def test_group_order_and_budget(self):
        # Period 10 ns per group. Read 1 completes first. Neither service
        # reaches 10 ns but read 0 finishes exactly at the next boundary.
        r = fixture([3, 9, 4, 4], [2, 1, 0, 1], 10)
        r["overlapping_completions"] = [1, 1]
        r["dispatch_indices"] = [1, 0, 2, 3]
        self.assertEqual(paired_completions(r, 200000000, 2, True), [5, 10, 4, 5])
        for key, value in (("dispatch_indices", [1, 1, 2, 3]), ("dispatch_indices", [0, 1, 2, 3]),
                           ("start_delays_ns", [2, 1, 0, 2]), ("latencies_ns", [3, 10, 4, 4]),
                           ("start_delays_ns", [True, 2, 0, 1]), ("elapsed_ns", 14),
                           ("latencies_ns", [9, 8, 4, 4]), ("overlapping_completions", [2, 0]), ("timing_heap_bytes", 79)):
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                paired_completions(dict(r, **{key: value}), 200000000, 2, True)


    def test_group_must_be_admitted_before_collection(self):
        report = fixture([1, 1], [0, 5], 10)
        report["overlapping_completions"] = [1, 0]
        with self.assertRaisesRegex(ValueError, "fully admitted"):
            paired_completions(report, 200000000, 2, True)
