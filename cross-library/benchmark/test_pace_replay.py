"""Offline counterexamples against independent paced GET replay."""
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
import zlib

import pace_phase as phase
import pace_protocol as p
import pace_replay as r


def record(i, sent, received, verified, shifted=False):
    raw = (phase if shifted else p).packet(0, i)
    response = b"\x64\x45"+raw[2:8]+b"\xffqualification"
    return p.HEADER.pack(sent, received, verified, i, 5683, len(response))+response


def partial(width=1):
    return dict(spec=dict(index=0, width=width), primed=64, useful=4, server_port=5683, status="incomplete")


class Independent(unittest.TestCase):
    def test_delayed_sampling_stops_before_another_send(self):
        from contextlib import nullcontext
        from unittest.mock import Mock, patch
        import pace_windows as live
        # Drive a fake measurement past its deadline in the first timed
        # snapshot. No socket, clock sleep or endpoint process is real.
        class Endpoint:
            def getsockname(self):
                return ("127.0.0.1", 1234)
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False
        wall = [0]
        def read_clock():
            return wall[0]
        def count(procs, cycles, start, row):
            if row.get("first") == p.WARM+p.RATE:
                wall[0] += 13*p.SECOND
            return {"end": wall[0]}
        fake = Mock()
        fake.exe.return_value = __file__
        row = {}
        with patch.object(live, "clock", read_clock), patch.object(live, "snapshot", count), \
                patch.object(live, "sleep"), patch.object(live.psutil, "Process", return_value=fake), \
                patch.object(live.benchmark, "server", return_value=nullcontext((5683, 5))), \
                patch.object(live.benchmark, "datagram_socket", side_effect=Endpoint), \
                patch.object(live, "exchange") as send:
            with self.assertRaisesRegex(ValueError, "window time guard"):
                live.measure([__file__], dict(width=4, index=0), row, bytearray(), None, shifted=True)
        self.assertEqual(send.call_count, (p.WARM+p.RATE)//4)
        self.assertTrue(row["guard_after_probe"])

    def test_schedule_boundaries(self):
        for width in (1, 4):
            for shifted in (False, True):
                fn = phase.target if shifted else lambda i, w: p.target(i)
                points = [fn(i, width) for i in range(0, p.COUNT+1, width)]
                self.assertEqual(points[0], 0)
                self.assertEqual(points[-1], 8*10**9)
                self.assertEqual(points, [r.release(i, width, shifted) for i in range(0, p.COUNT+1, width)])
                for left, right in zip(points, points[1:]):
                    self.assertLess(abs((right-left)/(width*10**9/2048)-1), .002)
        self.assertNotEqual(p.packet(0, 1), phase.packet(0, 1))

    def test_bytes_identity_time_and_multiplicity(self):
        sample = record(48, 2, 3, 4)
        self.assertEqual(len(list(r.packets(sample, 0, 5683))), 1)
        for changed in [sample[:-1], sample[1:], sample+b"a", sample[:-1]+b"x", record(48, 4, 4, 5),
                        record(48, 2, 4, 3), record(48, 2, 4, p.GUARD+2), record(48, 2, 4, 6, True)]:
            with self.assertRaises(ValueError):
                list(r.packets(changed, 0, 5683))
        for slot, port in ((1, 5683), (0, 5685)):
            with self.assertRaises(ValueError):
                list(r.packets(sample, slot, port))
        warm = b"".join(record(i, i*10, i*10+2, i*10+4) for i in range(64))
        for invalid in (sample*4, b"", record(64, 0, 1, 5)+record(65, 4, 6, 7)):
            with self.assertRaises(ValueError):
                r.traffic(partial(), warm+invalid)

    def test_equality_is_late_and_partial_is_not_summarized(self):
        warm = b"".join(record(i, i*10, i*10+2, i*10+4) for i in range(64))
        measured = b"".join(record(i+64, p.target(i), p.target(i)+1, p.target(i+1)) for i in range(4))
        counts = r.traffic(partial(), warm+measured)
        self.assertEqual((counts["late"], counts["late_groups"]), (4, 4))
        self.assertNotIn("stats", counts)
        with self.assertRaises(ValueError):
            r.traffic(dict(partial(), status="complete"), warm+measured)

    def test_partial_cannot_issue_a_group_before_its_target(self):
        for shifted in (False, True):
            warm = b"".join(record(i, i*10, i*10+2, i*10+4, shifted) for i in range(64))
            times = [r.release(i, 1, shifted) for i in range(4)]
            times[1] = 400_000
            measured = b"".join(record(i+64, t, t+1, t+2, shifted) for i, t in enumerate(times))
            with self.assertRaisesRegex(ValueError, "early dispatch"):
                r.traffic(partial(), warm+measured, shifted)

    def test_guard_after_last_group_needs_terminal_sample(self):
        def shot(t):
            sample = dict(kernel=0, user=0, cycles=1, private=1, rss=1, peak=1)
            return dict(at=t, end=t+1, server=sample, driver=sample)
        offset = p.IDLE+10
        elapsed = p.POLICY["window_limit_ns"]+1
        end = offset+elapsed
        row = dict(partial(), useful=p.COUNT, first=p.WARM+p.COUNT-1, server_pid=1, driver_pid=2,
                   ready_ns=1, warm_ns=1, ports=[5684], idle_start=shot(1), idle_end=shot(p.IDLE+2),
                   before=shot(offset-2), offset_ns=offset, elapsed_ns=elapsed, process_ns=end+2,
                   samples=[shot(offset+p.target(i)) for i in range(p.RATE, p.COUNT, p.RATE)],
                   after=shot(end), phase="measurement", reason="window time guard", error="ValueError")
        r.validate_prefix(row, 1)
        for changed in [dict(after=shot(end-1)), dict(elapsed_ns=elapsed+1),
                        dict(last_ns=elapsed), dict(waiting=[]), dict(guard_after_probe=False)]:
            with self.assertRaises(ValueError):
                r.validate_prefix(dict(row, **changed), 1)

    def test_invalid_batch_barrier_and_group_timeout(self):
        warm = b"".join(record(i, (i//4)*20+i%4, (i//4)*20+4+2*(i%4), (i//4)*20+5+2*(i%4))
                        for i in range(64))
        good = [record(64+i, 10+i, p.GUARD+2*i, p.GUARD+2*i+1) for i in range(4)]
        self.assertEqual(r.traffic(partial(4), warm+b"".join(good))["useful"], 4)
        bad = good[:3]+[record(67, 13, p.GUARD+8, p.GUARD+11)]
        with self.assertRaisesRegex(ValueError, "group exceeded"):
            r.traffic(partial(4), warm+b"".join(bad))
        overrun = dict(partial(4), reason="group overrun", first=64, last_sequence=67, last_ns=p.GUARD+12)
        self.assertEqual(r.traffic(overrun, warm+b"".join(bad))["late"], 4)
        with self.assertRaises(ValueError):
            r.traffic(partial(4), warm+b"".join(reversed(good)))

    def test_unresolved_and_missing_controls_have_no_cpu_estimate(self):
        import pace_stats as stats
        t = dict(active=dict(resolved=True), idle=dict(resolved=False))
        sample = dict(costs={role: t for role in r.ROLES})
        result = stats.gates([sample]*9+[dict(costs=None)])
        self.assertEqual(result["server_active"], 9)
        self.assertEqual(result["driver_idle"], 0)
        self.assertIsNone(stats.span([12.0, None, 4.0]))
        self.assertIsNone(stats.bound([dict(service_change_pct=1)]*4, "service"))
        changes = [dict(service_change_pct=k) for k in (-30, -10, 15, 20, 0)]
        self.assertEqual(stats.bound(changes, "service"), 30)

    def test_compression_and_budget(self):
        with TemporaryDirectory() as directory:
            path = Path(directory)/"sample"
            good = record(4, 1, 2, 3)
            for data in (zlib.compress(good)+zlib.compress(good), zlib.compress(good)[:-2],
                         zlib.compress(b"x"*(r.MAX+1))):
                path.write_bytes(data)
                with self.assertRaises(ValueError):
                    r.read_trace(path, dict(trace=sha256(data).hexdigest(), size=len(good)))

    def test_partial_window_cannot_hide_a_driver_restart(self):
        shot = lambda n: dict(driver=dict.fromkeys(("user", "kernel", "peak", "cycles"), n))
        previous = dict(driver_pid=8, before=shot(1), samples=[shot(10)])
        current = dict(driver_pid=8, idle_start=shot(15))
        r.continuity(previous, current)
        for changed in (dict(driver_pid=7), dict(idle_start=shot(3))):
            with self.assertRaises(ValueError):
                r.continuity(previous, dict(current, **changed))

    def test_cpu_grid_and_quantile_boundaries(self):
        zero = dict(user=0, kernel=0)
        for delta in (0, p.TICK_NS*19, p.TICK_NS*20-1, p.TICK_NS*20+1):
            self.assertFalse(r.cpu(zero, dict(zero, kernel=delta))["resolved"])
        self.assertTrue(r.cpu(zero, dict(user=p.TICK_NS*8, kernel=p.TICK_NS*12))["resolved"])
        q = r.quantiles(range(1, 101))
        self.assertEqual((q["p50"], q["p95"], q["p99"], q["maximum"], q["jitter"]), (50, 95, 99, 100, 49))
        self.assertEqual(r.histogram([25000, 25001, 50000, 50001])[:3], [1, 2, 1])


if __name__ == "__main__":
    unittest.main()
