"""Check eligibility, target times and the identity of controlled repeats without running a server."""
from collections import Counter
import unittest

import pace_protocol as rules


class Plan(unittest.TestCase):
    def test_mirrored_control_pairs(self):
        plan = rules.schedule()
        self.assertEqual([i["index"] for i in plan], list(range(100)))
        for turn in range(5):
            for width in (1, 4):
                block = [i for i in plan if i["rotation"] == turn and i["width"] == width]
                self.assertEqual(len(block), 10)
                self.assertEqual({(i["actor"], i["arm"]) for i in block},
                                 {(actor, arm) for actor in rules.PEERS for arm in ("A", "B")})
                self.assertEqual([i["actor"] for i in block[:5]], [i["actor"] for i in reversed(block[5:])])
        for actor in rules.PEERS:
            for width in (1, 4):
                slots = Counter(i["index"] % 10 for i in plan if i["actor"] == actor and i["width"] == width)
                self.assertEqual(slots, dict.fromkeys(range(10), 1))

    def test_distinct_wire_identities_and_budgets(self):
        total = rules.COUNT+rules.WARM
        self.assertLess(total*(rules.HEADER.size+32), 1024**2)
        self.assertEqual(rules.target(rules.COUNT), 8_000_000_000)
        self.assertEqual(rules.packet(0, 0), bytes.fromhex("44010001a71c0000b474657374"))
        self.assertEqual(len({rules.packet(i, 0)[4:6] for i in range(100)}), 100)
        self.assertEqual(len({rules.packet(0, j)[2:4] for j in range(total)}), total)
        self.assertEqual(len({rules.packet(0, j)[6:8] for j in range(total)}), total)
        for index in (-1, total):
            with self.assertRaises(ValueError):
                rules.packet(0, index)



class FailureAccounting(unittest.TestCase):
    def test_pending_sends_are_retained(self):
        from unittest.mock import Mock, patch
        import pace_windows as driver
        for kind in ("send", "receive", "invalid", "timeout"):
            row = {"primed": 0, "useful": 0}
            sockets = [Mock() for _ in range(4)]
            for sock in sockets:
                sock.sendto.return_value = 13
            if kind == "send":
                sockets[2].sendto.side_effect = OSError
            if kind == "receive":
                sockets[0].recvfrom.side_effect = OSError
            sockets[0].recvfrom.return_value = (b"invalid", ("127.0.0.1", 1234))
            ready = [] if kind == "timeout" else sockets
            with patch.object(driver.select, "select", return_value=(ready, [], [])), \
                    self.assertRaises((ValueError, OSError)):
                driver.exchange(0, 64, driver.clock(), sockets, ("127.0.0.1", 1234), bytearray(), row)
            self.assertEqual([i[0] for i in row["waiting"]], [64, 65] if kind == "send" else [64, 65, 66, 67])
            self.assertEqual(row["useful"], 0)
            if kind == "send":
                self.assertEqual(row["failed_send"][0], 66)
            if kind == "invalid":
                self.assertEqual(row["mismatch"][0], 64)

    def test_over_limit_sample_is_readable(self):
        from unittest.mock import Mock
        import pace_windows as driver
        process = Mock()
        process.cpu_times.return_value = Mock(user=.5, system=.25)
        process.memory_info.return_value = Mock(private=2**30, rss=4096, peak_wset=8192)
        row = {}
        with self.assertRaisesRegex(ValueError, "memory guard"):
            driver.snapshot({"server": process}, lambda _: 42, driver.clock(), row)
        self.assertEqual(row["limit_sample"]["server"]["private"], 2**30)


if __name__ == "__main__":
    unittest.main()
