"""Synthetic controls for the link schedule. No processes or network required."""
import copy
import unittest

import link_schedule as ls
import wire


def exchange(index, large, offset, ports):
    token = mid = (1 + index).to_bytes(2, "big")
    option = wire.block2_option(index, False, 2, previous=11) if large else b""
    req = wire.request("large" if large else "test", mid=mid, token=token, extra_options=option)
    if large:
        options = b"\x41a\x81*" + wire.block2_option(index, index < 15, 2, previous=12)
        body = wire.LARGE_BODY[64*index:64*(index+1)]
    else:
        body, options = b"qualification", b""
    ack = wire.response(wire.ACK, 69, mid, token, body, options)
    return [dict(ns=offset+i, direction=d, hex=data.hex(), local_port=ports[side], peer_port=port)
            for i, (d, side, port, data) in enumerate((
                ("client-to-relay", 0, 1234, req), ("relay-to-server", 1, 5683, req),
                ("server-to-relay", 1, 5683, ack), ("relay-to-client", 0, 1234, ack)))]


def leg(case):
    start = 0 if case else 4_000_000_000
    ports = (4000, 4001) if case else (4002, 4003)
    large = case == ls.STALE
    packets = exchange(0, large, start, ports)
    if case in (ls.REQUEST, ls.RESPONSE):
        packets = packets[:1 if case == ls.REQUEST else 3] + exchange(0, False, 2_000_000_000, ports)
    if large:
        for index in range(1, 16):
            packets += exchange(index, True, index*10, ports)
        packets.insert(11, dict(packets[3], ns=23))
        for packet in packets[12:]:
            packet["ns"] += 30_000_000
    payload = wire.LARGE_BODY if large else b"qualification"
    row = dict(start_ns=start, end_ns=packets[-1]["ns"]+10, datagrams=packets,
               client_exit=0, client_stdout="RESULT 69 " + payload.hex())
    if large:
        row["quiet_end_ns"] = 25_000_023
    return row


def fixture(case):
    return dict(port=5683, case=case, trial=leg(case), fresh=leg(None))


def campaign():
    peers = {k: dict(executable_sha256=f"{i:064x}", adapter="READY", observed_version="1",
                     expected_version="1") for i, k in enumerate(ls.STACKS, 1)}
    peers["aiocoap"]["bundled_adapter_source_sha256"] = "a"*64
    common = dict(implementations=peers, suite_checkout={}, coaptic_checkout={}, environment={})
    receipt = ls.identity(common)
    data = dict(policy=ls.POLICY, sources=ls.sources(), identity=receipt, post=receipt,
                environment={}, runner="1"*40, rows=[])
    for i, (case, client, server) in enumerate(ls.coverage()):
        row = fixture(case)
        # Intentionally repeat the wire data. Only the final hop varies.
        for phase in ("trial", "fresh"):
            row[phase]["datagrams"][-1]["ns"] += i
            row[phase]["end_ns"] += i
        row.update(client=client, server=server, outcome=ls.grade(row))
        data["rows"].append(row)
    return data, common


def stop_row(historical=False):
    row = fixture(ls.STALE)
    leg = row["trial"]
    leg["datagrams"] = leg["datagrams"][:12]
    leg.pop("client_exit")
    leg.pop("client_stdout")
    leg["error"] = ls.EARLY_EXIT
    if historical:
        leg.pop("quiet_end_ns")
    else:
        leg.update(alive_before_ns=22, client_exit=1, exit_observed_ns=25_000_025,
                   client_diagnostic="block-number-mismatch-2-0", stdout_class="none")
    return row


class StopReceipt(unittest.TestCase):
    def test_old_prefix_kept_partial(self):
        row = stop_row(True)
        self.assertEqual(ls.grade(row, True),
                         dict(status="PARTIAL", fault_reached=True, recovery="PASS", useful=1))
        with self.assertRaises(ValueError):
            ls.grade(row)
        with self.assertRaises(ValueError):
            ls.grade(stop_row(), True)

    def test_stop_and_fresh_receipt(self):
        self.assertEqual(ls.grade(stop_row()),
                         dict(status="FAIL", fault_reached=True, recovery="PASS", useful=1))

    def test_stop_diagnostics_are_bounded(self):
        import io
        from unittest.mock import Mock
        private = "synthetic-private-path"
        child = Mock(stdout=io.StringIO(""), stderr=io.StringIO(
            private + " Block number mismatch: expected 2, got 0"))
        child.poll.return_value = 1
        trial = {}
        with self.assertRaisesRegex(ValueError, ls.EARLY_EXIT):
            ls.check_stop(child, trial, 0, 22)
        self.assertEqual(trial["client_exit"], 1)
        self.assertEqual(trial["client_diagnostic"], "block-number-mismatch-2-0")
        self.assertNotIn(private, str(trial))
        self.assertEqual(ls.diagnostic("a"*4097), "over-limit")
        self.assertEqual(ls.diagnostic(private), "other")
        child.poll.return_value = None
        alive = {}
        ls.check_stop(child, alive, 0, 22)
        self.assertFalse(alive)

    def test_stop_mutations(self):
        for edit in (
            lambda leg: leg.update(client_exit=True),
            lambda leg: leg.update(client_exit=2**32),
            lambda leg: leg.update(alive_before_ns=21),
            lambda leg: leg.update(exit_observed_ns=25_000_022),
            lambda leg: leg.update(quiet_end_ns=24),
            lambda leg: leg.update(client_diagnostic="synthetic text"),
            lambda leg: leg.update(stdout_class="unexpected"),
            lambda leg: leg.update(client_stdout="RESULT 69 00"),
            lambda leg: leg.pop("exit_observed_ns"),
        ):
            row = stop_row()
            edit(row["trial"])
            with self.assertRaises(ValueError):
                ls.grade(row)

    def test_changed_prefix(self):
        for old in (False, True):
            for edit in (
                lambda packets: packets.pop(),
                lambda packets: packets[0].update(local_port=4444),
                lambda packets: packets[2].update(hex=packets[6]["hex"]),
                lambda packets: packets[9].update(hex=packets[1]["hex"]),
                lambda packets: packets[10].update(hex=packets[6]["hex"]),
                lambda packets: packets[10].update(hex=packets[10]["hex"][:-2]+"00"),
                lambda packets: packets[11].update(hex=packets[7]["hex"]),
                lambda packets: packets[11].update(direction="server-to-relay"),
            ):
                row = stop_row(old)
                edit(row["trial"]["datagrams"])
                with self.assertRaises((ValueError, wire.Mismatch)):
                    ls.grade(row, old)


class LinkSchedule(unittest.TestCase):
    def test_unique_timed_traces_allow_repeated_wire_bytes(self):
        data, common = campaign()
        totals = ls.verify(data, common)
        self.assertEqual(sum(t["useful"] for t in totals.values()), 120)

    def test_copied_trials_and_recoveries(self):
        for phase in ("trial", "fresh"):
            with self.subTest(phase=phase):
                data, common = campaign()
                first, next_row = data["rows"][:2]
                copied = copy.deepcopy(first[phase])
                copied["start_ns"] += 100
                copied["end_ns"] += 100
                for packet in copied["datagrams"]:
                    packet["ns"] += 100
                    packet["local_port"] += 10
                next_row[phase] = copied
                self.assertEqual(ls.grade(next_row), next_row["outcome"])
                with self.assertRaisesRegex(ValueError, "reused timed datagram trace"):
                    ls.verify(data, common)

    def test_three_captures_cannot_cover_sixty_pairs(self):
        data, common = campaign()
        for i, row in enumerate(data["rows"]):
            source = data["rows"][i - i % 20]
            row.update(trial=source["trial"], fresh=source["fresh"])
        with self.assertRaisesRegex(ValueError, "reused timed datagram trace"):
            ls.verify(data, common)

    def test_zero_runner(self):
        data, common = campaign()
        data["runner"] = "0"*40
        with self.assertRaisesRegex(ValueError, "missing runner source"):
            ls.verify(data, common)

    def test_profiles(self):
        self.assertEqual(len(set(ls.coverage())), 60)
        for case in ls.POLICY["cases"]:
            with self.subTest(case=case):
                self.assertEqual(ls.grade(fixture(case)),
                                 dict(status="PASS", fault_reached=True, recovery="PASS", useful=2))

    def test_reject_trace_edits(self):
        for case, edit in (
            (ls.REQUEST, lambda t: t[0].update(ns=1_999_999_999)),
            (ls.REQUEST, lambda t: t[0].update(peer_port=5500)),
            (ls.RESPONSE, lambda t: t[2].update(hex="60000000")),
            (ls.RESPONSE, lambda t: t[1].update(direction="client-to-relay")),
            (ls.RESPONSE, lambda t: t[4].update(local_port=4000)),
            (ls.STALE, lambda t: t[11].update(hex=t[7]["hex"])),
            (ls.STALE, lambda t: t[11].update(direction="server-to-relay")),
            (ls.STALE, lambda t: t[11].update(ns=24)),
            (ls.STALE, lambda t: t.pop(11)),
            (ls.STALE, lambda t: t[20].update(hex=t[17]["hex"])),
        ):
            with self.subTest(case=case, edit=edit):
                row = fixture(case)
                edit(row["trial"]["datagrams"])
                with self.assertRaises((ValueError, wire.Mismatch)):
                    ls.grade(row)

    def test_reject_false_recovery(self):
        for edit in (
            lambda row: row["fresh"].update(client_exit=False),
            lambda row: row["fresh"].update(client_stdout="RESULT 69 00"),
            lambda row: row["fresh"].update(start_ns=1),
            lambda row: row.update(port=5000),
            lambda row: row["trial"].update(quiet_end_ns=20),
            lambda row: row["trial"].update(end_ns=20),
            lambda row: row["trial"].update(client_stdout="RESULT 69"),
            lambda row: row["trial"].update(error="unreviewed"),
        ):
            row = fixture(ls.STALE)
            edit(row)
            with self.assertRaises(ValueError):
                ls.grade(row)

    def test_reused_relay(self):
        row = fixture(ls.REQUEST)
        for packet in row["fresh"]["datagrams"]:
            packet["local_port"] -= 2
        with self.assertRaises(ValueError):
            ls.grade(row)

    def test_pre_fault_failure(self):
        row = fixture(ls.STALE)
        packets = row["trial"]["datagrams"][:5]
        packets[-1]["hex"] = packets[-1]["hex"][:8] + packets[0]["hex"][8:-2] + "1a"
        row["trial"] = dict(datagrams=packets, start_ns=0, end_ns=50,
                            error="Block2 request must clear M")
        self.assertEqual(ls.grade(row), dict(status="FAIL", fault_reached=False, recovery="PASS", useful=1))
        packets[-1]["hex"] = packets[-1]["hex"][:-2] + "12"
        with self.assertRaises(ValueError):
            ls.grade(row)


if __name__ == "__main__":
    unittest.main()
