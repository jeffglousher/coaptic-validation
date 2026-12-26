"""Exercise the sender and receiver obligations independently."""

from copy import deepcopy
import unittest

import benchmark
import interruption as gap
import wire


def request(number, more=False):
    return wire.request("large", mid=(100 + number).to_bytes(2, "big"),
                        extra_options=wire.block2_option(number, more, 2, previous=11))


def sample(*, first=False, second=False, restart=False):
    def sent(data):
        return dict(local_port=50100, peer_port=50101, direction="client-to-reference", hex=data.hex())

    def exchange(number, more):
        raw = request(number, more)
        body = wire.LARGE_BODY[number * 64:(number + 1) * 64]
        reply = wire.response(wire.ACK, 69, raw[2:4], wire.REQUEST_TOKEN, body,
                              wire.block2_option(number, number < 15, 2))
        return [sent(raw), dict(sent(reply), direction="reference-to-client")]

    dropped = request(1, second)
    fresh = dict(datagrams=[], blocks=16, client_exit=0, client_stdout="RESULT 69 " + wire.LARGE_BODY.hex())
    for i in range(16):
        fresh["datagrams"].extend(exchange(i, restart and i == 1))
    client = dict(datagrams=exchange(0, first) + [sent(dropped), sent(dropped)],
                  discard_ns=[500_000, 2_100_000_000], exit=1, stdout="", exit_ns=3_000_000_000,
                  gap_ns=16_100_000_000, recovery_ns=200_000_000, restart=fresh)
    return dict(client=client, server=dict(recovery_ns=50_000_000))


class InterruptionTests(unittest.TestCase):
    def test_strict_sender_and_receiver_fields(self):
        raw = request(1, True)
        with self.assertRaisesRegex(wire.Mismatch, "must clear M"):
            benchmark.check_request(raw, gap.CASE)
        received = benchmark.check_request(raw, gap.CASE, receiver=True)
        self.assertEqual(received.block2_fields, (1, False, 2))
        self.assertEqual(received.options[-1], (23, bytes([0x1a])))
        for bad in (raw[:-1] + bytes([0x1f]), raw + bytes([1, 2]), raw + b"\xffx"):
            with self.subTest(bad=bad), self.assertRaises(wire.Mismatch):
                benchmark.check_request(bad, gap.CASE, receiver=True)

    def test_sender_error_is_preserved_at_each_phase(self):
        self.assertEqual(gap.grade(sample(), "client"), {"status": "PASS"})
        for phase in ("first", "second", "restart"):
            row = sample(**{phase: True})
            original = deepcopy(row)
            with self.subTest(phase=phase):
                self.assertEqual(gap.client_diagnostics(row),
                                 dict(interruption=dict(verified=True), restart=dict(verified=True)))
                self.assertEqual(gap.grade(row, "client"),
                                 dict(status="FAIL", reason="Block2 request must clear M"))
                self.assertEqual(row, original)

    def test_missing_retry_does_not_hide_restart(self):
        row = sample(second=True, restart=True)
        row["client"]["datagrams"].pop()
        row["client"]["discard_ns"].pop()
        diagnostics = gap.client_diagnostics(row)
        self.assertEqual(diagnostics["interruption"], dict(verified=False, reason="missing or mistimed retry"))
        self.assertTrue(diagnostics["restart"]["verified"])
        self.assertEqual(gap.grade(row, "client")["status"], "FAIL")

    def test_retry_must_be_identical_even_when_m_is_ignored(self):
        row = sample(second=True)
        row["client"]["datagrams"][-1]["hex"] = request(1).hex()
        self.assertEqual(gap.client_diagnostics(row)["interruption"],
                         dict(verified=False, reason="changed retry"))

    def test_restart_requires_wire_receipt_and_budget(self):
        for change in (lambda x: x.update(recovery_ns=5_000_000_001),
                       lambda x: x.update(gap_ns=16_000_000_000),
                       lambda x: x["restart"].update(client_stdout="RESULT 69"),
                       lambda x: x["restart"]["datagrams"].pop(),
                       lambda x: x["restart"]["datagrams"][2].update(hex=request(2, True).hex()),
                       lambda x: x["restart"]["datagrams"][3].update(hex=request(1, True).hex())):
            row = sample()
            change(row["client"])
            with self.subTest(change=change):
                self.assertFalse(gap.client_diagnostics(row)["restart"]["verified"])
                self.assertEqual(gap.grade(row, "client")["status"], "FAIL")

    def test_recomputed_seal_does_not_validate_claims_or_copies(self):
        rows = {}
        for i, name in enumerate(gap.PEERS):
            row = sample()
            for phase in (row["client"], row["client"]["restart"]):
                for packet in phase["datagrams"]:
                    packet["local_port"] += 2 * i
            row["server"].update(datagrams=[], gap_ns=0)
            row["sha256"] = name
            row["grades"] = {role: gap.grade(row, role) for role in ("client", "server")}
            row["diagnostics"] = gap.client_diagnostics(row)
            rows[name] = row
        common = dict(implementations={k: dict(executable_sha256=k) for k in rows})
        campaign = dict(rows=rows, policy=gap.POLICY)
        gap.verify(gap.seal(campaign), common)
        for change in (lambda r: r.pop("diagnostics"),
                       lambda r: r["diagnostics"]["restart"].update(verified=False),
                       lambda r: r["diagnostics"]["restart"].update(verified=1),
                       lambda r: r["client"].update(restart=deepcopy(rows[gap.PEERS[1]]["client"]["restart"]))):
            changed = deepcopy(campaign)
            change(changed["rows"][gap.PEERS[0]])
            with self.subTest(change=change), self.assertRaises(ValueError):
                gap.verify(gap.seal(changed), common)
