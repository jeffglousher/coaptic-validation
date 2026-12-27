"""Exercise the sender and receiver obligations independently."""

from copy import deepcopy
import unittest

import benchmark
import replay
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
        changed = deepcopy(campaign)
        changed["policy"]["seconds"] = float(gap.POLICY["seconds"])
        with self.assertRaises(ValueError):
            gap.verify(gap.seal(changed), common)
        changed = deepcopy(campaign)
        changed["digests"]["extra"] = "unused"
        with self.assertRaises(ValueError):
            gap.verify(changed, common)
        for change in (lambda r: r["server"].update(gap_ns=False),
                       lambda r: r["client"].update(exit_ns=None),
                       lambda r: r["client"]["restart"].update(client_exit=False)):
            changed = deepcopy(campaign)
            row = changed["rows"][gap.PEERS[0]]
            change(row)
            row["grades"] = {role: gap.grade(row, role) for role in ("client", "server")}
            row["diagnostics"] = gap.client_diagnostics(row)
            with self.subTest(change=change), self.assertRaises(ValueError):
                gap.verify(gap.seal(changed), common)
        for change in (lambda r: r.pop("diagnostics"),
                       lambda r: r["diagnostics"]["restart"].update(verified=False),
                       lambda r: r["diagnostics"]["restart"].update(verified=1),
                       lambda r: r["client"].update(restart=deepcopy(rows[gap.PEERS[1]]["client"]["restart"]))):
            changed = deepcopy(campaign)
            change(changed["rows"][gap.PEERS[0]])
            with self.subTest(change=change), self.assertRaises(ValueError):
                gap.verify(gap.seal(changed), common)

    def test_typed_interruption_and_restart_evidence(self):
        for phase, change in (
            ("interruption", lambda x: x.update(exit_ns=3e9)),
            ("interruption", lambda x: x.update(stdout=None)),
            ("interruption", lambda x: x.update(stdout=False)),
            ("restart", lambda x: x.update(gap_ns=16.1e9)),
            ("restart", lambda x: x.update(recovery_ns=True)),
            ("restart", lambda x: x["restart"].update(client_exit=False)),
            ("restart", lambda x: x["restart"].update(blocks=16.0)),
            ("restart", lambda x: x["restart"].update(client_stdout=None)),
        ):
            row = sample()
            change(row["client"])
            with self.subTest(phase=phase, change=change):
                self.assertEqual(gap.grade(row, "client")["status"], "FAIL")
                phases = gap.client_diagnostics(row)
                self.assertEqual([k for k, v in phases.items() if not v["verified"]], [phase])

    def test_restart_needs_integer_server_duration(self):
        for duration in (False, 1.5, -1, 0):
            row = sample()
            row["server"]["recovery_ns"] = duration
            with self.subTest(duration=duration):
                self.assertFalse(gap.client_diagnostics(row)["restart"]["verified"])
                self.assertEqual(gap.grade(row, "client")["status"], "FAIL")

    def test_relay_drop_and_process_result_have_integer_receipts(self):
        request = wire.request("test")
        reply = wire.response(wire.ACK, 69, request[2:4], wire.REQUEST_TOKEN, b"ok")

        def event(src, dst, payload):
            edge = 50110 if "client" in (src, dst) else 50120
            return dict(direction=src + "-to-" + dst, local_port=edge, peer_port=edge+1,
                        hex=payload.hex())

        obs = dict(datagrams=[event("client", "relay", request)] * 2 + [
            event("relay", "server", request), event("server", "relay", reply),
            event("relay", "client", reply)],
            elapsed_ms=2001, request_retry_ms=2000, dropped_request=1,
            fault="Relay dropped CON request 1 before forwarding.",
            client_exit=0, client_stdout="RESULT 69 6f6b")
        case = dict(kind="pair-loss", path="test", code=69, body="ok")
        replay.replay_udp("pair", case, obs)
        for update in (dict(dropped_request=True), dict(dropped_request=1.0),
                       dict(elapsed_ms=2001.0), dict(client_exit=False), dict(client_exit=0.0)):
            with self.subTest(update=update), self.assertRaises(ValueError):
                replay.replay_udp("pair", case, dict(obs, **update))

    def test_vector_exit_requires_an_integer_for_both_roles(self):
        case = dict(id="S-OSCORE-KAT", kind="oscore-c1", expected_client=["fixture"],
                    expected_server=["fixture"])
        obs = dict(vector="RFC 8613 Appendix C.1", elapsed_ms=1, exit=0,
                   stdout="OSCORE-C1 fixture", datagrams=[])
        for role in ("client", "server"):
            replay.replay_pass(case, dict(role=role, observed=obs))
            for code in (False, 0.0):
                with self.subTest(role=role, code=code), self.assertRaises(ValueError):
                    replay.replay_pass(case, dict(role=role, observed=dict(obs, exit=code)))
