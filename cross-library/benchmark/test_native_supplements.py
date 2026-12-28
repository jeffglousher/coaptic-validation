"""Synthetic controls for the optional matched-image schedules."""
from copy import deepcopy
import unittest

import interruption as gap
import native_supplements as extra
from test_interruption import sample
import wire


def document():
    row = sample()
    server = row["server"]
    server.update(gap_ns=16_080_000_000, datagrams=[dict(local_port=41000, peer_port=41001,
                                                         direction="reference-to-server", hex="01")])
    workers = [dict(role=role, at=stamp, pid=i + 1, created=1.0 + i, port=port)
               for i, (role, stamp, port) in enumerate([("server", 1_000_000, 41001),
                                                       ("client", 40_000_000, 50101),
                                                       ("restart", 16_200_000_000, 50101)])]
    return dict(start=1, workers=workers, end=17_000_000_000, row=row)


def schedules():
    rows = []
    images = {k: dict(files=[str(i) * 64], version="1") for i, k in enumerate(gap.PEERS)}
    for case, role in sorted(extra.PROFILES):
        for k in gap.PEERS:
            rows.append(dict(cell=dict(case=case, role=role, actor=k, id=len(rows), clean="NOT TESTED",
                                       server="", version="1", disposition="Recorded")))
    runs = [{(k, role): dict(status="PASS") for role in ("client", "server") for k in images}
            for _ in range(2)]
    soak = dict(state="COMPLETE", policy=dict(id="R-SERVER-1800"), periods=60,
                peers={k: dict(version="1", image=image["files"][0], datagrams=100,
                               verdict=dict(status="PASS")) for k, image in images.items()})
    return rows, images, runs, soak


class Outage(unittest.TestCase):
    def test_feasible_interval(self):
        d = document()
        self.assertGreater(extra.windows(d), 0)
        d["workers"][2]["at"] = 16_000_000_000
        with self.assertRaisesRegex(ValueError, "impossible"):
            extra.windows(d)

    def test_reused_phase_and_overlapping_owners(self):
        d = document()
        owners, traces = set(), set()
        extra.track(d, owners, traces)
        for workers, packets in ((owners, set()), (set(), traces)):
            with self.assertRaisesRegex(ValueError, "reused"):
                extra.track(d, workers, packets)
        for field, value in (("pid", 2), ("port", 50101)):
            bad = deepcopy(d)
            bad["workers"][0][field] = value
            if field == "port":
                bad["row"]["server"]["datagrams"][0]["peer_port"] = value
            with self.assertRaisesRegex(ValueError, "overlapping"):
                extra.track(bad, set(), set())

    def test_receiver_policy_at_first_request(self):
        row = sample(first=True)
        with self.assertRaisesRegex(wire.Mismatch, "clear M"):
            extra.client_result(row, False)
        row["diagnostics"] = gap.client_diagnostics(row)
        self.assertEqual(extra.client_result(row, True)["restart_bytes"], 1024)
        self.assertEqual(gap.grade(row, "client")["status"], "FAIL")

    def test_reference_encoding(self):
        row = sample()
        packet = row["client"]["restart"]["datagrams"][13]
        raw = bytes.fromhex(packet["hex"])
        header = 4 + (raw[0] & 15)
        self.assertEqual(raw[header:header+2], b"\xd1\x0a")
        packet["hex"] = (raw[:header] + b"\xd2\x0a\x00" + raw[header+2:]).hex()
        # Same semantic option. The reference never sent the longer encoding.
        gap.verify_restart(row["client"], receiver=True)
        with self.assertRaisesRegex(ValueError, "reference response"):
            extra.client_result(row, False)

    def test_both_restart_outcomes_keep_sender_failure(self):
        row = sample(second=True, restart=True)
        client = row["client"]
        client["discard_ns"].pop()
        client["datagrams"].pop()
        early = deepcopy(row)
        first = early["client"]
        first["restart"] = dict(blocks=1, datagrams=first["restart"]["datagrams"][:3])
        first["restart_error"] = "Block2 request must clear M"
        self.assertIsNone(extra.client_result(early, False)["restart_bytes"])
        with self.assertRaises(ValueError):
            extra.client_result(early, True)
        row["diagnostics"] = gap.client_diagnostics(row)
        result = extra.client_result(row, True)
        self.assertEqual((result["retries"], result["restart_bytes"]), (0, 1024))
        self.assertEqual(result["restart_m"], [1])
        for item in (early, row):
            self.assertEqual(gap.grade(item, "client")["status"], "FAIL")
        row["diagnostics"]["interruption"]["verified"] = True
        with self.assertRaisesRegex(ValueError, "diagnostics"):
            extra.client_result(row, True)

    def test_failure_does_not_hide_corrupt_retry(self):
        row = sample(second=True)
        self.assertEqual(extra.client_result(row, False)["retries"], 1)
        client = row["client"]
        client["datagrams"][-1]["hex"] = client["datagrams"][0]["hex"]
        with self.assertRaisesRegex(ValueError, "retry"):
            extra.client_result(row, False)


class Attribution(unittest.TestCase):
    def test_single_position_per_role_with_disagreement(self):
        rows, images, runs, soak = schedules()
        for state, status in (("Recorded", "BLOCKED"), ("Recorded", "FAIL"), ("Open", "NOT TESTED")):
            rows.append(dict(cell=dict(id=len(rows), case="OTHER", role="client",
                                       clean=status, disposition=state)))
        runs[1]["coaptic", "client"] = dict(status="FAIL")
        original = deepcopy(rows)
        counts, checks, outside = extra.join(rows, images, runs, soak)
        self.assertEqual(counts, dict(clean=1, recorded=17, remaining=1, additional=15))
        self.assertEqual(outside, [15])
        self.assertEqual(checks["0"]["status"], "Mixed")
        self.assertEqual(rows, original)

    def test_wrong_worker_image(self):
        inputs = schedules()
        inputs[3]["peers"]["aiocoap"]["child_image"] = "a" * 64
        with self.assertRaisesRegex(ValueError, "endurance image"):
            extra.join(*inputs)

    def test_wrong_endpoint_or_execution(self):
        for field, value in (("clean", "PASS"), ("server", "coap-rs"), ("version", "2"),
                             ("role", "server"), ("disposition", "Open"), ("id", False)):
            inputs = schedules()
            inputs[0][0]["cell"][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                extra.join(*inputs)

    def test_absent_role_or_run(self):
        for mutate in (lambda r, s: r.pop(), lambda r, s: r[1].pop(("libcoap", "server")),
                       lambda r, s: s["peers"].pop("go-coap"), lambda r, s: s.update(state="PARTIAL")):
            inputs = schedules()
            mutate(*inputs[2:])
            with self.assertRaises(ValueError):
                extra.join(*inputs)
