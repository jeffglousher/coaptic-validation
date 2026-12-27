"""Synthetic UDP transcripts for the frozen server schedule. No peers are launched."""
from copy import deepcopy
import gzip
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

import server_soak as runner
import soak_audit as audit
import wire

PEERS = runner.PEERS
IMAGES = {k: str(i + 1) * 64 for i, k in enumerate(PEERS)}
WORKERS = {k: dict(port=20000+i, pid=100+i, launcher=100+i, image=IMAGES[k], created=42.5)
           for i, k in enumerate(PEERS)}


def packets(index, mid, large, abandon=False, recovery=False):
    events = []
    port = (40000 if recovery else 30000) + index
    for offset in range(16 if large and not abandon else 1):
        tag = (mid + offset).to_bytes(2, "big")
        options = wire.block2_option(offset, False, 2, previous=11) if large else b""
        request = wire.request("large" if large else "test", mid=tag, token=tag, extra_options=options)
        body, response = b"qualification", b""
        if large:
            body = wire.LARGE_BODY[offset*64:(offset+1)*64]
            response = b"\x41E\x81*" + wire.block2_option(offset, offset < 15, 2, previous=12)
        answer = wire.response(wire.ACK, 69, tag, tag, body, response)
        for direction, data in (("reference-to-server", request), ("server-to-reference", answer)):
            events.append(dict(direction=direction, local_port=port, peer_port=20000+index, hex=data.hex()))
    return events


def period(i):
    sample = dict(cpu_seconds=i, private=1024, rss=1024, peak_wset=2048)
    result = {k: dict(before=sample.copy(), after=sample.copy(), reads=[]) for k in PEERS}
    clock = i * runner.PERIOD
    for j, (second, stage, large) in enumerate(runner.slots()):
        clock = max(clock, i * runner.PERIOD + second * 10**9)
        for position in range(len(PEERS)):
            index = (i + j + position) % len(PEERS)
            data = packets(index, 1 + i*512 + j*16, large, stage == "abandon", stage == "recovery")
            result[PEERS[index]]["reads"].append(dict(
                stage=stage, blockwise=large, start_ns=clock, elapsed_ns=10000, datagrams=data))
            clock += 10000
    return result


def current_period():
    result = period(0)
    for k, entry in result.items():
        entry["owner"] = {field: WORKERS[k][field] for field in ("pid", "created", "port")}
    return result


class ServerSoak(unittest.TestCase):
    def test_schedule_and_interrupted_prefix(self):
        self.assertEqual((runner.COUNT, runner.PERIOD), (60, 30_000_000_000))
        slots = list(runner.slots())
        self.assertEqual(slots[:20], [(i, "steady", False) for i in range(20)])
        self.assertEqual(slots[20:], [(20, "burst", True)] * 4 +
                         [(21, "abandon", True), (28, "recovery", True), (29, "recovery", False)])
        rows = [current_period()]
        self.assertIsNone(audit.grade(rows, runner.PERIOD, workers=WORKERS, partial=True))
        with self.assertRaises(ValueError):
            audit.grade(rows, runner.PERIOD, workers=WORKERS)

    def test_cross_peer_and_incomplete_evidence(self):
        source = current_period()
        for change in (
            lambda r: r["owner"].update(pid=WORKERS[PEERS[1]]["pid"]),
            lambda r: r["reads"].pop(),
            lambda r: r["reads"][0].update(start_ns=False),
            lambda r: r["reads"][1].update(start_ns=10),
            lambda r: r["reads"][0].update(datagrams=source[PEERS[1]]["reads"][0]["datagrams"]),
            lambda r: r["reads"][20]["datagrams"][3].update(hex=r["reads"][20]["datagrams"][1]["hex"]),
            lambda r: r["reads"][24]["datagrams"].append(r["reads"][24]["datagrams"][0]),
            lambda r: r["reads"][25].update(datagrams=packets(0, 401, True)),
            lambda r: r["after"].update(cpu_seconds=float("nan")),
            lambda r: r["after"].update(private=True),
        ):
            data = deepcopy(source)
            change(data[PEERS[0]])
            with self.subTest(change=change), self.assertRaises((ValueError, wire.Mismatch)):
                audit.grade([data], runner.PERIOD, workers=WORKERS, partial=True)

    def test_frozen_limits_apply_independently(self):
        rows = [period(i) for i in range(runner.COUNT)]
        rows[1][PEERS[0]]["after"]["private"] += runner.POLICY["growth_bytes"] + 1
        rows[2][PEERS[1]]["reads"][25].update(error="timeout", datagrams=[])
        rows[-1][PEERS[-1]]["reads"][-1].update(elapsed_ns=runner.POLICY["service_ns"] + 1)
        results = audit.grade(rows, runner.COUNT * runner.PERIOD)
        self.assertEqual([results[k]["status"] for k in PEERS], ["FAIL", "FAIL", "PASS", "PASS", "FAIL"])
        self.assertEqual(results[PEERS[1]]["recovered"], 119)
        self.assertEqual(results[PEERS[-1]]["slow"], 1)
        for key in PEERS[2:4]:
            self.assertEqual([results[key][k] for k in ("verified", "blocks", "abandoned", "recovered")],
                             [1560, 300, 60, 120])

    def test_launcher_does_not_own_worker_counters(self):
        launcher, child = Mock(), Mock()
        launcher.children.return_value = [child]
        launcher.net_connections.return_value = []
        conn = Mock()
        conn.laddr.port, conn.laddr.ip = 4321, "127.0.0.1"
        child.net_connections.return_value = [conn]
        with patch.object(runner.psutil, "Process", return_value=launcher):
            self.assertIs(runner.owner(100, 4321), child)
            launcher.net_connections.return_value = [conn]
            with self.assertRaises(ValueError):
                runner.owner(100, 4321)

    def test_prefix_and_digest(self):
        with TemporaryDirectory() as folder:
            path = Path(folder)
            plan = dict(policy=runner.POLICY, hashes=IMAGES, script="f"*64, source="a"*40,
                        suite=dict(commit="b"*40, dirty=False), core=dict(candidate_commit="c"*40, dirty=False))
            (path / "plan.json").write_text(json.dumps(plan))
            epoch = path / "00.json.gz"
            epoch.write_bytes(gzip.compress(json.dumps(period(0)).encode()))
            pin = audit.fingerprint(path)
            report = audit.replay(path, pin, legacy=True)
            self.assertEqual((report["state"], report["periods"], report["rows"]), ("PARTIAL", 1, {}))
            with self.assertRaises(ValueError):
                audit.replay(path, pin)
            epoch.rename(path / "01.json.gz")
            with self.assertRaisesRegex(ValueError, "digest"):
                audit.replay(path, pin, legacy=True)
            with self.assertRaisesRegex(ValueError, "noncontiguous"):
                audit.replay(path, audit.fingerprint(path), legacy=True)

    def test_invalid_receipt_fields(self):
        with self.assertRaises(ValueError):
            audit.parse(b'{"status": "FAIL", "status": "PASS"}')
        with self.assertRaises(ValueError):
            audit.epoch(gzip.compress(b" " * (1024**2 + 1)))
        with self.assertRaises(ValueError):
            audit.worker_map({"workers.json": json.dumps(WORKERS)}, {"hashes": dict.fromkeys(PEERS, "0"*64)})

    def test_changed_budgets_and_ownership(self):
        receipt = dict(policy=runner.POLICY.copy(), hashes=IMAGES, script="1"*64, source="2"*40,
                       suite=dict(commit="3"*40, dirty=False), core=dict(candidate_commit="4"*40, dirty=False))
        audit.identities(receipt)
        receipt["policy"]["service_ns"] += 1
        with self.assertRaisesRegex(ValueError, "budgets"):
            audit.identities(receipt)
        for field in ("pid", "port", "launcher"):
            workers = deepcopy(WORKERS)
            workers["aiocoap"][field] = workers["libcoap"][field]
            with self.subTest(field=field), self.assertRaises(ValueError):
                audit.worker_map({"workers.json": json.dumps(workers)}, {"hashes": IMAGES})

    def test_diagnostics_and_failed_finish(self):
        with TemporaryDirectory() as folder:
            path = Path(folder)
            source = path / "preflight"
            source.write_bytes(b"{}")
            output = path / "trial"
            output.mkdir()

            def save(name, value):
                (output / name).write_text(json.dumps(value))

            preflight = dict(hashes=IMAGES, adapter="e"*64, versions=dict.fromkeys(PEERS, "v1"),
                             suite=dict(commit="3"*40, dirty=False), core=dict(candidate_commit="4"*40, dirty=False))
            drivers = runner.sources()
            receipt = dict(preflight, policy=runner.POLICY, capture=runner.b.digest(source),
                           source="2"*40, drivers=drivers, script=drivers["server_soak.py"], scheduled=60)
            finish = dict(adapter="e"*64, hashes=IMAGES, duration_ns=60*runner.PERIOD,
                          alive=dict.fromkeys(PEERS, True))
            save("plan.json", receipt)
            save("finish.json", finish)
            save("workers.json", WORKERS)
            save("diagnostics.json", {k: ({"server_stderr": "warning"} if k != PEERS[2] else {})
                                      for k in PEERS})
            for i in range(60):
                (output / f"{i:02}.json.gz").write_bytes(gzip.compress(b"{}"))

            def replay():
                return audit.replay(output, audit.fingerprint(output), common=source)

            rows = {k: dict(status="FAIL" if k == PEERS[0] else "PASS") for k in PEERS}
            with patch.object(audit, "preflight", return_value=preflight), \
                    patch.object(audit, "grade", return_value=rows):
                checked = replay()["rows"]
                self.assertEqual([checked[k]["status"] for k in PEERS],
                                 ["FAIL", "PARTIAL", "PASS", "PARTIAL", "PARTIAL"])
                finish["alive"][PEERS[0]] = 1
                save("finish.json", finish)
                with self.assertRaisesRegex(ValueError, "live server"):
                    replay()
                receipt["scheduled"] = 1
                save("plan.json", receipt)
                with self.assertRaisesRegex(ValueError, "length"):
                    replay()
