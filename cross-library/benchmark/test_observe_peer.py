"""Adversarial synthetic traces, excluded from measured P-OBSERVE rows."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import tempfile
import unittest

import check_observe
import observe_peer as obs


def client():
    trace = []
    clock = 1
    for action, value in (
        ("rx", "4201715690316057636f756e746572"),
        ("tx", "62457156903163fffffeff30"),
        ("app", "INITIAL 69 9031 16777214 30"),
        ("tx", "42452e01903163ffffffff31"),
        ("rx", "60002e01"),
        ("app", "UPDATE 69 9031 16777215 31"),
        ("tx", "42452e02903163fffffdff39"),
        ("rx", "60002e02"),
        ("quiet", obs.GUARD),
        ("tx", "42452e03903160ff32"),
        ("rx", "60002e03"),
        ("app", "UPDATE 69 9031 0 32"),
        ("app", "CANCEL 2"),
        ("quiet", obs.GUARD),
        ("tx", "42452e0490316101ff33"),
        ("rx", "60002e04"),
        ("tx", "42452e0590316102ff34"),
        ("rx", "70002e05"),
        ("quiet", obs.QUIET),
        ("command", "READ"),
        ("rx", "420171579032b7636f756e746572"),
        ("tx", "624571579032ff34"),
        ("app", "FINAL 69 9032 None 34"),
        ("app", "COUNT 2"),
        ("exit", "0"),
    ):
        elapsed = value if action == "quiet" else 1000
        trace.append(dict(action=action, peer=29000, start=clock, elapsed=elapsed,
                          value="" if action == "quiet" else value))
        clock += elapsed
    return dict(port=29001, peer=29000, trace=trace)


def server():
    trace = []
    clock = 1
    for step in (
        "S41010040b16057636f756e746572", "R61450040b160ff30",
        "s41020041b0b7636f756e746572", "r61440041b0",
        "R4145da32b16101ff31", "S6000da32",
        "s41020042b0b7636f756e746572", "r61440042b0",
        "R4145da33b16102ff32", "S6000da33",
        "S41010043b1610157636f756e746572", "R61450043b1ff32",
        "s41020044b0b7636f756e746572", "r61440044b0", "Q",
        "S41010045b26057636f756e746572", "R61450045b260ff33",
        "s41020046b0b7636f756e746572", "r61440046b0",
        "R4145da34b26101ff34", "S7000da34",
        "s41020047b0b7636f756e746572", "r61440047b0", "Q",
        "s41010048b3b7636f756e746572", "r61450048b3ff35",
    ):
        action = {"S": "send", "R": "receive", "Q": "quiet"}[step[0].upper()]
        watch = step[0].isupper()
        elapsed = obs.QUIET if action == "quiet" else 1000
        trace.append(dict(who="watch" if watch else "write", port=28000 if watch else 28001,
                          action=action, wire=step[1:], start=clock, elapsed=elapsed))
        clock += elapsed
    return dict(port=28002, trace=trace)


class CounterEvidence(unittest.TestCase):
    def test_reply_deadlines_start_at_dispatch(self):
        # Each notification shares the POST clock with the writer's ACK.
        for request, receipt, seconds in ((0, 1, 2), (2, 3, 2), (2, 4, 5), (6, 8, 5),
                                          (10, 11, 2), (15, 16, 2), (17, 19, 5), (24, 25, 2)):
            with self.subTest(receipt=receipt):
                row = server()
                events = row["trace"]
                end = events[receipt]["start"] + events[receipt]["elapsed"]
                shift = events[request]["start"] + seconds * obs.NS - end
                for event in events[receipt:]:
                    event["start"] += shift
                self.assertEqual(obs.server_result(row)["status"], "PASS")
                for event in events[receipt:]:
                    event["start"] += 1
                with self.assertRaisesRegex(AssertionError, "dispatch"):
                    obs.server_result(row)

    def campaign(self):
        rows = {}
        hashes = {}
        for i, (name, stack) in enumerate(check_observe.STACKS.items()):
            trace = server()["trace"]
            for event in trace:
                event["start"] += i * 15 * obs.NS
                event["port"] += i * 10
            # Same deterministic packet exchange, independently timed.
            trace[-1]["elapsed"] += i
            ready = dict(schema="coaptic-peer/2", event="ready", peer=name, stack=stack,
                         transport="udp", port=30000+i, libcoap_patch_sha256="none")
            hashes[name] = str(i+1) * 64
            rows[name] = dict(trace=trace, result=obs.counter.replay(trace), status="PASS",
                              ready=ready, sha256=hashes[name])
        return dict(rows=rows), hashes

    def test_relabelled_ports_and_shifted_clock_do_not_make_a_new_run(self):
        run, hashes = self.campaign()
        check_observe.verify(run, hashes)
        run["rows"]["libcoap"]["trace"][-1]["elapsed"] -= 1
        with self.assertRaisesRegex(AssertionError, "timing"):
            check_observe.verify(run, hashes)

    def test_process_trials_cannot_overlap(self):
        run, hashes = self.campaign()
        for event in run["rows"]["libcoap"]["trace"]:
            event["start"] -= 6 * obs.NS
        with self.assertRaisesRegex(AssertionError, "overlap"):
            check_observe.verify(run, hashes)

    def test_observe_values_are_integers(self):
        for name in check_observe.STACKS:
            for value in (False, 0.0):
                with self.subTest(name=name, value=value):
                    run, hashes = self.campaign()
                    run["rows"][name]["result"]["observe"][0] = value
                    with self.assertRaisesRegex(AssertionError, "grade"):
                        check_observe.verify(run, hashes)


class ObserveTests(unittest.TestCase):
    def test_rejection_distinguishes_first_and_second_con(self):
        row = client()
        verdict = obs.client_result(row)
        self.assertEqual(verdict["status"], "FAIL")
        self.assertEqual(verdict["post_cancel"], ["ACK", "RST"])
        row["trace"][15]["value"] = "70002e04"
        self.assertEqual(obs.client_result(row)["status"], "PASS")
        row["trace"][17]["value"] = "60002e05"
        self.assertEqual(obs.client_result(row)["status"], "FAIL")

    def test_cannot_invent_delivery_or_cancellation(self):
        for index, change in (
            (0, dict(value="420171569031b7636f756e746572")),
            (2, dict(value="INITIAL 69 9031 0 30")),
            (5, dict(value="UPDATE 69 9031 16777213 39")),
            (9, dict(value="42452e03903160ff31")),
            (12, dict(value="CANCEL 1")),
            (13, dict(elapsed=obs.GUARD - 1)),
            (15, dict(value="70002e05")),
            (17, dict(peer=29002)),
            (18, dict(elapsed=obs.QUIET - 1)),
            (18, dict(value="70002e05")),
            (20, dict(value="420171579031b7636f756e746572")),
            (22, dict(value="FINAL 69 9032 None 33")),
            (23, dict(value="COUNT 3")),
            (24, dict(value="1")),
        ):
            row = client()
            row["trace"][index].update(change)
            with self.subTest(index=index), self.assertRaises(ValueError):
                obs.client_result(row)

    def test_late_probe_or_overlapping_events(self):
        for delta in (-1, obs.GUARD + 1):
            row = client()
            for event in row["trace"][14:]:
                event["start"] += delta
            with self.assertRaises(ValueError):
                obs.client_result(row)

    def test_both_server_cancellations_need_proof(self):
        self.assertEqual(obs.server_result(server())["status"], "PASS")
        for index, change in (
            (8, dict(wire="4145da33b16101ff32")),
            (10, dict(wire="41010043b26057636f756e746572")),
            (14, dict(elapsed=obs.QUIET - 1)),
            (16, dict(wire="61450045b260ff32")),
            (20, dict(wire="6000da34")),
            (23, dict(wire="4145da35b26102ff35")),
            (25, dict(wire="61450048b3ff34")),
        ):
            row = server()
            row["trace"][index].update(change)
            with self.subTest(index=index), self.assertRaises((AssertionError, ValueError)):
                obs.server_result(row)

    def report(self):
        rows = dict(client=client(), server=server())
        last = rows["server"]["trace"][-1]
        # Exercise the exact boundary between the two sequential captures.
        shift = last["start"] + last["elapsed"] - rows["client"]["trace"][0]["start"]
        for event in rows["client"]["trace"]:
            event["start"] += shift
        rows["client"]["verdict"] = obs.client_result(rows["client"])
        rows["server"]["verdict"] = obs.server_result(rows["server"])
        report = dict(schema="observe-peer/1", policy=obs.POLICY, rows=rows, diagnostic=False,
                      finished="2026-12-12T00:00:00+00:00",
                      identity=dict(suite="1"*40, implementation=obs.PEER, version=obs.VERSION,
                                    sources=obs.sources(), os="synthetic", executable_sha256="2"*64,
                                    package_sha256=obs.PACKAGE_SHA256, python="synthetic",
                                    target="synthetic", dirty=False))
        return report

    def test_role_chronology(self):
        report = self.report()
        client_row = report["rows"]["client"]
        client_row["trace"][15]["value"] = "70002e04"
        client_row["verdict"] = obs.client_result(client_row)
        self.assertEqual(client_row["verdict"]["status"], "PASS")
        obs.verify(report)
        for shift in (-1, -10 * obs.NS):
            altered = deepcopy(report)
            for event in altered["rows"]["client"]["trace"]:
                event["start"] += shift
            with self.subTest(shift=shift), self.assertRaisesRegex(ValueError, "server.*client"):
                obs.verify(altered)
        reversed_roles = deepcopy(report)
        for event in reversed_roles["rows"]["server"]["trace"]:
            event["start"] += 20 * obs.NS
        with self.assertRaisesRegex(ValueError, "server.*client"):
            obs.verify(reversed_roles)

    def test_exact_capture_fields(self):
        for role, index, fields in (
            ("client", 0, dict(peer=29000.0)),
            ("client", 1, dict(error="timeout")),
            ("client", 15, dict(value="60 00 2e 04")),
            ("client", 17, dict(value="70002E05")),
            ("server", 14, dict(wire="  ")),
            ("server", 25, dict(error="timeout")),
        ):
            report = self.report()
            report["rows"][role]["trace"][index].update(fields)
            with self.subTest(fields=fields), self.assertRaises((AssertionError, ValueError)):
                obs.verify(report)

    def test_duplicate_member_in_pinned_trace(self):
        raw = json.dumps(self.report()).replace('"action": "rx"', '"action": "quiet", "action": "rx"', 1).encode()
        self.assertEqual(json.loads(raw), self.report())
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "ambiguous.json"
            path.write_bytes(raw)
            with self.assertRaisesRegex(ValueError, "duplicate"):
                obs.load_pinned(path, sha256(raw).hexdigest(), "1"*40)

    def test_pinned_report_rejects_promotions(self):
        report = self.report()
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "test.json"
            path.write_bytes(json.dumps(report).encode())
            digest = sha256(path.read_bytes()).hexdigest()
            self.assertEqual(obs.load_pinned(path, digest, "1"*40), report)
            with self.assertRaises(ValueError):
                obs.load_pinned(path, digest, "3"*40)
            with self.assertRaises(ValueError):
                obs.load_pinned(path, "4"*64, "1"*40)
        for change in (
            lambda r: r.update(diagnostic=True),
            lambda r: r["rows"].pop("server"),
            lambda r: r["identity"].update(dirty=True),
            lambda r: r["identity"].update(package_sha256="1"*64),
            lambda r: r["identity"].update(sources={}),
            lambda r: r["rows"]["client"]["verdict"].update(status="PASS"),
            lambda r: r["rows"]["server"]["verdict"]["result"].update(observe=[False, 1, 2]),
            lambda r: r["rows"]["client"]["trace"].append(None),
        ):
            altered = deepcopy(report)
            change(altered)
            with self.assertRaises(ValueError):
                obs.verify(altered)


if __name__ == "__main__":
    unittest.main()
