"""Negative controls for the Q-Block1 driver. No live endpoint required."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import q1_cancel as probe


def train(tag, shared=True):
    base = 1 if tag == b"A" else 11
    return [probe.wire.coap_message(
        3, base+i, bytes([base if shared else base+i]),
        [(11, b"sink"), (19, bytes([value])), (60, probe.mid(3000)), (292, tag)],
        probe.BODY[1024*i:1024*(i+1)], non=True)
        for i, value in enumerate((14, 30, 38))]


def cancelled(reply, shared=True):
    def step(action, tick, packet=None):
        if action in ("start", "fresh"):
            return train(b"A" if action == "start" else b"B", shared), []
        if action == "cancel":
            return [], ["CANCEL true"]
        if action == "take":
            return [], ["CANCELLED" if tick == 5 else "STORED"]
        if tick == 5000:
            return reply(packet), []
        return [], []
    return step


def pressure(release, *, late=False, bad_count=False, wrong_refusal=False):
    """Model either retention or deletion, independent of the supplied Reset."""
    writes = 0
    reported = set()

    def step(action, tick, packet=None, channel=0):
        nonlocal writes
        if channel == 1:
            if packet[0] == 0x70:
                return [], []
            n = writes + int(bad_count and tick == 14004)
            return [b"\x62\x45" + packet[2:6] + b"\xff" + n.to_bytes(4, "big")], []
        if tick in (5000, 14000) and tick not in reported:
            reported.add(tick)
            lanes = (1,) if release and not late and tick == 14000 else (0, 1)
            return [probe.report(probe.fragment(k, 0), k+1, tick+k) for k in lanes], []
        if packet == probe.fragment(2, 0) and not release:
            token = b"wrong" if wrong_refusal else probe.wire.packet_token(packet)
            return [probe.wire.coap_message(141, 6, token, [], non=True)], []
        for lane in (0, 1, 2, 3):
            final = (probe.fragment(lane, lane+1, True) if lane < 2
                     else probe.fragment(lane, 3))
            if packet == final and (lane or not release):
                writes += 1
                return [probe.stored(packet, 10+writes)], ["WRITE " + probe.BODIES[lane].hex()]
        return [], []
    return step


class Q1Cancellation(unittest.TestCase):
    def test_binary_mismatch_before_launch(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "fixture"
            path.write_bytes(b"scheduled")
            row = dict(binary=probe.digest(path))
            path.write_bytes(b"substituted")
            with self.assertRaisesRegex(ValueError, "wrong fixture digest"):
                probe.acquire(path, row)
            self.assertNotIn("ports", row)

    def test_reverse_order_and_separate_profiles(self):
        schedules = [probe.order(), probe.order(True), probe.order(pressure=True)]
        self.assertEqual([len(s) for s in schedules], [64, 36, 28])
        seen = set()
        for s in schedules:
            half = len(s)//2
            self.assertEqual(s[:half], s[::-1][:half])
            seen.update(map(tuple, s))
        self.assertEqual(len(seen), 64)
        with self.assertRaises(ValueError):
            probe.order(True, True)

    def test_distinct_and_shared_tokens_cannot_substitute(self):
        exact = lambda packet: [probe.reset(packet)]
        for shared in (False, True):
            for requested in (False, True):
                case = ("shared-" if requested else "") + "reuse-1"
                step = cancelled(exact, shared)
                if shared == requested:
                    self.assertTrue(probe.exercise_client(step, case, {}))
                else:
                    with self.assertRaisesRegex(ValueError, "token profile"):
                        probe.exercise_client(step, case, {})

    def test_fresh_upload_does_not_hide_wrong_reset(self):
        for result in ([], [b"\x70\x00\x31\x01"], [b"\x70\x00\x31\x00\xff"],
                       [b"\x70\x00\x31\x00"]*2):
            marks = {}
            step = cancelled(lambda _: result)
            self.assertFalse(probe.exercise_client(step, "shared-cancel-2", marks))
            self.assertTrue(marks["fresh"])

    def test_only_matching_reset_releases_capacity(self):
        for case in ("keep", "current", "latest", "replaced", "overdue", "other-mid", "foreign"):
            for release in (True, False):
                marks = {}
                step = pressure(release, late=case in ("latest", "replaced"))
                ok = probe.exercise_server(step, "pressure-"+case, marks)
                self.assertEqual(ok, release == (case in ("current", "latest", "overdue")))
                self.assertEqual(marks["early"], release)
                self.assertTrue(marks["sibling"] and marks["fresh"])

    def test_counter_must_match_exact_writes(self):
        with self.assertRaisesRegex(ValueError, "effect probe mismatch"):
            probe.exercise_server(pressure(True, bad_count=True), "pressure-current", {})

    def test_capacity_refusal_must_match_prefix(self):
        with self.assertRaisesRegex(ValueError, "matching capacity refusal"):
            probe.exercise_server(pressure(False, wrong_refusal=True), "pressure-keep", {})

    def test_gap_reports_must_be_distinct_and_correlated(self):
        a = probe.report(probe.fragment(0, 0), 1, 91)
        b = probe.report(probe.fragment(1, 0), 2, 92)
        self.assertEqual(probe.missing_reports([b, a]), {0: a, 1: b})
        for packets in ([a, a], [a, b[:2]+a[2:4]+b[4:]], [a[:-1]+b"\x02"], [a+b"\0"]):
            with self.assertRaises(ValueError):
                probe.missing_reports(packets)

    def test_match_both_wire_views_and_event_order(self):
        row = dict(ports=[4000, 4001])
        rst = b"\x70\x00\x00\x05"
        request = probe.report(probe.fragment(0, 0), 1, 5)
        rx, tx = "RX 4000 "+request.hex(), "TX 4000 "+rst.hex()
        entry = {"cmd": ["poll", 5000], "in": [0, request.hex()],
                 "lines": [rx, tx], "out": [[0, rst.hex()]]}

        def parse(**changes):
            return probe.parse(row, {**entry, **changes}, "poll", 5000, request)

        self.assertEqual(parse(), ([rst], []))
        for lines in ([tx, rx], [rx, rx, tx], [tx], [rx], ["WRITE 00", rx, tx]):
            with self.assertRaises(ValueError):
                parse(lines=lines)
        with self.assertRaises(ValueError):
            parse(out=[])
        with self.assertRaises(ValueError):
            parse(lines=[rx, tx.replace("4000", "4001")], out=[[1, rst.hex()]])

    def test_typed_receipts_and_handler_order(self):
        request = probe.fragment(0, 0)
        rx = "RX 4000 "+request.hex()
        tx = "TX 4000 50440001"
        entry = {"cmd": ["poll", 1], "in": [0, request.hex()],
                 "lines": [rx, "WRITE 01", tx], "out": [[0, "50440001"]]}
        for role in ("reply", "isolation"):
            row = dict(role=role, ports=[4000, 4001])
            probe.parse(row, entry, "poll", 1, request)
            for change in ({"lines": [rx, tx, "WRITE 01"]}, {"in": [False, request.hex()]},
                           {"cmd": ["poll", True]}, {"out": [[0.0, "50440001"]]}):
                with self.subTest(role=role, change=change), self.assertRaises(ValueError):
                    probe.parse(row, {**entry, **change}, "poll", 1, request)

    def test_only_literal_socket_receipts(self):
        row = dict(role="reply", ports=[4000, 4001])
        entry = {"cmd": ["poll", 1], "in": None, "out": [[0, "504400ab"]]}
        expected = [bytes.fromhex("504400ab")]
        entry["lines"] = ["TX 4000 504400ab"]
        self.assertEqual(probe.parse(row, entry, "poll", 1), (expected, []))
        for port, data in (("04000", "504400ab"), ("+4000", "504400ab"),
                           ("4_000", "504400ab"), ("4000 ", "504400ab"),
                           ("4000", "504400AB")):
            entry.update(lines=[f"TX {port} {data}"], out=[[0, data]])
            with self.subTest(port=port, data=data), self.assertRaises(ValueError):
                probe.parse(row, entry, "poll", 1)
        for invalid in ("", {}):
            with self.assertRaises(ValueError):
                probe.parse(row, dict(entry, lines=invalid, out=[]), "poll", 1)

    def test_text_checkout_conversion_does_not_relax_binary_identity(self):
        with TemporaryDirectory() as tmp:
            first, second = Path(tmp)/"a", Path(tmp)/"b"
            first.write_bytes(b"line\n")
            second.write_bytes(b"line\r\n")
            self.assertEqual(probe.source_digest(first), probe.source_digest(second))
            self.assertEqual(len(set(probe.plan([first, second])["binaries"])), 2)
            with self.assertRaisesRegex(ValueError, "different images"):
                probe.plan([first, first])

    def test_missing_output(self):
        row = {"steps": []}
        self.assertEqual(probe.missing_output(row, None), "fixture output timeout during startup")
        row["steps"].append({"cmd": ["full", 0]})
        self.assertEqual(probe.missing_output(row, 0), "fixture early exit 0x00000000 during full")
        for status in (0xc00000fd, -1073741571):
            self.assertEqual(probe.missing_output(row, status), "fixture early exit 0xc00000fd during full")

    def test_only_unambiguous_receipts_can_be_replayed(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp)/"trial.json"
            row = dict(status="PASS", steps=[dict(out=["packet"])])
            seal = probe.save(path, row)
            self.assertEqual(probe.read_record(path, seal, "trial digest"), row)
            raw = path.read_bytes()
            for altered in (b'{"status":"FAIL",' + raw[1:],
                            raw.replace(b'"out":', b'"out":[],"out":'),
                            b'{"steps":[],"status":NaN}\n'):
                with self.subTest(altered=altered):
                    path.write_bytes(altered)
                    with self.assertRaises(ValueError):
                        probe.read_record(path, probe.digest(path), "trial digest")

    def test_no_credit_for_copied_or_missing_evidence(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            images = [root/"a", root/"b"]
            for p in images:
                p.write_bytes(p.name.encode())
            run = root/"capture"
            run.mkdir()
            plan = probe.save(run/"plan.json", probe.plan(images, pressure=True))
            hashes = []
            for i, (side, role, case) in enumerate(probe.order(pressure=True)):
                row = dict(index=i, side=side, role=role, case=case,
                           binary=probe.digest(images[side]), start=2*i, end=2*i+1,
                           status="INCOMPLETE", error="interrupted")
                hashes.append(probe.save(run/f"trial-{i:03}.json", row))
            finish = run/"finish.json"
            seal = probe.save(finish, dict(plan=plan, hashes=hashes))
            self.assertEqual(len(probe.verify(run, images, seal, pressure=True)), 28)
            with self.assertRaisesRegex(ValueError, "receipt"):
                probe.verify(run, images, "0"*64, pressure=True)
            with self.assertRaisesRegex(ValueError, "changed plan"):
                probe.verify(run, images[::-1], seal, pressure=True)
            first, second = run/"trial-000.json", run/"trial-001.json"
            # A recomputed digest must not hide a conflicting result or schedule.
            receipt = finish.read_bytes()
            finish.write_bytes(b'{"hashes":[],' + receipt[1:])
            with self.assertRaisesRegex(ValueError, "noncanonical"):
                probe.verify(run, images, probe.digest(finish), pressure=True)
            first_bytes = first.read_bytes()
            first.write_bytes(b'{"status":"PASS",' + first_bytes[1:])
            finish.write_bytes(probe.encode(dict(plan=plan, hashes=[probe.digest(first)] + hashes[1:])) + b"\n")
            with self.assertRaisesRegex(ValueError, "noncanonical"):
                probe.verify(run, images, probe.digest(finish), pressure=True)
            first.write_bytes(first_bytes)
            finish.write_bytes(receipt)
            # A local digest can be recomputed after changing a JSON type.
            for field in ("index", "side", "start"):
                original = json.loads(first_bytes)
                self.assertEqual(original[field], 0)
                first.unlink()
                hashes[0] = probe.save(first, dict(original, **{field: False}))
                finish.unlink()
                changed = probe.save(finish, dict(plan=plan, hashes=hashes))
                with self.assertRaisesRegex(ValueError, "wrong trial"):
                    probe.verify(run, images, changed, pressure=True)
            first.write_bytes(first_bytes)
            hashes[0] = probe.digest(first)
            finish.unlink()
            self.assertEqual(probe.save(finish, dict(plan=plan, hashes=hashes)), seal)
            second.write_bytes(first.read_bytes())
            with self.assertRaisesRegex(ValueError, "trial digest"):
                probe.verify(run, images, seal, pressure=True)
            hashes[1] = hashes[0]
            finish.unlink()
            duplicate = probe.save(finish, dict(plan=plan, hashes=hashes))
            with self.assertRaisesRegex(ValueError, "copied trial"):
                probe.verify(run, images, duplicate, pressure=True)
            second.unlink()
            with self.assertRaisesRegex(ValueError, "file set"):
                probe.verify(run, images, duplicate, pressure=True)


class ResponseTokens(unittest.TestCase):
    @staticmethod
    def client(width=4, *, shared=False, defect=None):
        """Synthetic client. Record the actual response tokens selected by the driver."""
        seen = []
        state = "PENDING"
        cancelled = False

        def identity(n):
            return n.to_bytes(width, "big")

        def packet(p, n, number):
            return bytes([0x50 + width, 3]) + number.to_bytes(2, "big") + identity(n) + p[5:]

        def step(action, tick, message=None):
            nonlocal state, cancelled
            if action in ("start", "fresh"):
                state = "PENDING"
                first = action == "start"
                base = 1 if first else 11
                stream = train(b"A" if first else b"B", shared=False)
                return [packet(p, base if shared else base+i, base+i)
                        for i, p in enumerate(stream)], []
            if action == "take":
                return [], [state]
            if action == "cancel":
                cancelled = True
                state = "CANCELLED"
                return [], ["CANCEL true"]
            received = int.from_bytes(message[4:4+width], "big")
            if received not in (1, 2, 3, 9, 11, 12, 13) and defect != "accept-any":
                seen.append(("stray", message[1]))
                if defect == "wrong-reset":
                    return [b"\x70\x00\x00\x00"], []
                return ([b"\x70\x00"+message[2:4]] if defect == "send-reset" else []), []
            if message[1] == 68:
                seen.append(("stored", received))
                if defect != "ignore":
                    state = "STORED"
                return [], []
            if message[1] != 136:
                raise AssertionError("unexpected response code")
            gap = message[-1]
            seen.append(("report", gap, received))
            if defect == "reset":
                return [], []
            if cancelled:
                return [b"\x70\x00"+message[2:4]], []
            if defect == "early":
                state = "STORED"
            p = train(b"A", shared=False)[gap]
            token = {"alias": 1+(gap+1) % 3, "original": gap+1}.get(defect, 9)
            repair = packet(p, token, gap+1 if defect == "mid" else 20)
            if defect == "payload":
                repair = repair[:-1] + bytes([repair[-1] ^ 1])
            return [repair], []
        return step, seen

    def test_translated_history(self):
        """Replay synthetic matching traffic under two distinct worker identities."""
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            images = [root/"a", root/"b"]
            for image in images:
                image.write_bytes(image.name.encode())
            run = root/"capture"
            run.mkdir()
            plan = probe.plan(images, response_tokens=True)
            schedule = plan["order"]
            self.assertEqual(schedule[0], schedule[-1])
            hashes = []

            def completed(row, ports):
                row.update(worker=[ports[0], row["start"], ports[1]+1],
                           ports=ports, steps=[], exit=0)
                row["after"] = row["worker"].copy()
                model, _ = self.client()

                def step(action, tick, packet=None):
                    frames, effects = model(action, tick, packet)
                    stamp = row["start"] + 5 + 10*len(row["steps"])
                    lines = [f"RX {ports[0]} {packet.hex()}"] if packet else []
                    lines.extend(f"TX {ports[0]} {frame.hex()}" for frame in frames)
                    entry = dict(cmd=[action, tick], out=[[0, p.hex()] for p in frames],
                                 lines=lines + effects, start=stamp, end=stamp+3)
                    entry["in"] = [0, packet.hex()] if packet else None
                    row["steps"].append(entry)
                    return frames, effects

                row["status"], row["marks"] = probe.judge(row, step)
                self.assertEqual(probe.replay(row), "PASS")

            for i, (side, role, case) in enumerate(schedule):
                row = dict(index=i, side=side, role=role, case=case,
                           binary=plan["binaries"][side], start=1000*i+1, end=1000*i+999)
                if i in (0, len(schedule)-1):
                    completed(row, [8000+i, 9000+i])
                else:
                    row.update(status="INCOMPLETE", error="interrupted")
                path = run/f"trial-{i:03}.json"
                hashes.append(probe.save(path, row))
            finish = run/"finish.json"
            receipt = dict(plan=probe.save(run/"plan.json", plan), hashes=hashes)
            seal = probe.save(finish, receipt)
            self.assertNotEqual(hashes[0], hashes[-1])
            with self.assertRaisesRegex(ValueError, "repeated step history"):
                probe.verify(run, images, seal, response_tokens=True)

            # Deterministic wire bytes alone are not duplicate evidence.
            row["steps"][-1]["end"] += 2
            path.unlink()
            hashes[-1] = probe.save(path, row)
            finish.unlink()
            seal = probe.save(finish, receipt)
            results = probe.verify(run, images, seal, response_tokens=True)
            self.assertEqual(sum(r["status"] == "PASS" for r in results), 2)

    def test_complete_schedule_and_observed_choices(self):
        from itertools import permutations

        expected = {f"direct-final-{n}": [("stored", n+1)] for n in range(3)}
        expected["stray-final"] = [("stray", 68), ("stored", 2)]
        expected["stray-report"] = [("stray", 136), ("stored", 2)]
        for lost, report, other in permutations(range(3)):
            prefix = f"gap-{lost}-via-{report}"
            request = ("report", lost, report+1)
            for final, value in ((report, report+1), (other, other+1), ("repair", 9)):
                expected[f"live-{prefix}-final-{final}"] = [
                    request, ("stored", value), ("stored", 13)]
            for kind in ("cancel", "reuse"):
                expected[f"{kind}-{prefix}"] = [request, ("stored", 13)]
        plan = probe.order(response_tokens=True)
        self.assertEqual(len(plan), 140)
        self.assertEqual(plan[:70], plan[::-1][:70])
        self.assertEqual({tuple(r) for r in plan[:70]},
                         {(side, "client", case) for case in expected for side in (0, 1)})
        for case, choices in expected.items():
            for width in (4, 8):
                with self.subTest(case=case, width=width):
                    step, seen = self.client(width)
                    status, _ = probe.judge(dict(case=case, role="client"), step)
                    self.assertEqual(status, "PASS")
                    self.assertEqual(seen, choices)
        for mode in (dict(body_token=True), dict(pressure=True)):
            with self.assertRaisesRegex(ValueError, "separate"):
                probe.order(**mode, response_tokens=True)

    def test_aliases_and_omitted_block(self):
        row = dict(role="client", case="live-gap-0-via-2-final-repair")
        step, seen = self.client(shared=True)
        grade, marks = probe.judge(row, step)
        self.assertEqual((grade, marks["initial_tokens"], seen), ("INCOMPLETE", 1, []))
        step, seen = self.client(defect="alias")
        grade, marks = probe.judge(row, step)
        self.assertEqual((grade, len(seen)), ("INCOMPLETE", 1))
        self.assertIn("repair", marks["blocked"])
        # A retransmission of the omitted fragment can retain its own token.
        step, seen = self.client(defect="original")
        self.assertEqual(probe.judge(row, step)[0], "PASS")
        self.assertEqual(seen[1], ("stored", 1))

    def test_wrong_repair_early_success_and_ignored_receipt(self):
        row = dict(role="client", case="live-gap-1-via-2-final-0")
        for fault in ("mid", "payload", "early", "ignore"):
            step, seen = self.client(defect=fault)
            self.assertEqual(probe.judge(row, step)[0], "FAIL")
            self.assertEqual(len(seen), 2 if fault == "ignore" else 1)
        step, _ = self.client(defect="reset")
        grade, marks = probe.judge(dict(role="client", case="reuse-gap-2-via-0"), step)
        self.assertEqual(grade, "FAIL")
        self.assertTrue(marks["fresh"])
        self.assertFalse(marks["reset"])

    def test_unrelated_responses_must_not_drive_the_call(self):
        for case in ("stray-report", "stray-final"):
            for shared in (False, True):
                for defect in (None, "send-reset", "accept-any", "wrong-reset", "ignore"):
                    with self.subTest(case=case, shared=shared, defect=defect):
                        step, _ = self.client(shared=shared, defect=defect)
                        grade, marks = probe.judge(dict(role="client", case=case), step)
                        self.assertEqual(marks["initial_tokens"], 1 if shared else 3)
                        expected = "PASS" if defect in (None, "send-reset") else "FAIL"
                        self.assertEqual(grade, expected)

    def test_malformed_observed_repair_is_replayable(self):
        packets = train(b"A", shared=False)
        report = probe.report(packets[0], 1, 0x3100)
        repair = "5103001409f0"  # reserved option delta
        steps = [
            {"cmd": ["start", 0], "start": 2, "end": 3, "in": None,
             "lines": ["TX 8100 "+p.hex() for p in packets],
             "out": [[0, p.hex()] for p in packets]},
            {"cmd": ["take", 1], "start": 4, "end": 5, "in": None,
             "lines": ["PENDING"], "out": []},
            {"cmd": ["poll", 5000], "start": 6, "end": 7, "in": [0, report.hex()],
             "lines": ["RX 8100 "+report.hex(), "TX 8100 "+repair], "out": [[0, repair]]},
        ]
        row = dict(case="live-gap-1-via-0-final-2", role="client", ports=[8100, 8101],
                   start=1, end=8, exit=0, worker=[1, 2, 8102], after=[1, 2, 8102],
                   steps=steps, status="FAIL", marks={"initial_tokens": 3})
        self.assertEqual(probe.replay(row), "FAIL")
        steps[-1]["out"].clear()
        with self.assertRaisesRegex(ValueError, "observations disagree"):
            probe.replay(row)

    def test_observed_reset_failure_survives_fresh_profile_miss(self):
        row = dict(role="client", case="cancel-gap-1-via-0")
        for reset in (False, True):
            for malformed in (False, True):
                client, _ = self.client(defect=None if reset else "reset")

                def step(action, tick, message=None):
                    if action == "fresh":
                        return ([] if malformed else train(b"B")), []
                    return client(action, tick, message)

                grade, marks = probe.judge(row, step)
                self.assertEqual(marks["reset"], reset)
                self.assertEqual(grade, "INCOMPLETE" if reset and not malformed else "FAIL")
                self.assertIn("invalid_train" if malformed else "blocked", marks)

    def test_one_content_format_across_the_train(self):
        def packets(formats):
            result = []
            for i, (p, values) in enumerate(zip(train(b"A", False), formats, strict=True)):
                options, body = probe.q.envelope(p)
                opts = [(k, v) for k, vs in options.items() for v in vs]
                opts.extend((12, v) for v in values)
                result.append(probe.wire.coap_message(3, i+1, p[4:5], sorted(opts), body, non=True))
            return result

        for values in (([], [], []), ([b"*"],)*3, ([b""], [b"\x00"], [b""])):
            probe.client_train((packets(values), []), b"A", set(), set())
        for values in (([b"*"], [b"2"], [b"*"]), ([], [b"*"], []),
                       ([b"*", b"*"],)*3, ([b"bad"],)*3):
            with self.assertRaisesRegex(ValueError, "Content-Format"):
                probe.client_train((packets(values), []), b"A", set(), set())

    def test_blocked_prefix_is_replayed(self):
        packets = train(b"A")
        entry = dict(cmd=["start", 0], start=2, end=3,
                     lines=["TX 8100 "+p.hex() for p in packets],
                     out=[[0, p.hex()] for p in packets])
        entry["in"] = None
        row = dict(case="direct-final-2", role="client", ports=[8100, 8101],
                   start=1, end=4, exit=0, worker=[1, 2, 8102], after=[1, 2, 8102],
                   steps=[entry], status="INCOMPLETE",
                   marks={"initial_tokens": 1, "blocked": "initial tokens indistinguishable"})
        self.assertEqual(probe.replay(row), "INCOMPLETE")
        for change in ({"after": [True, 2, 8102]}, {"after": [1, 2.0, 8102]},
                       {"exit": False}, {"start": True}, {"end": 4.0}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                probe.replay(dict(row, **change))
        for change in ({"start": 2.0}, {"end": 3.0}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                probe.replay(dict(row, steps=[dict(entry, **change)]))
        with self.assertRaisesRegex(ValueError, "grade"):
            probe.replay(dict(row, status="PASS"))
        entry["out"].pop()
        with self.assertRaisesRegex(ValueError, "observations disagree"):
            probe.replay(row)


class ReplyRecovery(unittest.TestCase):
    """Synthetic server. Its reply and counter are independent observations."""

    @staticmethod
    def run_case(case="plain-middle-same", fault="", role="reply"):
        import q1_reply as reply

        large = role != "reply"
        upload = bytes((i + 17) % 251 for i in range(2305)) if large else probe.BODY
        body = bytes(i % 251 for i in range(2501)) if large else b"0123456789abcdefABCDEFGHIJKLMNOPqrstuvwxyz!@#$%^"
        width = 1024 if large else 16

        def responses(numbers, token, repair):
            packets = []
            for n in numbers:
                piece = body[width*n:width*(n+1)]
                if repair and fault == "tail":
                    piece = piece[:-1]
                selector = (16*n) | (8 if n < 2 else 0) | (6 if large else 0)
                opts = [(4, b"v1"), (12, b"*"), (14, b"%"), (28, b"\x09\xc5" if large else b"0"),
                        (31, bytes([selector]))]
                if repair and fault in ("etag", "format", "age", "size", "block"):
                    index = ["etag", "format", "age", "size", "block"].index(fault)
                    opts[index] = (opts[index][0], b"x")
                if fault == "extra" and repair:
                    opts.append(opts[-1])
                if fault == "body" and repair:
                    piece = b"x" * 16
                mid = 10 + n + (20 if repair and fault != "mid" else 0)
                who = b"up-2" if repair and fault == "token" else token
                packets.append(probe.wire.coap_message(68, mid, who, opts, piece, non=True))
            return packets

        def step(action, tick, packet=None, channel=0):
            if channel == 1:
                count = 2 if fault == "count" and tick > 4000 else 1
                return [b"\x62\x45"+packet[2:6]+b"\xff"+count.to_bytes(4, "big")], []
            if tick in (0, 1) and fault in (f"effect-{tick}", f"reply-{tick}"):
                return [b"early"], ["WRITE "] if fault.startswith("effect") else []
            if tick == 2:
                writes = ["WRITE "+upload.hex()]
                if fault == "initial":
                    writes.append("WRITE ")
                return responses([2, 0, 1], b"up-1", False), writes
            if tick == 4005 and packet:
                opts, payload = probe.q.envelope(packet)
                if payload or packet[:2] != b"\x54\x03":
                    raise AssertionError("expected a bodyless NON PUT")
                blocks = [int.from_bytes(x, "big") >> 4 for x in opts[31]]
                packets = responses(blocks, probe.wire.packet_token(packet), True)
                if fault == "missing":
                    return packets[1:], []
                if fault == "duplicate":
                    return packets * 2, []
                if fault == "malformed":
                    return [b"\x54\x44\x00\x42up-1\xff"], []
                return packets, ["WRITE "] if fault == "write" else []
            if tick == 4008 and fault == "late":
                return [], ["WRITE "]
            return [], []
        return reply.judge({"case": case, "role": role}, step)

    def test_error_response_keeps_its_code(self):
        import q1_reply as reply

        def error(packet, blocks=(0, 2), seen=()):
            return reply.check_train([packet], blocks, (b"up-2",), set(seen), repair=True)

        bad = b"\x54\x80\x00\x04up-2"
        for blocks in ((1,), (0, 2)):
            self.assertEqual(error(bad, blocks), ("unexpected response code 4.00", None))
        self.assertEqual(error(bad[:-1]+b"1")[0], "reply token")
        self.assertEqual(error(bad, seen=[bad[2:4]])[0], "repeated MID")
        self.assertEqual(error(bad+b"\xff")[0], "malformed reply")
        self.assertEqual(error(bad[:7])[0], "reply header")
        self.assertEqual(error(bad[:1]+b"D"+bad[2:])[0], "fragment count")

    def test_large_backing_bound_to_handler(self):
        for name in ("static", "borrowed"):
            row = dict(role="reply-"+name, ports=[1, 2])
            def observe(lines):
                entry = {"cmd": ["poll", 2], "in": None, "lines": lines, "out": []}
                return probe.parse(row, entry, "poll", 2)
            self.assertEqual(observe([name+" WRITE 01"]), ([], ["WRITE 01"]))
            other = "static" if name == "borrowed" else "borrowed"
            for lines in ([other+" WRITE 01"], ["WRITE 01"], ["TX 1 54440000", name+" WRITE 01"]):
                with self.assertRaisesRegex(ValueError, "reply handler"):
                    observe(lines)

    def test_large_request_and_partial_tail(self):
        import q1_reply as reply
        parts = []
        for i in range(3):
            req = reply.request("plain", part=i, exchange=reply.LARGE)
            self.assertEqual(req[:8], b"\x54\x03\x61"+bytes([i])+f"up-{i}".encode())
            opts, piece = probe.q.envelope(req)
            self.assertEqual(opts, {11: [b"upload"], 19: [bytes([(14, 30, 38)[i]])],
                                    31: [b"\x0e"], 60: [b"\x09\x01"], 292: [b"A"]})
            parts.append(piece)
        self.assertEqual(list(map(len, parts)), [1024, 1024, 257])
        self.assertEqual(b"".join(parts), bytes((i + 17) % 251 for i in range(2305)))
        req = reply.request("plain", missing=[1], token=b"up-2", exchange=reply.LARGE)
        self.assertEqual(req[:8], b"\x54\x03\x61\x10up-2")
        self.assertEqual(probe.q.envelope(req), ({11: [b"upload"], 31: [b"\x16"], 292: [b"A"]}, b""))
        for role in ("reply-static", "reply-borrowed"):
            for fault in ("tail", "size", "etag", "age", "format", "block", "write", "count", "mid", "token"):
                self.assertEqual(self.run_case("combined-both-fresh", fault, role)[0], "FAIL", fault)

    def test_large_schedule_and_controls(self):
        import q1_reply as reply
        with TemporaryDirectory() as tmp:
            image = Path(tmp) / "endpoint"
            image.write_bytes(b"model")
            plan = probe.plan([image], reply_large=True)
            self.assertEqual(plan["profile"], reply.LARGE_PROFILE)
            with self.assertRaises(ValueError):
                probe.plan([image], reply_large=True, reply_recovery=True)
        roster = plan["order"]
        self.assertEqual(len(roster), 144)
        self.assertEqual(roster, roster[::-1])
        for role in ("reply-static", "reply-borrowed"):
            subset = [(i, case) for i, r, case in roster if r == role]
            self.assertEqual(subset, [(i, case) for i, _, case in reply.schedule()])
            for _, case in subset:
                self.assertEqual(self.run_case(case, role=role)[0], "PASS", (case, role))

    def test_schedule_and_rotated_controls(self):
        import q1_reply as reply
        roster = reply.schedule()
        self.assertEqual(len(roster), 72)
        self.assertEqual(len({case for _, _, case in roster[:36]}), 36)
        self.assertEqual(roster, roster[::-1])
        for side, role, case in roster:
            self.assertEqual((side, role), (0, "reply"))
            self.assertEqual(self.run_case(case)[0], "PASS", case)

    def test_put_identity_and_missing_blocks(self):
        import q1_reply as reply
        for i in range(3):
            p = reply.request("combined", part=i)
            self.assertEqual(p[:4], b"\x54\x03\x61" + bytes([i]))
            self.assertEqual(probe.wire.packet_token(p), f"up-{i}".encode())
            self.assertEqual(probe.q.envelope(p),
                             ({11: [b"sink"], 15: [b"n=1", b"x=2"],
                               19: [bytes([(14, 30, 38)[i]])], 31: [b"\x08"],
                               60: [b"\x0b\xb8"], 292: [b"A", b"B"]},
                              probe.BODY[1024*i:1024*(i+1)]))
        p = reply.request("combined", missing=[0, 2], token=b"next")
        self.assertEqual(p[:8], b"\x54\x03\x61\x10next")
        self.assertEqual(probe.q.envelope(p),
                         ({11: [b"sink"], 15: [b"n=1", b"x=2"],
                           31: [b"", b" "], 292: [b"A", b"B"]}, b""))

    def test_query_and_tag_controls_are_independent(self):
        import q1_reply as reply
        for name in ("plain", "query", "tags", "combined"):
            for options in ({"part": 1}, {"missing": [1], "token": b"next"}):
                req = reply.request(name, **options)
                opts, _ = probe.q.envelope(req)
                query = [b"n=1", b"x=2"] if name in ("query", "combined") else []
                tags = [b"A", b"B"] if name in ("tags", "combined") else [b"A"]
                self.assertEqual((opts.get(15, []), opts[292]), (query, tags))

    def test_early_write_overrides_incomplete_prefix(self):
        import q1_reply as reply
        for n in (0, 1):
            self.assertEqual(self.run_case(fault=f"reply-{n}")[0], "INCOMPLETE")
            status, marks = self.run_case(fault=f"effect-{n}")
            self.assertEqual((status, marks["part"]), ("FAIL", n))
            steps = []
            for i in range(n+1):
                data = reply.request("plain", part=i).hex()
                lines = ["RX 1 "+data]
                if i == n:
                    lines.extend(["WRITE ", "TX 1 6561726c79"])
                steps.append({"in": [0, data], "lines": lines, "cmd": ["poll", i],
                              "out": [[0, "6561726c79"]] if i == n else [], "start": i, "end": i+1})
            row = dict(case="plain-middle-same", role="reply", ports=[1, 2], exit=0, marks=marks,
                       worker=[7, 8, 3], after=[7, 8, 3], start=0, end=n+1, steps=steps, status=status)
            self.assertEqual(probe.replay(row), "FAIL")
            with self.assertRaisesRegex(ValueError, "grade"):
                probe.replay(dict(row, status="INCOMPLETE"))

    def test_metadata_and_exact_coverage(self):
        for fault in ("etag", "format", "age", "size", "block", "body", "mid", "token",
                      "extra", "missing", "duplicate", "malformed"):
            self.assertEqual(self.run_case(fault=fault)[0], "FAIL", fault)

    def test_handler_and_external_count_are_both_required(self):
        for fault in ("initial", "count", "write", "late"):
            self.assertEqual(self.run_case(fault=fault)[0], "FAIL", fault)
        verdict, marks = self.run_case(fault="write")
        self.assertEqual((verdict, marks["extra_writes"], marks["reply"]), ("FAIL", [0], "recovered"))
        self.assertEqual(self.run_case("query-none-same", "late")[0], "FAIL")

    def test_single_image_plan_is_explicit(self):
        with TemporaryDirectory() as tmp:
            file = Path(tmp) / "endpoint"
            file.write_bytes(b"model")
            plan = probe.plan([file], reply_recovery=True)
            self.assertEqual(len(plan["helpers"]), 3)
            self.assertEqual(len(plan["order"]), 72)
            for kwargs in ({}, {"body_token": True, "reply_recovery": True}):
                with self.assertRaises(ValueError):
                    probe.plan([file], **kwargs)
            with self.assertRaises(ValueError):
                probe.plan([file, file], reply_recovery=True)


class ReplyIsolation(unittest.TestCase):
    @staticmethod
    def run_case(case, fault=""):
        # This model keys the representation by the options it received.
        # The request generator's planned slot is deliberately unavailable.
        bodies = {}
        saved = {}
        writes = 0
        serial = 0

        def step(action, tick, packet=None, channel=0):
            nonlocal writes, serial
            if channel == 1:
                value = writes + int(fault == "count" and tick == 4034)
                return [b"\x62\x45"+packet[2:6]+b"\xff"+value.to_bytes(4, "big")], []
            if not packet:
                return [], ["WRITE "] if fault == "extra" and tick == 4033 else []
            if tick == 11 and fault in ("prefix", "early"):
                return [b"refused"], ["WRITE "] if fault == "early" else []
            opts, data = probe.q.envelope(packet)
            key = tuple(opts[15]), tuple(opts[292])
            repair = not data
            events = []
            if repair:
                if opts[31] != [b"\x10"] or 19 in opts or 60 in opts:
                    raise AssertionError("expected block 1 selector")
                slot = list(saved.values())[(tick-4020)//10] if fault == "fifo" else saved[key]
                numbers = (1,)
            else:
                bodies[key] = bodies.get(key, b"") + data
                if opts[19][0][-1] & 8:
                    return [], []
                slot = bodies[key][0]
                saved[key] = slot
                writes += 1
                events.append("WRITE " + bodies[key].hex())
                numbers = (2, 0, 1)
            token = probe.wire.packet_token(packet)
            frames = []
            for n in numbers:
                serial += 1
                body = (b"0123456789abcdefABCDEFGHIJKLMNOPqrstuvwxyz!@#$%^", b"a"*16+b"b"*16+b"c"*16)
                part = body[slot ^ int(repair and fault == "bytes")][16*n:16*n+16]
                tag = (b"v1", b"v2")[slot ^ int(repair and fault == "etag")]
                age = (37, 51)[slot ^ int(repair and fault == "age")]
                if fault.startswith("subtract-") and (repair or fault == "subtract-initial"):
                    age -= 1 if fault == "subtract-initial" else int(fault.split("-", 1)[1])
                options = [(4, tag), (12, b"*"), (14, bytes([age])), (28, b"0"),
                           (31, bytes([(8, 24, 32)[n]]))]
                mid = 1 if fault == "mid" and tick == 4030 else serial
                who = b"0up2" if repair and fault == "token" else token
                frames.append(probe.wire.coap_message(68, mid, who, options, part, non=True))
            return frames, events
        return probe.judge({"role": "isolation", "case": case}, step)

    def test_crossed_schedule(self):
        import q1_reply as reply
        roster = reply.isolation_schedule()
        self.assertEqual(roster[:24], roster[24:][::-1])
        self.assertEqual(len({name for _, _, name in roster}), 24)
        for side, role, case in roster:
            self.assertEqual((side, role), (0, "isolation"))
            verdict, marks = self.run_case(case)
            self.assertEqual(verdict, "PASS", case)
            self.assertEqual(marks["counts"], [1, 2, 2, 2])

    def test_paired_request_fields(self):
        import q1_reply as reply
        for axis in ("first", "last", "order", "repeat", "tags", "both"):
            for position in (0, 1):
                pair = [reply.isolation_request(axis, j, position=position) for j in (0, 1)]
                self.assertEqual(pair[0][:8], pair[1][:8])
                self.assertEqual(pair[0][:4], b"\x54\x03\x61"+bytes([128+position]))
                self.assertEqual(pair[0][4:8], (b"getA", b"getB")[position])
                a, b = [probe.q.envelope(p)[0] for p in pair]
                self.assertEqual(set(a), {11, 15, 31, 292})
                self.assertEqual(set(a), set(b))
                different = {number for number in a if a[number] != b[number]}
                self.assertEqual(different, {"tags": {292}, "both": {15, 292}}.get(axis, {15}))
                self.assertEqual(a[292], [b"A", b"B"])
                self.assertEqual(b[292], [b"A", b"C" if axis in ("tags", "both") else b"B"])
                self.assertEqual(a[15], [b"n=1", b"n=2" if axis == "repeat" else b"x=2"])
                changed = {"first": [b"n=2", b"x=2"], "order": [b"x=2", b"n=1"],
                           "repeat": [b"n=1", b"n=3"], "tags": [b"n=1", b"x=2"]}
                self.assertEqual(b[15], changed.get(axis, [b"n=1", b"x=3"]))

    def test_fifo_would_pass_matching_order_only(self):
        for axis in ("first", "last", "order", "repeat", "tags", "both"):
            for order in ("01", "10"):
                self.assertEqual(self.run_case(f"{axis}-{order}-{order}", "fifo")[0], "PASS")
                self.assertEqual(self.run_case(f"{axis}-{order}-{order[::-1]}", "fifo")[0], "FAIL")

    def test_bytes_metadata_ownership_and_effects(self):
        for fault in ("bytes", "etag", "age", "mid", "token", "count", "extra", "early"):
            self.assertEqual(self.run_case("repeat-10-01", fault)[0], "FAIL", fault)
        self.assertEqual(self.run_case("tags-01-10", "prefix")[0], "INCOMPLETE")

    def test_isolation_max_age_rounding(self):
        for first in ("01", "10"):
            case = f"tags-01-{first}"
            for delta in (0, 4, 5):
                self.assertEqual(self.run_case(case, f"subtract-{delta}")[0], "PASS")
            for fault in ("subtract-6", "subtract--1", "subtract-initial"):
                self.assertEqual(self.run_case(case, fault)[0], "FAIL")

    def test_plan_separates_capacities(self):
        with TemporaryDirectory() as tmp:
            image = Path(tmp)/"fixture"
            image.write_bytes(b"model")
            plan = probe.plan([image], reply_isolation=True)
            self.assertEqual(len(plan["order"]), 48)
            self.assertNotEqual(plan["profile"], probe.plan([image], reply_recovery=True)["profile"])
            for flag in ("continue_recovery", "reply_recovery", "response_tokens", "pressure", "body_token"):
                with self.assertRaises(ValueError):
                    probe.plan([image], reply_isolation=True, **{flag: True})
