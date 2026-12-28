"""Wire, timer, evidence and false-pass controls for the FETCH service profile."""
import copy
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import q2_fetch as f


def trial(spec):
    """Model a conforming service, assembling responses with the option codec."""
    ports = [30001, 30002]
    row = dict(spec=spec, ports=ports, owner=[1, 2, 30003], after=[1, 2, 30003], steps=[])
    calls = 0
    mid = 1000
    for step in f.schedule(*spec):
        req = step.request
        port = ports[step.channel]
        lines = [f"RX {port} {req.hex()}"] if req else []
        if step.dispatch:
            calls += 1
            lines.append(f"READ {calls} {f.wire.coap_payload(req).hex()}")
        out = []
        confirm = bool(req) and (req[0] & 0x30) == 0
        if step.error:
            header = b"\x64" if confirm else b"\x54"
            identity = req[2:4] if confirm else mid.to_bytes(2, "big")
            out.append(header + bytes([step.error]) + identity + req[4:8])
            mid += 1
        elif confirm:
            out.append(b"\x60\x00" + req[2:4])

        def content(n):
            value = (n << 4) | (13 if n < 21 else 5)
            options = [(4, b"snapshot"), (12, b"*"), (28, b"\x2c\0"),
                       (31, value.to_bytes(2 if value > 255 else 1, "big"))]
            body = bytes(i % 251 for i in range(n * 512, n * 512 + 512))
            return f.wire.coap_message(69, mid, step.token, options, body, non=True)

        for n in step.blocks:
            out.append(content(n))
            mid += 1
        lines.extend(f"TX {port} {p.hex()}" for p in out)
        if step.interrupted is not None:
            lines.append(f"INTERRUPTED {port} {content(step.interrupted).hex()}")
            lines.append("COMPLETE_ERROR" if step.action == "complete" else "POLL_ERROR")
            mid += 1
        if step.completion_refused:
            lines.append("COMPLETE_ERROR")
        due = f.NEVER if step.due is None else step.due
        lines.append(f"STATE {calls} {int(step.occupied)} {due} {str(step.pending).lower()}")
        row["steps"].append(dict(cmd=[step.action, step.at, step.channel, req.hex()],
                                 lines=lines, out=[[port, p.hex()] for p in out]))
    for i, event in enumerate(row["steps"]):
        event.update(start=2*i, end=2*i+1)
    return row


def replace_frame(event, index, port, packet):
    offset = [i for i, line in enumerate(event["lines"]) if line.startswith("TX ")][index]
    event["lines"][offset] = f"TX {port} {packet.hex()}"
    event["out"][index] = [port, packet.hex()]


class FetchTests(unittest.TestCase):
    def test_roster_and_coverage(self):
        roster = f.roster()
        self.assertEqual(len(set(map(tuple, roster))), 104)
        self.assertEqual(roster[52:], [s[:3] + [1] for s in roster[:52][::-1]])
        for spec in roster:
            steps = list(f.schedule(*spec))
            self.assertEqual([s.at for s in steps], sorted({s.at for s in steps}))
            self.assertEqual([n for s in steps if len(s.blocks) > 1 for n in s.blocks],
                             list(range(22)))
            self.assertFalse(steps[-1].occupied)
            self.assertEqual(f.score(spec, trial(spec)), [], spec)

    def test_repair_requests_and_response_sets(self):
        # Literal CoAP option bytes, including delta 19 and repeated option 31.
        examples = {
            "first": ("d10605", [0]),
            "last-in-set": ("d10695", [9]),
            "first-pair": ("d106050135", [0, 3]),
            "last": ("d2060155", [21]),
            "mixed-first": ("d10605020165", []),
            "mixed-next": ("d1063501c5020165", []),
            "past-continue": ("d20601ed", []),
            "overlap": ("d1063d0155", list(range(3, 10))),
            "duplicate": ("d106350135", []),
            "descending": ("d106550135", []),
        }
        roster = f.roster(f.REPAIR_PROFILE)
        self.assertEqual(len(roster), 160)
        self.assertEqual(roster[80:], [s[:3] + [1] for s in roster[:80][::-1]])
        self.assertEqual(set(map(tuple, roster)), {
            (name + "/" + tag, mode, con, rep)
            for name in examples for tag in ("with", "without")
            for mode in ("immediate", "deferred") for con in (True, False) for rep in (0, 1)
        })
        for spec in roster:
            case, mode, con, rep = spec
            name, tag = case.split("/")
            options, blocks = examples[name]
            steps = list(f.schedule(*spec))
            first, repair = [s for s in steps if s.request]
            self.assertEqual(first.at, 10 + rep * 317)
            self.assertEqual(repair.at, first.at + 40)
            path = b"\x46filter\x76series" if tag == "with" else b"\xb6series"
            head = b"\x44\x05" if con else b"\x54\x05"
            prefix = path + b"\x11\x3c"
            end = b"\xff\x49" + bytes(range(9))
            self.assertEqual(first.request, head + b"\0\x65orig" + prefix + b"\xd1\x06\x0d" + end)
            self.assertEqual(repair.request, head + b"\0\x76zero" + prefix + bytes.fromhex(options) + end)
            self.assertEqual(list(repair.blocks), blocks)
            self.assertEqual(repair.error, 0 if blocks else 128)
            if blocks:
                self.assertEqual(repair.token, b"zero")
            due = (repair.at if blocks else first.at + int(mode == "deferred")) + 2625
            self.assertEqual(repair.due, due)
            original = [s for s in steps if s.blocks and s.token == b"orig"]
            self.assertEqual([n for s in original for n in s.blocks], list(range(22)))
            self.assertEqual([s.at for s in original[1:]], [due, due + 2625])
            self.assertEqual(sum(s.dispatch for s in steps), 1)
            self.assertFalse(steps[-1].occupied)
            self.assertEqual(f.score(spec, trial(spec)), [], spec)

    def test_list_failures_cannot_hide_behind_complete_original(self):
        spec = ["overlap/without", "deferred", False, 0]
        for change in ("duplicate", "omission", "swapped"):
            row = trial(spec)
            event = row["steps"][2]
            if change == "duplicate":
                # Return the same block twice with distinct MIDs and matching TX receipts.
                port, raw = event["out"][2]
                packet = bytes.fromhex(raw)
                replace_frame(event, 3, port, packet[:2] + b"\x12\x34" + packet[4:])
            elif change == "omission":
                event["out"].pop()
                event["lines"].pop(-2)
            else:
                event["out"][0:2] = event["out"][0:2][::-1]
                event["lines"][1:3] = event["lines"][1:3][::-1]
            self.assertTrue(f.score(spec, row), change)
        spec = ["mixed-first/with", "immediate", True, 1]
        for packet in (b"\x60\0\0\x76", b"\x54\x45\xab\xcdzero" + f.expected_block(0)):
            row = trial(spec)
            event = row["steps"][1]
            event["out"].insert(0, [30001, packet.hex()])
            event["lines"].insert(1, f"TX 30001 {packet.hex()}")
            self.assertEqual(f.score(spec, row)[0][0], 367)

    def test_profile_and_image_binding(self):
        with TemporaryDirectory() as directory, patch.object(f, "roster", return_value=[
                ["first/with", "immediate", False, 0]]):
            base = Path(directory)
            image, receipt = base / "fixture", base / "receipt"
            image.write_bytes(b"image")
            receipt.write_bytes(b"receipt")
            folder = base / "captures"
            with patch.object(f, "acquire", side_effect=lambda image, digest, s: trial(s)):
                seal = f.capture(folder, image, receipt, f.REPAIR_PROFILE)
            valid = f.verify(folder, image, receipt, seal, f.REPAIR_PROFILE)
            self.assertEqual(valid["results"][0]["verdict"], "PASS")
            with self.assertRaisesRegex(ValueError, "different schedule"):
                f.verify(folder, image, receipt, seal)
            manifest = f.load(folder / "manifest.json", seal)
            row = f.load(folder / "000.json", manifest["trials"][0])
            row["image"] = "0" * 64
            (folder / "000.json").unlink()
            manifest["trials"][0] = f.save(folder / "000.json", row)
            (folder / "manifest.json").unlink()
            seal = f.save(folder / "manifest.json", manifest)
            with self.assertRaisesRegex(ValueError, "different image"):
                f.verify(folder, image, receipt, seal, f.REPAIR_PROFILE)

    def test_requests_and_clock(self):
        steps = list(f.schedule("past-end", "immediate", True, 0))
        self.assertEqual([s.at for s in steps], [10, 2634, 2635, 5259, 5260, 5261])
        self.assertEqual(steps[-1].due, 247010)
        self.assertEqual(steps[1].request, b"\x44\x05\0\x6bgap2\x46filter\x76series"
                         b"\x11\x3c\xd2\x06\x01\x65\xff\x49" + bytes(range(9)))
        missing = list(f.schedule("no-etag-end", "deferred", False, 0))
        for step in missing:
            if step.request:
                self.assertNotIn(4, f.wire.decoded_options(step.request))
        self.assertEqual((missing[-2].at, missing[-2].due), (12010, (1 << 64) - 1))
        for case, times in (("repair", [2675, 5300]), ("repeat", [7625, 10250]),
                            ("continue", [100, 2725]), ("payload", [2635, 5260])):
            steps = f.schedule(case, "immediate", False, 0)
            self.assertEqual([s.at for s in steps if len(s.blocks) > 1][1:], times)
        for mode, limit in (("immediate", 1001), ("deferred", 491)):
            steps = list(f.schedule("capacity", mode, False, 0))
            self.assertEqual([len(f.wire.coap_payload(s.request)) for s in steps[:2]],
                             [limit + 1, limit])

    def test_changed_delivery_is_invalid(self):
        spec = ["repair", "immediate", True, 0]
        for change in ("remove", "copy", "clock", "tx", "rx", "order", "owner", "extra"):
            row = trial(spec)
            first = row["steps"][0]
            if change == "remove":
                row["steps"].pop()
            elif change == "copy":
                row["steps"][2] = first
            elif change == "clock":
                first["cmd"][1] += 1
            elif change == "tx":
                first["out"].pop()
            elif change == "rx":
                first["lines"].pop(0)
            elif change == "order":
                first["lines"].insert(1, first["lines"].pop(0))
            elif change == "owner":
                row["after"][0] += 1
            else:
                first["lines"].insert(0, "unexpected")
            with self.assertRaises(ValueError, msg=change):
                f.score(spec, row)

    def test_parallel_corruption_still_fails(self):
        spec = ["repair", "immediate", False, 0]
        row = trial(spec)
        # Change both copies identically, including a reused MID or a different recipient.
        for offset in (0, 1, 3, 4, 9, 18, 22, 24, -1, None):
            changed = copy.deepcopy(row)
            first = changed["steps"][0]
            port, raw = first["out"][0]
            packet = bytearray.fromhex(raw)
            if offset is None:
                port += 1
            else:
                packet[offset] ^= 1
            replace_frame(first, 0, port, packet)
            self.assertTrue(f.score(spec, changed), offset)
        repair = row["steps"][1]
        port, raw = repair["out"][0]
        replace_frame(repair, 0, port, bytes.fromhex(raw).replace(b"fix3", b"orig", 1))
        self.assertTrue(f.score(spec, row))

    def test_only_recordable_socket_observations(self):
        for profile in (f.PROFILE, f.REPAIR_PROFILE, f.INTERRUPT_PROFILE, f.RETRY_PROFILE):
            spec = f.roster(profile)[0]
            row = trial(spec)
            event = next(e for e in row["steps"] if e["out"])
            port, raw = event["out"][0]
            packet = bytes.fromhex(raw)
            # Alter the fixture and socket observations together.
            for invalid in (float(port), str(port), True, 65535):
                replace_frame(event, 0, invalid, packet)
                with self.subTest(profile=profile, port=invalid), self.assertRaises(ValueError):
                    f.score(spec, row)
            replace_frame(event, 0, port, bytes(1473))
            with self.assertRaises(ValueError):
                f.score(spec, row)
            replace_frame(event, 0, row["ports"][1], packet)
            self.assertIn("recipient", f.score(spec, row)[0][1])
            replace_frame(event, 0, port, packet)
            silent = next(e for e in row["steps"] if not e["out"])
            self.assertEqual(f.score(spec, row), [])
            with self.assertRaisesRegex(ValueError, "unrecordable step"):
                overlong = copy.deepcopy(row)
                overlong["steps"][0]["lines"] = ["POLL_ERROR"] * 54 + ["STATE "]
                f.score(spec, overlong)
            for invalid in ("", {}):
                silent["out"] = invalid
                with self.assertRaises(ValueError):
                    f.score(spec, row)

    def test_handler_precedes_the_response(self):
        for case, con in (("repair", True), ("capacity", False), ("tail/3/with", False)):
            spec = [case, "immediate", con, 0]
            row = trial(spec)
            lines = row["steps"][0]["lines"]
            read = lines.pop(1)
            if con:
                # A standalone empty ACK is independent of the representation.
                lines.insert(2, read)
                self.assertEqual(f.score(spec, row), [])
                lines.pop(2)
            lines.insert(2 + int(con), read)
            with self.assertRaisesRegex(ValueError, "handler"):
                f.score(spec, row)

    def test_both_worker_receipts_are_typed(self):
        spec = ["repair", "immediate", False, 0]
        for pos, value in enumerate((True, 2.0, 30003.0)):
            row = trial(spec)
            row["after"][pos] = value
            with self.assertRaisesRegex(ValueError, "ownership"):
                f.score(spec, row)

    def test_isolate_failure_even_when_original_completes(self):
        spec = ["past-end", "immediate", True, 0]
        row = trial(spec)
        second = row["steps"][1]
        second["out"].clear()
        second["lines"][1] = "POLL_ERROR"
        self.assertEqual(f.score(spec, row), [[2634, ["POLL_ERROR", "refusal count"]]])
        for change in ("ack", "handler", "state", "code", "token", "mid"):
            row = trial(spec)
            first, second = row["steps"][:2]
            if change == "ack":
                replace_frame(first, 0, 30001, b"\x60\0\0\xff")
            elif change == "handler":
                first["lines"][1] += "00"
            elif change == "state":
                second["lines"][-1] = "STATE 1 1 5259 false"
            else:
                port, raw = second["out"][0]
                packet = bytearray.fromhex(raw)
                packet[{"code": 1, "token": 4, "mid": 3}[change]] ^= 1
                replace_frame(second, 0, port, packet)
            self.assertTrue(f.score(spec, row), change)

    def test_recovery_schedule_and_body(self):
        for profile, count in ((f.INTERRUPT_PROFILE, 80), (f.RETRY_PROFILE, 24)):
            rows = f.roster(profile)
            self.assertEqual(len(rows), count)
            self.assertEqual(len(set(map(tuple, rows))), count)
            self.assertEqual(rows[count // 2:], [s[:3] + [1] for s in rows[:count // 2][::-1]])
            for spec in rows:
                case, mode, con, rep = spec
                style, limit, tag = case.split("/")
                cut = int(limit)
                retry = profile == f.RETRY_PROFILE
                self.assertFalse(con)
                self.assertEqual(f.fixture_args(spec), [mode, limit] + (["retry"] if retry else []))
                steps = list(f.schedule(*spec))
                self.assertEqual([s.at for s in steps], sorted({s.at for s in steps}))
                self.assertEqual([s.interrupted for s in steps if s.interrupted is not None], [cut])
                fault = next(s for s in steps if s.interrupted is not None)
                self.assertEqual(fault.at, 10 + 317 * rep + (mode == "deferred") + 2625 * (cut > 10))
                self.assertEqual(sum(len(s.blocks) for s in steps if s.at <= fault.at), cut)
                for step in steps:
                    if step.request:
                        self.assertEqual(f.wire.decoded_options(step.request).get(4),
                                         [b"filter"] if tag == "with" else None)
                if retry:
                    self.assertEqual(mode, "deferred")
                    self.assertTrue(fault.pending)
                    retry_at = fault.at + 200
                    self.assertEqual([s.at for s in steps if s.action == "complete"],
                                     [fault.at, retry_at])
                    offsets = {"before": [100, 300], "after": [300], "only": []}
                    self.assertEqual([s.at - fault.at for s in steps if s.token != b"orig"],
                                     offsets[style])
                    original = [s for s in steps if s.at >= retry_at and s.token == b"orig"]
                else:
                    original = steps
                self.assertEqual(sorted(n for s in original for n in s.blocks), list(range(22)))
                self.assertEqual(f.score(spec, trial(spec)), [], spec)

    def test_repair_selectors_after_interruption(self):
        for style, expected in (("list", [[53, 69, 85, 101, 117, 133, 149]]),
                                ("tail", [[61]]), ("sparse", [[53, 85, 117, 149], [69, 101, 133]])):
            steps = list(f.schedule(f"{style}/3/with", "immediate", False, 0))
            values = [[int.from_bytes(n, "big") for n in f.wire.decoded_options(s.request)[31]]
                      for s in steps if s.token != b"orig"]
            self.assertEqual(values, expected)

    def test_interruption_receipt(self):
        for mode, cut in (("immediate", 3), ("deferred", 9), ("deferred", 13), ("immediate", 19)):
            spec = [f"list/{cut}/with", mode, False, 0]
            for change in ("missing", "twice", "early", "recipient", "bytes", "error", "leak"):
                row = trial(spec)
                step = next(s for s in row["steps"]
                            if any(line.endswith("_ERROR") for line in s["lines"]))
                lines = step["lines"]
                marker = lines.pop(-3)
                if change == "twice":
                    lines.insert(-2, marker)
                if change == "recipient":
                    marker = marker.replace("30001 ", "30002 ")
                if change == "bytes":
                    marker = marker[:-2] + "ff"
                if change == "error":
                    lines[-2] = "NO_HANDLE"
                if change == "leak":
                    lines.insert(-2, marker.replace("INTERRUPTED", "TX"))
                    step["out"].append([30001, marker.split()[-1]])
                if change != "missing":
                    lines.insert(-3 if change == "early" else -2, marker)
                with self.assertRaises(ValueError, msg=change):
                    f.score(spec, row)

    def test_retry_must_not_hide_failed_repair(self):
        spec = ["before/3/with", "deferred", False, 0]
        for change in ("read", "handle", "retry", "token", "repair", "storage", "timeout"):
            row = trial(spec)
            failed, repair, retry = row["steps"][1:4]
            if change == "read":
                repair["lines"][1:1] = ["READ 2 49000102030405060708", "REDISPATCH false"]
            elif change == "handle":
                failed["lines"][-1] = failed["lines"][-1].replace("true", "false")
            elif change == "storage":
                row["steps"][-1]["lines"][-1] = f"STATE 1 1 {f.NEVER} false"
            elif change == "timeout":
                repair["lines"][-1] = "STATE 1 1 NaN true"
                with self.assertRaises(ValueError):
                    f.score(spec, row)
                continue
            else:
                target = retry if change == "retry" else repair
                port, raw = target["out"][0]
                packet = bytearray.fromhex(raw)
                packet[4 if change == "token" else -1] ^= 1
                replace_frame(target, 0, port, packet)
            self.assertTrue(f.score(spec, row), change)

    def test_ownership_schedule(self):
        rows = f.roster(f.OWNERSHIP_PROFILE)
        self.assertEqual(len(rows), 48)
        self.assertEqual(rows[24:], [s[:3]+[1] for s in rows[:24][::-1]])
        expected = {(f"{method}/{rival}/{cut}", "deferred", con, 0)
                    for method in ("GET", "FETCH") for con in (False, True)
                    for rival in ("repair", "continue-non", "continue-con") for cut in (3, 9)}
        self.assertEqual(set(map(tuple, rows[:24])), expected)
        for spec in rows:
            with self.subTest(spec=spec):
                name, mode, con, rep = spec
                method, rival, cut = name.split("/")
                self.assertEqual(f.fixture_args(spec), [mode, cut, "retry"])
                steps = list(f.schedule(*spec))
                start = 235 if rep else 6
                times = [0, 1, 100, 101, 110, 2724, 2725, 2726, 5349, 5350, 5352,
                         7976, 7977, 10601, 10602, 11999, 12000]
                self.assertEqual([s.at-start for s in steps],
                                 times+([12000] if con else [])+[12001, 12002])
                self.assertEqual([j for j, s in enumerate(steps) if s.completion_refused], [3, 7])
                self.assertEqual([j for j, s in enumerate(steps) if s.dispatch], [0, len(steps)-2])
                self.assertEqual([s.interrupted for s in steps if s.interrupted is not None], [int(cut)])
                self.assertEqual([n for s in steps[10:15] for n in s.blocks], list(range(22)))
                self.assertEqual([(s.token, s.blocks) for s in steps[2:10] if s.blocks],
                                 [(b"fix0", (3,)), (b"fix0", (11,)), (b"fix0", (20,))])
                if con:
                    self.assertEqual(steps[17].request, steps[0].request)
                self.assertEqual(steps[-2].request[2:4], b"\x02\xc0")
                self.assertEqual(steps[-2].request[4:], steps[0].request[4:])
                self.assertEqual(steps[-1].blocks, tuple(range(10)))
                self.assertEqual(f.score(spec, trial(spec)), [])

    def test_ownership_wire(self):
        for spec in f.roster(f.OWNERSHIP_PROFILE)[:24]:
            case, _, con, _ = spec
            method, rival, _ = case.split("/")
            steps = list(f.schedule(*spec))
            for j, mid, token in ((0, 701, b"orig"), (2, 702, b"fix0"), (4, 703, b"busy")):
                confirm = con if j != 4 or rival == "repair" else rival == "continue-con"
                is_fetch = method == "FETCH"
                prefix = bytes([0x44 if confirm else 0x54, 5 if is_fetch else 1])
                opts = b"\xb6series" + (b"\x11\x3c\xd1\x06" if is_fetch else b"\xd1\x07")
                blocks = b"\x0d" if not j else b"\x35\x01\xb5\x02\x01\x45"
                if j == 4 and rival != "repair":
                    blocks = b"\xad"
                body = b"\xff\x49"+bytes(range(9)) if is_fetch else b""
                self.assertEqual(steps[j].request, prefix+mid.to_bytes(2, "big")+token+opts+blocks+body)
                if j == 4:
                    packet = bytes.fromhex(trial(spec)["steps"][j]["out"][0][1])
                    self.assertEqual(packet[:2], b"\x64\xa3" if confirm else b"\x54\xa3")
                    if confirm:
                        self.assertEqual(packet[2:4], b"\x02\xbf")

    def test_ownership_tied_clock(self):
        spec = ["GET/repair/9", "deferred", True, 0]
        row = trial(spec)
        for index in (16, 17):
            row["steps"][index]["lines"][-1] = "STATE 1 1 247006 false"
        self.assertEqual(f.score(spec, row),
                         [[12006, ["state"], 16], [12006, ["state"], 17]])

    def test_ownership_corruption(self):
        spec = ["FETCH/continue-con/3", "deferred", True, 0]
        for mistake in ("refusal", "error", "timer", "extra", "ack", "duplicate", "late",
                        "release", "repair", "delivery", "fresh", "redispatch"):
            with self.subTest(mistake=mistake):
                row = trial(spec)
                steps = row["steps"]
                port = row["ports"][0]
                if mistake == "refusal":
                    replace_frame(steps[4], 0, port, b"\x64\xa3\x02\xbebusy")
                elif mistake == "error":
                    steps[7]["lines"].pop(0)
                elif mistake == "timer":
                    steps[5]["lines"][-1] = "STATE 1 1 2750 true"
                elif mistake == "extra":
                    data = "600002bf"
                    steps[4]["lines"].insert(1, f"TX {port} {data}")
                    steps[4]["out"].insert(0, [port, data])
                elif mistake == "ack":
                    replace_frame(steps[2], 0, port, b"\x60\x00\x02\xbd")
                elif mistake == "duplicate":
                    steps[17]["lines"].pop(1)
                    steps[17]["out"].clear()
                elif mistake == "late":
                    steps[2]["lines"][1:3] = steps[2]["lines"][1:3][::-1]
                    steps[2]["out"].reverse()
                elif mistake == "release":
                    steps[16]["lines"][-1] = "STATE 1 1 247006 false"
                elif mistake == "redispatch":
                    steps[17]["lines"].insert(1, "READ 2 00")
                else:
                    target = steps[{"repair": 6, "delivery": 14, "fresh": -1}[mistake]]
                    packet = bytearray.fromhex(target["out"][0][1])
                    packet[4 if mistake == "repair" else -1] ^= 1
                    replace_frame(target, 0, port, packet)
                self.assertTrue(f.score(spec, row))

    def test_seal_and_reused_process(self):
        with TemporaryDirectory() as directory, patch.object(f, "roster", return_value=[
                ["repair", "immediate", True, 0], ["repair", "immediate", True, 1]]):
            base = Path(directory)
            image, receipt = base / "fixture", base / "receipt"
            image.write_bytes(b"image")
            receipt.write_bytes(b"receipt")
            folder = base / "captures"
            with patch.object(f, "acquire", side_effect=lambda image, digest, s: trial(s)):
                seal = f.capture(folder, image, receipt)
            with self.assertRaisesRegex(ValueError, "copied process"):
                f.verify(folder, image, receipt, seal)
            with self.assertRaisesRegex(ValueError, "unverified manifest"):
                f.verify(folder, image, receipt, "0" * 64)
            image.write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "different schedule"):
                f.verify(folder, image, receipt, seal)
            image.write_bytes(b"image")
            (folder / "001.json").write_bytes((folder / "000.json").read_bytes())
            with self.assertRaisesRegex(ValueError, "unverified 001"):
                f.verify(folder, image, receipt, seal)
            (folder / "001.json").unlink()
            with self.assertRaisesRegex(ValueError, "inventory"):
                f.verify(folder, image, receipt, seal)
