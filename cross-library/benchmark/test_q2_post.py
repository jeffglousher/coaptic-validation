"""Independent POST response vectors, service failures and invalid evidence."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import q2_post as p


def model(spec):
    ports = [30221, 30222]
    worker = [73, 374, 30220]
    row = dict(owner=worker, after=worker[:], ports=ports, mode=spec[:2], spec=spec, steps=[])
    mid = 0
    for pos, step in enumerate(p.schedule(*spec)):
        port = ports[step.channel]
        req = step.request
        lines = [f"RX {port} {req.hex()}"] if req else []
        if pos == 0:
            lines.append("WRITE 1 6368616e6765")
            if spec[1] == "deferred":
                lines.append("HANDLE 1")
        out = []

        def block(n):
            chunk = ("0123456789abcdef", "ABCDEFGHIJKLMNOP", "xyz")[n].encode()
            return (b"\x54\x44" + mid.to_bytes(2, "big") + step.token
                    + bytes.fromhex("427631812a2125d1012331") + bytes([(8, 24, 32)[n]]) + b"\xff" + chunk)

        if step.channel:
            out.append(b"\x62\x45"+req[2:6]+b"\xff\x00\x00\x00\x01")
        elif step.error:
            out.append(b"\x54\xa3"+mid.to_bytes(2, "big")+req[4:8])
            mid += 1
        else:
            for number in step.blocks:
                out.append(block(number))
                mid += 1
        lines.extend(f"TX {port} {pkt.hex()}" for pkt in out)
        if step.action == "drop":
            lines.extend([f"PENDING {port} {block(0).hex()}", "POLL_PENDING", "SEND_DROPPED", "CANCELLED"])
        elif step.interrupted is not None:
            lines.extend([f"REFUSED {port} {block(step.interrupted).hex()}", "IO_ERROR"])
        else:
            lines.append("ASYNC_OK" if step.action == "async" else "POLL_OK")
        lines.append(f"STATE 1 0 {int(step.occupied)}")
        row["steps"].append(dict(cmd=[step.action, step.at, step.channel, req.hex()],
                                 lines=lines, out=[[port, pkt.hex()] for pkt in out]))
    for i, event in enumerate(row["steps"]):
        event.update(start=2*i, end=2*i+1)
    return row


def replace(event, raw, dest=None):
    port, before = event["out"][0]
    dest = port if dest is None else dest
    event["out"][0] = [dest, raw]
    event["lines"][event["lines"].index(f"TX {port} {before}")] = f"TX {dest} {raw}"


PENDING = ["borrowed", "deferred", "combined", "poll", "fresh-first", 0]
CUT = ["static", "deferred", "plain", "cut2", "original-first", 0]
DROP = ["static", "immediate", "plain", "drop", "quiet", 1]


class TaggedPost(unittest.TestCase):
    def test_complete_roster(self):
        cases = p.roster()
        self.assertEqual(len(set(map(tuple, cases))), 200)
        self.assertEqual([s[:-1] for s in cases[:100]], [s[:-1] for s in reversed(cases[100:])])
        self.assertEqual(sum(s[1] == "deferred" for s in cases), 56)
        self.assertEqual(sum(s[3].startswith(("drop", "refuse")) for s in cases), 96)
        for spec in cases:
            with self.subTest(spec=spec):
                self.assertFalse(p.score(spec, model(spec)))

    def test_probe_and_retry_wire(self):
        steps = list(p.schedule(*PENDING))
        self.assertEqual([s.at for s in steps], [1, 3, 4, 5, 6, 7, 247011])
        self.assertEqual(steps[0].request.hex(),
                         "540200206f726967b675706c6f6164436e3d3103783d32d10308d1f8410142ff6368616e6765")
        self.assertEqual(steps[1].request.hex(),
                         "5402003c6e657874b675706c6f6164436e3d3103783d32d003d1f8410142")
        self.assertEqual(steps[2].request[4:8], b"orig")
        self.assertEqual(steps[3].blocks, (0, 1, 2))
        self.assertEqual(steps[4].request.hex(), "420100556374b5636f756e74")
        cut = list(p.schedule(*CUT))
        self.assertEqual(cut[1].blocks, (0, 1))
        self.assertEqual([s.request[4:8] for s in cut[2:4]], [b"orig", b"next"])
        self.assertEqual(cut[4].action, "complete")

    def test_busy_code_cannot_hide_a_second_handler_call(self):
        row = model(PENDING)
        step = row["steps"][1]
        step["lines"][1:1] = ["WRITE 2 ", "HANDLE 0"]
        for event in row["steps"][1:]:
            event["lines"][-1] = event["lines"][-1].replace("STATE 1", "STATE 2")
        counter = row["steps"][-3]
        replace(counter, counter["out"][0][1][:-2]+"02")
        errors = p.score(PENDING, row)
        self.assertEqual(errors, [[3, ["deferred handle", "handler"]], [6, ["counter"]]])
        row = model(PENDING)
        counter = row["steps"][-3]
        replace(counter, counter["out"][0][1][:-2]+"02")
        self.assertEqual(p.score(PENDING, row), [[6, ["counter"]]])

    def test_failed_probe_survives_complete_retry(self):
        for defect in ("busy", "token", "payload", "metadata", "mid", "peer"):
            with self.subTest(defect=defect):
                row = model(CUT)
                event = row["steps"][2]
                raw = event["out"][0][1]
                altered = dict(busy="54a300026f726967d10101", token=raw.replace("6f726967", "6e657874"),
                               payload=raw[:-2]+"00", metadata=raw.replace("7631", "7632"),
                               mid=raw[:4]+"0000"+raw[8:], peer=raw)
                replace(event, altered[defect], row["ports"][1] if defect == "peer" else None)
                self.assertEqual(p.score(CUT, row)[0][0], 3)

    def test_expiry_and_send_attempt(self):
        row = model(CUT)
        row["steps"][-1]["lines"][-1] = "STATE 1 0 1"
        self.assertEqual(p.score(CUT, row), [[247011, ["state"]]])
        row = model(CUT)
        event = row["steps"][1]
        event["lines"][-3] = event["lines"][-3][:-2]+"00"
        self.assertIn("attempt fragment bytes", p.score(CUT, row)[0][1])

    def test_invalid_receipts(self):
        for marker in ("PENDING ", "POLL_PENDING", "SEND_DROPPED", "CANCELLED"):
            row = model(DROP)
            step = row["steps"][0]
            step["lines"] = [s for s in step["lines"] if not s.startswith(marker)]
            with self.subTest(marker=marker), self.assertRaises(ValueError):
                p.score(DROP, row)
        for defect in ("clock", "backing", "worker", "delivery", "order", "end", "socket"):
            row = model(CUT)
            event = row["steps"][2]
            if defect == "clock":
                event["cmd"][1] = 3.0
            elif defect == "backing":
                row["mode"][0] = "borrowed"
            elif defect == "worker":
                row["after"][0] = 73.0
            elif defect == "delivery":
                event["out"].clear()
            elif defect == "order":
                lines = row["steps"][1]["lines"]
                lines[1], lines[2] = lines[2], lines[1]
            elif defect == "end":
                row["steps"].pop()
            else:
                replace(event, event["out"][0][1], 30223)
            with self.subTest(defect=defect), self.assertRaises(ValueError):
                p.score(CUT, row)

    def test_missing_original_handle_is_a_saved_failure(self):
        row = model(CUT)
        row["steps"][0]["lines"][2] = "HANDLE 0"
        for step in (row["steps"][1], row["steps"][4]):
            step.update(lines=["NO_HANDLE", "STATE 1 0 0"], out=[])
        issues = p.score(CUT, row)
        self.assertIn("deferred handle", issues[0][1])
        self.assertEqual([at for at, why in issues if "no original handle" in why], [2, 5])
        row["steps"][0]["lines"][2] = "HANDLE 1"
        with self.assertRaises(ValueError):
            p.score(CUT, row)

    def test_translated_copy_under_other_mode(self):
        other = ["borrowed", *CUT[1:]]
        with TemporaryDirectory() as tmp, patch.object(p, "roster", return_value=[CUT, other]):
            root = Path(tmp)
            image, receipt = root/"fixture", root/"receipt"
            image.write_bytes(b"image")
            receipt.write_bytes(b"build")
            for delta in (0, 1):
                copied = model(other)
                copied["owner"][0] = copied["after"][0] = 74
                copied["ports"][0] = 30321
                for event in copied["steps"]:
                    event["start"] += 300
                    event["end"] += 300
                    event["lines"] = [s.replace(" 30221 ", " 30321 ") for s in event["lines"]]
                    for packet in event["out"]:
                        if packet[0] == 30221:
                            packet[0] = 30321
                copied["steps"][-1]["end"] += delta
                args = (root/str(delta), image, receipt)
                with patch.object(p, "acquire", side_effect=[model(CUT), copied]):
                    seal = p.fetch.capture(*args, p.PROFILE, driver=p)
                if not delta:
                    with self.assertRaisesRegex(ValueError, "copied step history"):
                        p.fetch.verify(*args, seal, p.PROFILE, driver=p)
                else:
                    report = p.fetch.verify(*args, seal, p.PROFILE, driver=p)
                    self.assertEqual([r["verdict"] for r in report["results"]], ["PASS", "PASS"])

    def test_chronology(self):
        for field, value in (("start", 0), ("end", 2), ("start", 2.0), ("end", True)):
            row = model(CUT)
            row["steps"][1][field] = value
            with self.subTest(field=field, value=value), self.assertRaisesRegex(ValueError, "chronology"):
                p.fetch.history(row, 0)

    def test_replay_rejects_copied_process_and_different_build(self):
        with TemporaryDirectory() as tmp, patch.object(p, "roster", return_value=[PENDING, CUT]):
            root = Path(tmp)
            image, receipt = root/"fixture", root/"receipt"
            image.write_bytes(b"image")
            receipt.write_bytes(b"build")
            args = (root/"capture", image, receipt)
            with patch.object(p, "acquire", side_effect=lambda i, h, s: model(s)):
                seal = p.fetch.capture(*args, p.PROFILE, driver=p)
            with self.assertRaisesRegex(ValueError, "copied process"):
                p.fetch.verify(*args, seal, p.PROFILE, driver=p)
            receipt.write_bytes(b"other")
            with self.assertRaisesRegex(ValueError, "different schedule"):
                p.fetch.verify(*args, seal, p.PROFILE, driver=p)
