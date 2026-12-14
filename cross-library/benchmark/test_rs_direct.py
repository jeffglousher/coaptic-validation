"""Reject false direct EDHOC credit, mixed builds and damaged correlation evidence."""
from copy import deepcopy
import json
import unittest

from release_progress import ROOT
import rs_direct_view as view


class Direct(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.orig, cls.repeat = [json.loads((ROOT/f"rs-direct-{i}.json").read_bytes()) for i in (1, 2)]
        cls.images = view.verify_inputs(cls.repeat["inputs"], True)

    def reject(self, run, i, changes):
        for path, value in changes:
            with self.subTest(row=i, field=path):
                row = deepcopy(run["rows"][i])
                target = row
                for part in path[:-1]:
                    target = target[part]
                target[path[-1]] = value
                with self.assertRaises(ValueError):
                    view.grade(row, run is self.repeat, self.images)

    def test_release_is_separate(self):
        rows = view.load(ROOT)["rows"]
        self.assertEqual([r["status"] for r in rows], [
            "PARTIAL", "PARTIAL", "FAIL", "BLOCKED", "PARTIAL", "PARTIAL", "FAIL"])
        self.assertEqual([len(r["receipts"]) for r in rows], [2, 1, 0, 0, 2, 2, 1])
        self.assertEqual(rows[2]["formats"], ["65", "missing", "65", "ACK"])
        self.assertEqual(rows[6]["formats"], ["missing", "64", "missing", "64"])
        self.assertEqual(len({r["evidence"] for r in rows}), 7)

    def test_paired_build(self):
        for key, field in (("coaptic", "core"), ("rust", "image"), ("versions", "aiocoap"),
                           ("policy", "grades"), ("sources", "rs_direct.py")):
            info = deepcopy(self.repeat["inputs"])
            info[key][field] = "alternate"
            with self.assertRaises(ValueError):
                view.verify_inputs(info, True)

    def test_correlation_and_shape(self):
        p = self.repeat["rows"][1]["packets"]
        self.reject(self.repeat, 1, [(("packets", i, key), value) for i, key, value in [
            (0, "path", False), (1, "number", 3), (1, "exchange", p[3]["exchange"]),
            (1, "mid_sha256", p[3]["mid_sha256"]), (2, "sender", view.R),
            (2, "at", p[0]["at"]), (3, "code", 0), (3, "payload", 10), (3, "tkl", 0),
            (1, "format", 65), (2, "options", [11, 11]), (2, "size", 54), (0, "kind", False)]])
        self.reject(self.orig, 2, [(("packets", 3, "number"), 4), (("packets", 3, "size"), 5)])

    def test_no_unobserved_completion(self):
        self.reject(self.orig, 3, [(("sessions",), [view.R]), (("python_socket",), True),
                                  (("packets",), self.repeat["rows"][2]["packets"])])
        self.reject(self.orig, 1, [(("sessions",), [view.R, view.A])])
        self.reject(self.repeat, 1, [(("completion_before_stop",), False),
                                     (("owners", view.R, "image"), self.images[view.A]),
                                     (("owners", view.R, "role"), "initiator"),
                                     (("exits", view.A, "diagnostic"), True), (("hook",), [0, 1]),
                                     (("distinct",), False), (("app_idle",), False)])
        self.reject(self.repeat, 2, [(("python_socket",), False), (("binding",), "loopback"),
                                     (("sessions",), [view.R, view.P])])

    def test_format_loss_overrides_two_receipts(self):
        row = deepcopy(self.repeat["rows"][0])
        event = row["packets"][3]
        event.update(options=[], format=None, size=event["size"]-2)
        status, reason = view.grade(row, True, self.images)
        self.assertEqual(status, "FAIL")
        self.assertIn("M4", reason)
        self.assertNotIn("Only the Rust responder", reason)

    def test_windows_checkout_and_changed_evidence(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as folder:
            root = Path(folder)
            for i in (1, 2):
                dest = root / f"rs-direct-{i}.json"
                raw = (ROOT / dest.name).read_bytes().rstrip(b"\r\n")
                dest.write_bytes(raw + b"\r\n")
            self.assertEqual(view.load(root), view.load(ROOT))
            dest.write_bytes(raw.replace(b"wildcard", b"loopback") + b"\n")
            with self.assertRaises(ValueError):
                view.load(root)
