"""Source binding and observation boundaries for the first authenticated application PUT."""
from copy import deepcopy
import json
import unittest

import first_put_view as view
from release_progress import ROOT


class FirstPut(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.capture = json.loads((ROOT/view.FILE).read_bytes())

    def reject(self, edits):
        for path, value in edits:
            with self.subTest(path=path):
                trial = deepcopy(self.capture)
                obj = trial
                for key in path[:-1]:
                    obj = obj[key]
                obj[path[-1]] = value
                with self.assertRaises(ValueError):
                    view.replay(trial, ROOT)

    def test_independent_roles(self):
        result = view.load(ROOT)
        self.assertEqual(len(result["rows"]), 32)
        self.assertEqual(len({r["evidence"] for r in result["rows"]}), 32)
        self.assertEqual([r["count"] for r in result["overview"]], [8]*4)
        self.assertEqual([r["verified"][0] for r in result["overview"]],
                         [14417300, 17929700, 13983850, 22006550])
        self.assertEqual(result["overview"][0]["setup"][0], 12538750)
        self.assertEqual(result["overview"][0]["put"][0], 288300)
        self.assertTrue(all(r["status"] == "PASS" for r in result["rows"]))

    def test_owner_and_scope(self):
        other = self.capture["rows"][0]
        self.reject([
            (("inputs", "source", "core", "commit"), view.OLD),
            (("inputs", "native", "libedhoc"), view.CORE),
            (("inputs", "versions", "aiocoap"), "alternate"),
            (("rows", 1, "owners", "libedhoc"), other["owners"]["libedhoc"]),
            (("rows", 1, "owners", "coaptic", "role"), "responder"),
            (("rows", 1, "owners", "coaptic", "image"), other["owners"]["coaptic"]["image"]),
            (("rows", 1, "case", 3), True),
            (("rows",), self.capture["rows"][:-1])])

    def test_receipt_boundaries(self):
        pid = self.capture["rows"][0]["owners"]["coaptic"]["pid"]
        self.reject([(("rows", 0, "owners", "libedhoc", "pid"), pid),
                     (("rows", 0, "owners", "libedhoc", "pid"), 2**32),
                     (("rows", 0, "owners", "libedhoc", "other"), 1),
                     (("rows", 0, "extra"), "unexpected"),
                     (("extra",), "unexpected"),
                     (("finished",), "2030-01-01T00:00:00+00:00"),
                     (("finished",), self.capture["finished"].split("+")[0])])

    def test_timing_boundaries(self):
        row = self.capture["rows"][0]
        self.reject([(("rows", 0, "context_at"), row["events"][4]["at"]),
                     (("rows", 0, "events", 2, "at"), row["events"][0]["at"]),
                     (("rows", 0, "verified_at"), row["events"][5]["at"]),
                     (("rows", 0, "end"), row["ready"])])

    def test_work_and_completion(self):
        self.reject([(("rows", 0, "stats", 0, "handled_count"), 1),
                     (("rows", 0, "stats", 0, "response_count"), True),
                     (("rows", 0, "stats", 0, "response_count"), 0),
                     (("rows", 4, "stats", 0, "handled_count"), 0),
                     (("rows", 0, "checks"), view.CHECKS[:-1]),
                     (("rows", 0, "issue"), "PUT/TimeoutError"),
                     (("rows", 0, "stops", 1, "exit"), 1)])

    def test_unpaired_or_duplicate_traffic(self):
        events = self.capture["rows"][0]["events"]
        self.reject([(("rows", 0, "events", 5, "mid"), events[2]["mid"]),
                     (("rows", 0, "events", 5, "exchange"), events[2]["exchange"]),
                     (("rows", 0, "events", 3, "direction"), "receive"),
                     (("rows", 1, "events", 0, "sha256"), events[0]["sha256"]),
                     (("rows", 0, "events", 5, "opts"), []),
                     (("rows", 0, "events"), events[:4])])

    def test_gap_is_within_round(self):
        rows = deepcopy(view.load(ROOT)["rows"])
        for i, value in zip((0, 3, 13, 14, 16, 19, 29, 30), (2, 3, 5, 8, 70, 71, 100, 101)):
            self.assertEqual((rows[i]["role"], rows[i]["core"]), (view.I, view.CORE))
            rows[i]["setup"] = value
        self.assertEqual(view.summarize(rows)[0]["setup"], [39, 2, 101, 3])
