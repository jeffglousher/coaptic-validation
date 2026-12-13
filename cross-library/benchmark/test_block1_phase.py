from copy import deepcopy
import unittest

import block1_phase_view as view
from block1_phase_view import phase, x


class Calibration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = phase.read(x.BASE/view.FILE, view.PACKED)
        cls.base = phase.read(x.BASE/phase.REUSE_ARCHIVE, phase.REUSE_SHA)["plan"]
        cls.report = view.verify(cls.doc, cls.base)

    def test_frozen_schedule_and_budgets(self):
        rows = self.report["rows"]
        self.assertEqual(len(rows), 32)
        self.assertEqual(sum(r["requests"] for r in rows), 9888)
        self.assertEqual(sum(r["atomic"] for r in rows), 576)
        self.assertEqual(sum(r["missed"] for r in rows), 0)
        self.assertEqual(sum(r["outside"] for r in rows), 2)
        self.assertEqual(sum(r["eligible"] for r in rows), 30)
        self.assertEqual({(r["actor"], r["phase"]) for r in rows if not r["eligible"]},
                         {("coaptic","fixed"), ("coaptic","spread")})
        for row in self.report["summary"]:
            self.assertEqual(row["fixed"]["at_floor"]+row["spread"]["at_floor"], 0)
            self.assertFalse(row["eligible"])

    def test_late_second_sender_alone_invalidates_window(self):
        src = next(r for r in self.doc["windows"] if r["phase"] == "fixed"
                   and self.report["rows"][r["index"]]["eligible"])
        row = deepcopy(src)
        # Keep order and the first sender's timestamps intact. Shift the
        # second send and all later events through the end of this group.
        delta = 1_000_000
        for i in range(19,53):
            event = row["events"][i]
            if i != 19:
                event[1] += delta
            event[3] += delta
            event[5] += delta
        changed = view.window(row, self.base["active"])
        self.assertEqual(changed["atomic"], 18)
        self.assertEqual(changed["outside"], 1)
        self.assertFalse(changed["eligible"])

    def test_fixed_window_cannot_be_relabelled_spread(self):
        src = next(r for r in self.doc["windows"] if r["phase"] == "fixed")
        with self.assertRaisesRegex(ValueError, "early release"):
            view.window(dict(src, phase="spread"), self.base["active"])

    def test_missing_repeat_and_wrong_owner(self):
        rows = self.report["rows"]
        with self.assertRaisesRegex(ValueError, "incomplete"):
            view.summary(rows[1:], rows[0]["actor"], "server")
        row = self.doc["windows"][0]
        for change in ({"args":["two","serve"]}, {"observed_worker":row["driver"]}):
            with self.assertRaisesRegex(ValueError, "worker"):
                view.window(dict(row, **change), self.base["active"])

    def test_monotonic_counters_and_tick_size(self):
        for difference in (-phase.TICK, 1):
            row = deepcopy(self.doc["windows"][0])
            row["after"]["driver"][0] = row["before"]["driver"][0]+difference
            with self.assertRaises(ValueError):
                view.window(row, self.base["active"])

    def test_strict_same_direction_on_each_repeat(self):
        rows = [dict(r, eligible=True) for r in self.report["rows"]]
        self.assertEqual(view.summary(rows, "libcoap", "server")["result"], "Unresolved")
        self.assertEqual(view.summary(rows, "libcoap", "driver")["result"], "Fewer zeros")
        rows[0]["eligible"] = False
        self.assertFalse(view.summary(rows, "libcoap", "driver")["eligible"])
