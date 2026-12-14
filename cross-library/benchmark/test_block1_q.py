from copy import deepcopy
import unittest

import block1_q_view as view
from release_progress import ROOT


class CompactReceipt(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.record = view.phase.read(ROOT/view.FILE, view.PACKED)
        cls.prior = view.phase.read(ROOT/view.q.ref.FILE, view.q.ref.PACKED)
        cls.control = view.phase.read(ROOT/view.phase.REUSE_ARCHIVE, view.phase.REUSE_SHA)["plan"]

    def test_regression_keeps_failures(self):
        result = view.load(ROOT)
        rows = result["rows"]
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["saved"], {"two":24, "three":32, "short":32})
        self.assertTrue(all(r["matched"] for r in rows))
        self.assertEqual(sum(r["requests"] for r in rows), 990)
        self.assertEqual((result["identical"], result["exchanges"]), (990, 990))
        self.assertEqual(sum(r["counts"][-1] for r in rows), 54)
        self.assertEqual([r["arm"] for r in rows if r["three"] == "FAIL"],
                         ["two", "coap-rs", "coap-rs", "two"])
        self.assertEqual(sum(r["m_clear"] for r in rows), 120)

    def test_identical_exchange_requires_both_directions_in_the_same_lane(self):
        event = self.record["windows"][0]["events"][0]
        for i in range(5):
            changed = list(event)
            changed[i] = None
            self.assertEqual(view.identical_exchanges([event], [changed]), int(i in (1, 3)))

    def test_pairing_changes(self):
        for path, value in [
            (("plan","build","units","coaptic","fresh"), True),
            (("plan","build","units",view.q.build.NAME,"features"), ["other"]),
            (("plan","build","sizes","two"), 32000),
            (("plan","reference","images","libcoap"), "another"),
            (("windows",0,"arm"), "short"), (("windows",0,"events"), []),
            (("windows",2,"lanes"), [2,1,0])]:
            with self.subTest(path=path):
                changed = deepcopy(self.record)
                field = changed
                for key in path[:-1]:
                    field = field[key]
                field[path[-1]] = value
                with self.assertRaises(ValueError):
                    view.verify(changed, self.prior, self.control)

    def test_match_only_discounts_process_memory(self):
        a = view.q.ref.load(ROOT)["rows"][0]
        for key in a:
            with self.subTest(key=key):
                self.assertEqual(view.matches(a, dict(a, **{key:None})), key in ("private", "peak"))
