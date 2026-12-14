from copy import deepcopy
import unittest

import block1_window_view as view


class WindowLayout(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = view.x.BASE
        cls.doc = view.phase.read(root/view.FILE,view.PACKED)
        cls.base = view.phase.read(root/view.anchor.FILE,view.anchor.PACKED)
        cls.before = view.anchor.load(root)
        cls.result = view.load(root)

    def test_all_arms_match_with_fixed_capacities(self):
        result = self.result
        self.assertEqual(result["status"],"PASS")
        self.assertEqual(result["core"],view.CORE)
        self.assertEqual(result["before"],{"two":35528,"three":40312,"short":31096})
        self.assertEqual(result["sizes"],{"two":35504,"three":40280,"short":31064})
        self.assertEqual(result["saved"],{"two":24,"three":32,"short":32})
        self.assertEqual(result["required"],result["saved"])
        self.assertEqual((result["identical"],result["exchanges"]),(990,990))
        rows = result["rows"]
        self.assertTrue(all(r["matched"] and r["wire_match"] for r in rows))
        self.assertEqual([r["arm"] for r in rows if r["three"]=="FAIL"],
                         ["two","coap-rs","coap-rs","two"])
        self.assertEqual(sum(r["m_clear"] for r in rows),120)

    def compare(self,events=None,sizes=None):
        rows = [{k:v for k,v in r.items() if k not in ("matched","wire_match","identical")}
                for r in self.result["rows"]]
        return view.compare(events or self.doc["windows"],self.base["windows"],
                            rows,self.before,sizes or self.result["sizes"])

    def test_one_smaller_arm_cannot_cover_a_miss(self):
        self.assertEqual(self.compare()["status"],"PASS")
        for arm in self.result["sizes"]:
            sizes = {k:v-64 for k,v in self.result["sizes"].items()}
            sizes[arm] = self.result["sizes"][arm]+1
            self.assertEqual(self.compare(sizes=sizes)["status"],"FAIL")

    def test_strict_wire_equality_even_for_unchanged_service(self):
        for field in (0,2,4,"extra","missing"):
            events = deepcopy(self.doc["windows"])
            e = events[-1]["events"]
            if field=="extra":
                e.append(e[0])
            elif field=="missing":
                e.pop()
            else:
                e[0][field] = 0 if field==0 else "00"
            result = self.compare(events)
            self.assertTrue(all(r["matched"] for r in result["rows"]))
            self.assertEqual(result["status"],"FAIL")
            self.assertFalse(result["rows"][-1]["wire_match"])

    def test_verify_recomputes_the_prior_from_raw_records(self):
        root = view.x.BASE
        depth = view.phase.read(root/view.q.ref.FILE,view.q.ref.PACKED)
        control = view.phase.read(root/view.phase.REUSE_ARCHIVE,view.phase.REUSE_SHA)["plan"]
        for field in ("three","short","two"):
            baseline = deepcopy(self.base)
            baseline["plan"]["build"]["sizes"][field] += 1000000
            with self.subTest(field=field),self.assertRaises(ValueError):
                view.verify(self.doc,baseline,depth,control)
        changed = deepcopy(self.base)
        changed["windows"][1]["events"][4][4] = "00"
        with self.assertRaises(ValueError):
            view.verify(self.doc,changed,depth,control)

    def test_unmatched_build_inputs_fail(self):
        baseline = self.base["plan"]["build"]
        for field in ("binary","lock","core","jobs","modes","features","fresh"):
            build = deepcopy(self.doc["plan"]["build"])
            if field in ("features","fresh"):
                build["units"]["coaptic"][field] = True
            else:
                build[field] = None
            with self.subTest(field=field),self.assertRaises(ValueError):
                view.verify_build(build,baseline)
