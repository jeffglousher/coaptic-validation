from copy import deepcopy
import unittest

from plgd_report import ROOT
import block1_four_view as v


class Four(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = v.phase.read(ROOT/v.FILE,v.PACKED)
        cls.original = v.phase.read(ROOT/v.earlier.FILE,v.earlier.PACKED)

    def test_repeats(self):
        d = v.load(ROOT)
        self.assertEqual(d["delta"],dict(four=4776,short4=1704))
        self.assertEqual(d["sizes"],dict(three=40280,four=45056,short4=32768))
        self.assertEqual([d[k] for k in ("same","controls","identical","observed")],[10,10,878,878])
        self.assertEqual(sum(r["requests"] for r in d["rows"]),1242)
        for r in d["rows"]:
            levels = {"three":2,"coap-rs":0}.get(r["arm"],3)
            self.assertEqual(r["targets"],["PASS"]*levels+["FAIL"]*(3-levels))
            self.assertTrue(r["fresh"])
            self.assertEqual(r["survivors"],r["held"]-1)
        self.assertIn(d["suite"],v.markdown(d))

    def test_changed_control_stays_visible(self):
        rows = v.load(ROOT)["rows"]
        raw = deepcopy(self.doc["windows"])
        raw[1]["events"][1][4] = raw[1]["events"][2][4]
        changes = v.compare(rows,raw,self.original)
        self.assertEqual(changes,dict(same=9,controls=10,identical=787,observed=878))
        self.assertFalse(rows[1]["matched"])
        self.assertIsNone(rows[0]["matched"])

    def test_build_bindings(self):
        w = v.baseline.current
        previous = v.phase.read(ROOT/w.FILE,w.PACKED)["plan"]["build"]
        for change in ("library","example","size","checkout","units","profile","mode","compiler",
                       "lock","source","builder","fresh","log"):
            build = deepcopy(self.doc["plan"]["build"])
            lib = build["units"]["coaptic"]
            peer = build["units"][v.study.NAME]
            with self.subTest(change=change):
                if change=="library":
                    lib["files"][0] = "0"*64
                if change=="example":
                    peer["files"][0] = "0"*64
                if change=="units":
                    build["args"][-1] = v.study.OLD.NAME
                if change=="size":
                    build["sizes"]["three"] += 8
                if change=="checkout":
                    build["checkout"] = w.CORE
                if change=="mode":
                    build["modes"]["four"][1] = 1024
                if change=="profile":
                    lib["profile"]["opt_level"] = "1"
                if change=="compiler":
                    build["rust"] += " "
                if change in ("lock","source","builder","log"):
                    build[change] = "0"*64
                if change=="fresh":
                    peer["fresh"] = True
                with self.assertRaises(ValueError) as error:
                    v.check_build(build,previous)
                if change!="log":
                    self.assertNotEqual(str(error.exception),"unsealed build")

    def test_different_population(self):
        for what in ("empty","drop","old","alias","receiver","complete","seal"):
            with self.subTest(what=what):
                d = deepcopy(self.doc)
                w = d["windows"][0]
                if what=="empty":
                    d["windows"] = []
                if what=="drop":
                    d["windows"].pop()
                if what=="old":
                    d["plan"]["baseline"] = "0"*64
                if what=="alias":
                    w["ports"][3] = w["ports"][0]
                if what=="receiver":
                    w["binding"]["image"] = self.original["plan"]["images"]["coaptic"]
                if what=="complete":
                    w["complete"] = False
                if what=="seal":
                    w["memory"][3][2] += 4096
                d["finish"]["hashes"][0] = v.digest(w,True)
                with self.assertRaises(ValueError):
                    v.verify(d,ROOT)
