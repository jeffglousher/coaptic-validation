from copy import deepcopy
import unittest

from plgd_report import ROOT
import block1_meta_field_view as view


class NewReleaseField(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = view.candidate.phase.read(ROOT/view.FILE,view.SHA)
        cls.previous = view.original.metadata(ROOT)
        cls.profile = view.metadata(ROOT,cls.previous,view.SUITE)

    def test_baseline_isolation(self):
        d = view.load(ROOT)
        self.assertNotEqual(d["core"],view.original.current.CORE)
        changed = [k for k,v in self.previous["images"].items() if self.profile["images"][k]!=v]
        self.assertEqual(changed,["coaptic"])
        self.assertEqual(d["bytes"],self.previous["oracle"])
        self.assertEqual(len(d["windows"]),55)
        self.assertTrue(all(r["evidence"]==view.FILE+f"#/windows/{i}"
                            for i,r in enumerate(d["windows"])))
        md = view.markdown(d)
        for value in (d["suite"],d["core"],d["evidence"]):
            self.assertIn(value,md)
        self.assertNotIn(view.original.FILE,md)
        for r in d["results"]:
            self.assertEqual(r["confirmed"],10240)
            self.assertEqual(r["eligible"],not r["misses"] and r["actor"]!="coap-rs")
            self.assertEqual(r["m_clear"],153600 if r["actor"]=="coap-rs" else 0)

    def test_predecessor_and_mixed_sources(self):
        for key in ("suite","core","previous","images","build","policy","reference","collector"):
            with self.subTest(key=key):
                data = deepcopy(self.doc)
                data["plan"][key] = self.previous.get(key,"earlier")
                data["finish"]["plan"] = view.original.slots.digest(data["plan"])
                with self.assertRaisesRegex(ValueError,"changed schedule or release"):
                    view.original.replay(data,self.profile,finish=view.END)

    def test_pilot_and_repeats_do_not_substitute(self):
        for change in ("pilot","clock","partial","previous","mode","sample","actor"):
            with self.subTest(change=change):
                data = deepcopy(self.doc)
                r = data["windows"][5]
                if change=="pilot":
                    r["label"] = "pilot"
                if change=="clock":
                    r["groups"][2][0] = 1
                if change=="partial":
                    r["groups"].pop()
                if change=="previous":
                    r["binding"]["image"] = self.previous["images"]["coaptic"]
                if change=="mode":
                    r["args"][0] = "short"
                if change=="sample":
                    r["after"]["server"][0] = r["before"]["server"][0]-1
                if change=="actor":
                    r["actor"] = "libcoap"
                data["finish"]["hashes"][5] = view.original.slots.digest(r,True)
                with self.assertRaises(ValueError) as err:
                    view.original.replay(data,self.profile,finish=view.END)
                self.assertNotIn("unsealed campaign",str(err.exception))

    def test_miss_accounting_across_windows(self):
        for source,go,python in (
                (view.original, (206,1,0,199,130,78), (4525,0,1,169,170,512)),
                (view, (1058,0,1,415,320,217), (5087,0,0,32,1,512))):
            doc = source.load(ROOT)
            for r in doc["results"]:
                counts = r["trace"]
                expected = {"go-coap":go,"aiocoap":python}.get(r["actor"],(0,)*6)
                self.assertEqual((counts["previous"],counts["first"],counts["second"],
                                  counts["full"],counts["short"],r["longest"][2]),expected)
                self.assertEqual(sum(counts.values()),r["misses"])
                self.assertEqual(counts["previous"]+counts["first"],r["late_start"])

    def test_cpu_order_and_gap(self):
        doc = view.load(ROOT)
        rows = doc["windows"][5:]
        self.assertEqual(len(rows),50)
        for c in doc["comparisons"]:
            control = c["controls"][0]
            def readings(arm,name):
                return [w["server"]["cpu_ns"] for w in rows
                        if w["actor"]==name and w["arm"]==arm]
            a,b,c1,d = (readings(arm,name) for arm in ("primary","repeat")
                        for name in ("coaptic",c["peer"]))
            self.assertTrue(all(len(v)==5 for v in (a,b,c1,d)))
            gap = max(abs(x-y) for x,y in zip(a+b,c1+d,strict=True))
            diffs = [x-y for x,y in zip(a+c1,b+d,strict=True)]
            self.assertEqual(gap,control["gap"])
            self.assertEqual(sum(v<0 for v in diffs),control["lower"])
            self.assertEqual(sum(abs(v)>gap for v in diffs),control["beyond"])
            eligible = all(t["eligible"] for t in doc["results"] if t["actor"] in ("coaptic",c["peer"]))
            floor = all(w["server"]["at_floor"] for w in rows if w["actor"] in ("coaptic",c["peer"]))
            expected = ("INELIGIBLE" if not eligible else "LOWER" if floor and max(diffs)<-gap else
                        "HIGHER" if floor and min(diffs)>gap else "UNRESOLVED")
            self.assertEqual(c["server_time"],expected)
