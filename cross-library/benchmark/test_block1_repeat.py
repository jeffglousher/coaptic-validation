from copy import deepcopy
from math import ceil
import unittest

from plgd_report import ROOT
import block1_repeat_view as view
from block1_repeat_view import pace, slots


class CurrentCosts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        read = pace.phase.read
        cls.first = read(ROOT/view.PILOT,view.PILOT_SHA)
        cls.full = read(ROOT/view.FILE,view.SHA)
        cls.meta = view.metadata(ROOT)
        cls.data = view.load(ROOT)

    def test_all_windows_and_independent_costs(self):
        self.assertEqual(self.data["cpu_rank"],"UNRESOLVED")
        self.assertEqual([x["uploads"] for x in self.data["overview"]],[24576,24576])
        self.assertEqual(len(self.data["pilot"]),2)
        for raw,r in zip(self.full["windows"],self.data["rows"],strict=True):
            self.assertEqual(r["verified"],3072)
            for key in ("driver","server"):
                ticks = raw["after"][key][0]-raw["before"][key][0]
                self.assertEqual(r[key]["cpu_ns"],ticks)
                self.assertAlmostEqual(r[key]["us_per_upload"],ticks/3072000,delta=0.000501)
            delays = sorted(t-i*10**9//97 for i,(_,_,t) in enumerate(raw["groups"]))
            self.assertEqual(r["p99"],delays[ceil(1536*0.99)-1])
            self.assertEqual(r["jitter"],r["p99"]-delays[767])
            self.assertEqual(r["misses"],r["late_start"]+r["late_finish"])

    def test_deadline_equality_and_pilot_exclusion(self):
        d = 10**9//97
        self.assertEqual(view.partition([[0,1,d-1]]),(0,0))
        self.assertEqual(view.partition([[0,1,d]]),(0,1))
        self.assertEqual(view.partition([[d,d,d+1]]),(1,0))
        self.assertEqual(view.partition([[0,1,d-1],[d,d+1,2*10**9//97]]),(0,1))
        copy = deepcopy(self.data)
        for row in copy["overview"]:
            row["misses"] = 0
        for row in copy["rows"]:
            row["misses"] = 0
        for row in copy["pilot"]:
            row["misses"] = 1536
        groups = [[0,1,d-1]]
        raw = dict(windows=[dict(groups=deepcopy(groups)) for _ in copy["rows"]])
        raw["windows"][0]["groups"][0][2] = d
        copy["rows"][0]["misses"] = copy["overview"][0]["misses"] = 1
        view.deadlines(copy,raw)
        self.assertEqual([r["deadline"] for r in copy["overview"]],["FAIL","PASS"])

    def test_rounds_match_controls(self):
        for v in self.data["timing"]:
            a,b,c,d = [self.data["rows"][i] for i in v["windows"]]
            self.assertEqual([r["arm"] for r in (a,b,c,d)],list(pace.ARMS))
            self.assertEqual(v["primary"],a["p99"]-b["p99"])
            self.assertEqual(v["repeat"],c["p99"]-d["p99"])
            self.assertEqual(v["coaptic"],abs(c["p99"]-a["p99"]))
            self.assertEqual(v["libcoap"],abs(d["p99"]-b["p99"]))

    def test_composed_phases(self):
        windows = self.first["windows"] + self.full["windows"]
        for case in ("driver","worker","birth","counter","overlap"):
            with self.subTest(case=case):
                rows = deepcopy(windows)
                if case=="driver":
                    for row in rows[2:]:
                        row["driver"] += 1
                if case=="worker":
                    rows[2]["binding"] = rows[1]["binding"]
                    rows[2]["born_us"] = rows[1]["born_us"]
                if case=="birth":
                    for row in rows[2:]:
                        row["born_us"] += 10**8
                if case=="counter":
                    rows[2]["idle_start"]["driver"][1] = 1
                if case=="overlap":
                    rows[2]["start"] = rows[1]["end"]
                with self.assertRaises(ValueError):
                    view.continuity(rows)

    def test_changed_windows_even_if_resealed(self):
        for case in ("arm","body","release","clock","floor","miss","image","seal"):
            with self.subTest(case=case):
                data = deepcopy(self.full)
                r = data["windows"][0]
                if case=="arm":
                    r["arm"] = "libcoap"
                if case=="body":
                    r["transcript"] = view.gate.TRANSCRIPT["libcoap"]
                if case=="release":
                    r["groups"][2][0] = 0
                if case=="clock":
                    r["groups"][5][2] = r["elapsed_ns"]+1
                if case=="floor":
                    r["after"]["server"][0] += 1
                if case=="miss":
                    r["complete"] = False
                if case=="image":
                    r["binding"]["image"] = self.meta["images"]["libcoap"]
                if case=="seal":
                    data["plan"]["pilot_finish"] = "a"*64
                data["finish"]["hashes"][0] = slots.digest(r,True)
                data["finish"]["plan"] = slots.digest(data["plan"])
                with self.assertRaises(ValueError):
                    view.check(self.first,data,self.meta)

    def test_plausible_substitution_before_rendering(self):
        for which in ("peer","fabricated"):
            with self.subTest(which=which):
                trial = deepcopy(self.full)
                r,peer = trial["windows"][:2]
                if which=="peer":
                    r["groups"] = deepcopy(peer["groups"])
                else:
                    ticks = [g*10**9//97 for g in range(1536)]
                    r["groups"] = [[n,n,n+1] for n in ticks]
                trial["finish"]["hashes"][0] = slots.digest(r,True)
                with self.assertRaisesRegex(ValueError,"changed trial"):
                    view.check(self.first,trial,self.meta)

    def test_reports_link_the_right_data(self):
        text = view.markdown(self.data)
        self.assertIn(view.SUITE,text)
        self.assertIn(view.current.CORE,text)
        self.assertNotIn(view.history.FILE,text)
        self.assertNotIn(view.history.PILOT_FILE,text)
        self.assertEqual(text.count(view.FILE+"#/windows/"),16)
        self.assertEqual(text.count(view.PILOT+"#/windows/"),2)
