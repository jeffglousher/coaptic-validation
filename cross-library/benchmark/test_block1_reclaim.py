from copy import deepcopy
import unittest

import block1_reclaim_view as v
from plgd_report import ROOT


class Reclaim(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = v.phase.read(ROOT/v.FILE,v.PACKED)

    def test_cases(self):
        data = v.load(ROOT)
        rows = data["rows"]
        self.assertEqual(len(rows),14)
        for key,total in dict(requests=1146,held=48,m_clear=150,survivors=34,fresh=14).items():
            self.assertEqual(sum(r[key] for r in rows),total)
        expected = {"two":1,"three":2,"short":2,"coap-rs":0}
        for r in rows:
            count = expected.get(r["arm"],3)
            self.assertEqual(r["targets"],["PASS"]*count+["FAIL"]*(3-count))
            self.assertEqual(r["counts"],[0]*5+[1,1]+list(range(2,r["held"]+2)))
            self.assertEqual(len(r["peak"]),9)
            self.assertEqual(len(r["private"]),9)
        self.assertIn(data["suite"],v.markdown(data))

    def test_refusal_format(self):
        changed = 0
        for r in self.doc["windows"]:
            for i,event in enumerate(r["events"]):
                if event[4][2:4]!="8d":
                    continue
                w = deepcopy(r)
                self.assertIn("c20101",event[4])
                w["events"][i][4] = event[4].replace("c20101","c20102",1)
                with self.assertRaisesRegex(ValueError,"refusal options"):
                    v.replay(w)
                changed += 1
        self.assertEqual(changed,8)

    def test_fourth_port_and_feedback(self):
        # Both controls share socket 3. Replacing a PUT with a counter or
        # replacing its tag must still fail independently of the file seal.
        for mutation in ("tag","counter","mid","port","survivor","memory","late","body"):
            with self.subTest(mutation=mutation):
                row = deepcopy(self.doc["windows"][1])
                e = row["events"]
                first = e[49]
                self.assertEqual(first[0],3)
                if mutation=="tag":
                    first[2] = first[2][:36]+"01"+first[2][38:]
                if mutation=="counter":
                    first[2] = e[0][2]
                if mutation=="mid":
                    first[4] = e[1][4]
                if mutation=="port":
                    first[0] = 0
                if mutation=="survivor":
                    del e[-2]
                if mutation=="memory":
                    row["memory"][5][0] += 1
                if mutation=="late":
                    first[3] = first[1]+500_000_001
                if mutation=="body":
                    first[2] = first[2][:-2]+"ff"
                with self.assertRaises(ValueError):
                    v.replay(row)

    def test_no_false_effect_credit(self):
        for index in range(11):
            row = deepcopy(self.doc["windows"][1])
            counter = [e for e in row["events"] if e[2][2:4]=="01"][index]
            counter[4] = counter[4][:-2]+"39"
            self.assertEqual(v.replay(row)["targets"],["FAIL"]*3)

    def test_scope_and_seals(self):
        for name in ("drop","arm","driver","sample","revision","order"):
            d = deepcopy(self.doc)
            r = d["windows"][1]
            with self.subTest(mutation=name):
                if name=="drop":
                    d["windows"].pop()
                if name=="arm":
                    r["arm"]="three"
                if name=="driver":
                    r["driver"]+=1
                if name=="sample":
                    r["memory"][5][2]+=4096
                if name=="revision":
                    d["plan"]["suite"]="0"*40
                if name=="order":
                    d["plan"]["order"].reverse()
                d["finish"]["hashes"][1] = v.digest(r,True)
                with self.assertRaises(ValueError):
                    v.verify(d,ROOT)
