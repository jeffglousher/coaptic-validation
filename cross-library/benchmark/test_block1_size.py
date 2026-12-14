from copy import deepcopy
import unittest

from plgd_report import ROOT
import block1_size_view as v


class SizeIndications(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = v.phase.read(ROOT/v.FILE,v.PACKED)

    def test_wire_cost(self):
        doc = v.load(ROOT)
        self.assertEqual([doc[k] for k in ("same","estimates","exchanges")],[14,70,1242])
        self.assertEqual(sum(r["targets"].count("FAIL") for r in doc["rows"]),8)
        self.assertEqual(sum(r["m_clear"] for r in doc["rows"]),150)
        self.assertEqual(sum(len(r["refused"]) for r in doc["rows"]),2)
        self.assertIn("RFC 7959 section 4",v.markdown(doc))

    def test_option_population(self):
        overhead = count = 0
        for trial in self.data["windows"]:
            clean = v.normalize(trial)
            for before,after in zip(trial["events"],clean["events"],strict=True):
                self.assertEqual(before[3:],after[3:])
                self.assertEqual(before[:2],after[:2])
                if before[2]==after[2]:
                    continue
                count += 1
                overhead += (len(before[2])-len(after[2]))//2
                mid = int(before[2][4:8],16)-0x6000
                self.assertEqual(mid%16,0)
                self.assertEqual(before[2],v.study.put(2 if mid>=64 else 0,before[0],0).hex())
                self.assertEqual(after[2],v.study.PLAIN(2 if mid>=64 else 0,before[0],0).hex())
        self.assertEqual((overhead,count),(280,70))

    def test_altered_hints(self):
        for change in ("absent","extra","wrong","repeat","tag","final","missing","counter"):
            with self.subTest(change=change):
                row = deepcopy(self.data["windows"][0])
                first = row["events"][1]
                if change=="missing":
                    row["events"].pop(1)
                elif change=="counter":
                    row["events"][0][2] += "d2140400"
                elif change=="final":
                    final = next(e for e in row["events"] if e[2][30:32]=="f2")
                    final[2] = final[2].replace("f2d1fc","f2d2140400d1db",1)
                else:
                    value = dict(absent="d1fc",extra="d2140400d1db00",wrong="d2140200d1db",
                                 repeat="d2140400020400d1db",tag="d2140400d1dc")[change]
                    first[2] = first[2].replace("d2140400d1db",value,1)
                with self.assertRaises(ValueError):
                    v.replay(v.normalize(row))

    def test_wrong_control(self):
        for key in ("images","build","baseline","driver","suite"):
            d = deepcopy(self.data)
            d["plan"][key] = "other"
            with self.assertRaises(ValueError):
                v.verify(d,ROOT)

    def test_historical_encoder_is_isolated(self):
        from unittest.mock import patch
        seen = []
        before = v.hold.pair.put

        def check(stage,out):
            self.assertIs(v.hold.pair.put,before)

            def request(lane,req,num):
                if num==0:
                    seen.append(req)
                return "continue"

            v.original.offer([0,1,2,3],request,lambda:None)
            self.assertIs(v.hold.pair.put,before)

        with patch.object(v.original,"run",check):
            v.study.run(None,None)
        self.assertEqual(seen,[v.study.put(0,k,0) for k in range(4)]+[v.study.put(2,3,0)])
        self.assertIs(v.hold.pair.put,before)
