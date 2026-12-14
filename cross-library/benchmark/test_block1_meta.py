from copy import deepcopy
import unittest

import block1_meta_view as v
from plgd_report import ROOT


class Metadata(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records = {k:v.phase.read(ROOT/name,v.PACKED[k]) for k,name in v.FILES.items()}
        cls.control = v.phase.read(ROOT/v.earlier.FILE,v.earlier.PACKED)
        cls.view = v.verify(cls.records,ROOT)

    def test_deltas_and_service(self):
        for group,expected,requests,failed in (
                ("depth",dict(two=24,three=32,short=32),1146,14),
                ("four",dict(four=40,three=32,short4=40),1242,8)):
            result = self.view[group]
            self.assertEqual(result["saved"],expected)
            self.assertEqual(result["status"],"PASS")
            self.assertEqual(result["same"],14)
            self.assertEqual(result["exchanges"],requests)
            self.assertEqual(result["identical"],requests)
            self.assertEqual(sum(r["targets"].count("FAIL") for r in result["rows"]),failed)
            self.assertEqual(sum(r["m_clear"] for r in result["rows"]),150)
            self.assertTrue(all(r["evidence"].startswith(v.FILES[group]+"#/windows/")
                                for r in result["rows"]))
        self.assertIn(v.CORE,v.markdown(self.view))

    def test_no_compensation(self):
        base = v.earlier.load(ROOT)
        for change in ("size","wire","effect","grade","order","length"):
            with self.subTest(change=change):
                result = deepcopy(self.view["depth"])
                rows,sizes = result["rows"],result["sizes"]
                raw = deepcopy(self.records["depth"]["windows"])
                if change=="size":
                    sizes["two"] += 1
                    sizes["short"] -= 16
                if change=="wire":
                    raw[1]["events"][0][4] += "00"
                if change=="effect":
                    rows[0]["counts"][-1] += 1
                if change=="grade":
                    rows[0]["targets"][-1] = "PASS"
                if change=="order":
                    rows[1],rows[2] = rows[2],rows[1]
                if change=="length":
                    raw[3]["events"].append(raw[3]["events"][0])
                out = v.compare("depth",rows,raw,base,self.control["windows"],sizes)
                self.assertEqual(out["status"],"FAIL")
                self.assertEqual(out["same"],14 if change=="size" else 12 if change=="order" else 13)

    def test_build_controls(self):
        w = v.baseline.current
        old = {"depth":v.phase.read(ROOT/w.FILE,w.PACKED)["plan"]["build"],
               "four":v.phase.read(ROOT/v.prior.FILE,v.prior.PACKED)["plan"]["build"]}
        for group in ("depth","four"):
            for change in ("lib","image","role","rust","builder","args","size","source","nonce"):
                with self.subTest(group=group,change=change):
                    first = self.records["depth"]["plan"]["build"]
                    build = deepcopy(self.records[group]["plan"]["build"])
                    name = v.study.ARMS[group].NAME
                    if change=="lib":
                        build["units"]["coaptic"]["files"] = old[group]["units"]["coaptic"]["files"]
                    if change=="image":
                        build["units"][name]["fresh"] = True
                    if change=="role":
                        build["modes"]["three"][1] = 2048
                    if change=="rust":
                        build["rust"] += "!"
                    if change=="builder":
                        build["builder"] = old[group]["builder"]
                    if change=="args":
                        build["args"].pop()
                    if change=="size":
                        build["sizes"]["three"] = 0
                    if change=="source":
                        build["changed"].pop("PLAN.md")
                    if change=="nonce":
                        build["log"] = "0"*64
                    with self.assertRaises(ValueError) as error:
                        v.check_build(group,build,old[group],first)
                    if change!="nonce":
                        self.assertNotEqual(str(error.exception),"unsealed build")

    def test_cross_series_mix(self):
        for change in ("swap","missing","controls","worker","hash","order","earlier","datagram"):
            with self.subTest(change=change):
                records = deepcopy(self.records)
                d = records["depth"]
                trial = d["windows"][0]
                if change=="swap":
                    records["depth"] = records["four"]
                if change=="missing":
                    records.pop("four")
                if change=="controls":
                    d["plan"]["images"]["coaptic"] = self.control["plan"]["images"]["coaptic"]
                if change=="worker":
                    trial["binding"]["image"] = "0"*64
                if change=="hash":
                    d["finish"]["plan"] = "f"*64
                if change=="order":
                    trial["lanes"].reverse()
                if change=="earlier":
                    d["plan"]["started"] = self.control["plan"]["started"]
                if change=="datagram":
                    trial["events"][0][2] += "ff"
                if change in ("worker","order","datagram"):
                    d["finish"]["hashes"][0] = v.digest(trial,True)
                with self.assertRaises(ValueError) as error:
                    v.verify(records,ROOT)
                self.assertNotEqual(str(error.exception),"unsealed run")
