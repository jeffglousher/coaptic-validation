"""Historical Ethernet evidence. No network or device access."""
from copy import deepcopy
import json
from statistics import median
import unittest

import lan_view
import release_progress as progress


class LanComparison(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = progress.load_release()
        cls.items = list(lan_view.results(cls.base))

    def test_canonical_projection(self):
        record = json.loads((progress.ROOT/"progress.json").read_bytes())
        self.assertEqual(self.items,record["lan"])
        self.assertEqual([row["proxy_status"] for row in self.items],["NOT TESTED","PARTIAL"])
        self.assertEqual([row["status"] for row in self.items],["PASS","PASS"])
        self.assertEqual([row["resources"]["heap_min"] for row in self.items],[88540,87612])
        direct,relayed = self.items
        self.assertEqual(direct["core"],None)
        self.assertTrue(relayed["core"].startswith("5da2509"))
        self.assertEqual([r["body"] for r in direct["reads"]],[7,7,2000,2000])
        self.assertEqual([r["body"] for r in relayed["reads"]],[32,7,2000])
        for row in self.items:
            self.assertEqual([p["proxy"] for p in row["monitoring"]],list("ABC"))
            for p in row["monitoring"]:
                self.assertEqual(p["probes"],32 if row is direct else 1000)
                for phase in ("deploy","restore"):
                    self.assertEqual(p["transitions"][phase],[4 if p["proxy"]=="C" else 0,40])
                self.assertNotIn("samples",p)
        self.assertTrue(all("inside" not in r for r in direct["monitoring"]))
        self.assertEqual([(p["inside"],p["outside"]) for p in relayed["monitoring"]],[(6,994)]*3)

    def test_whole_service_probes(self):
        direct,relayed = (row["monitoring"] for row in self.items)
        self.assertEqual([(x["in_service"],x["service_scans"]) for x in direct],[(12,2)]*3)
        self.assertEqual([(x["in_service"],x["service_scans"]) for x in relayed],[(474,3)]*3)
        self.assertEqual([x["background"] for x in relayed],[468]*3)
        self.assertEqual([x["background_ms"] for x in relayed],[3.363,3.274,3.185])
        self.assertEqual([x["crossing"] for x in relayed],[0,0,1])
        self.assertEqual([x["outside_service"] for x in relayed],[526,526,525])
        self.assertEqual([x["spacing_ms"] for x in relayed],[63.834,63.809,63.835])
        for x in relayed:
            self.assertEqual(x["in_service"]+x["crossing"]+x["outside_service"],x["probes"])
            self.assertEqual(x["background"]+x["inside"],x["in_service"])

    def test_distributions(self):
        for key,item in zip(("ethernet_trial","lan_client"),self.items,strict=True):
            groups = self.base[key]["capture"]["groups"]
            for profile in item["reads"]:
                rows = [g["result"]["operations"] if "result" in g else g["rows"][1:-1] for g in groups]
                times = sorted(o["elapsed_ns"] for group in rows for o in group
                               if o["path"] == profile["path"] and
                               o.get("exchange","piggyback") == profile["mode"])
                self.assertEqual(len(times),profile["count"])
                self.assertEqual(profile["count"],24)
                self.assertEqual(profile["median_ms"],round(median(times)/1e6,3))
                self.assertEqual(profile["p95_ms"],round(times[22]/1e6,3))
                self.assertEqual(profile["max_ms"],round(times[23]/1e6,3))

    def test_substituted_or_unreviewed_input(self):
        for key in ("ethernet_trial","lan_client"):
            for mutation in ("marker","performance","missing","timeout"):
                doc = deepcopy(self.base[key])
                if mutation=="marker":
                    doc["capture"]["groups"][0]["unreviewed"] = "example"
                elif mutation=="performance":
                    doc["proxy_performance"] = "PASS"
                elif mutation=="missing":
                    doc["capture"]["health"]["during"]["samples"]["B"].pop()
                else:
                    doc["capture"]["transitions"]["deploy"][2][4][1] = 12345
                with self.subTest(run=key,mutation=mutation),self.assertRaises(ValueError):
                    list(lan_view.results(dict(self.base,**{key:doc})))
