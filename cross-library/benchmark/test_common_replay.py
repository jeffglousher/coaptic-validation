"""Fresh common observations must stand on their own revision and roles."""
from copy import deepcopy
import json
from pathlib import Path
import unittest

import common_replay as check

ROOT=Path(__file__).resolve().parent/"evidence/windows-20261211/extended"


class CommonReplay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc=json.loads((ROOT/check.NAME).read_bytes())
        cls.repeat=json.loads((ROOT/check.VECTOR).read_bytes())
        cls.inputs=json.loads((ROOT/"blocks-current/plan.json").read_bytes())["inputs"]

    def test_match_the_same_five_images(self):
        g=check.load(ROOT,self.inputs)
        self.assertEqual(g["counts"],{"PASS":182,"FAIL":10,"NOT TESTED":176,"BLOCKED":2})
        self.assertEqual(sum(r["loss"]=="injected" for r in g["rows"]),45)
        self.assertEqual(sum(r["loss"]=="not reached" for r in g["rows"]),5)
        self.assertEqual(sum(r["status"]=="FAIL" and r["actor"]=="go-coap" for r in g["rows"]),10)
        self.assertEqual(sum(r["role"]=="pair" and r["status"]=="PASS" for r in g["rows"]),112)
        go=[r["retry_ms"] for r in g["rows"] if r["actor"]=="go-coap" and r["loss"]=="injected"]
        self.assertEqual((len(go),min(go),max(go)),(5,4000,4001))
        base=json.loads((ROOT.parent/"results.json").read_bytes())["candidate_common"]
        self.assertEqual(self.repeat["meta"]["script"],base["implementations"]["aiocoap"]["bundled_adapter_source_sha256"])
        self.assertEqual((g["repeat"]["client"],g["repeat"]["server"]),("PASS","PASS"))

    def test_changed_workload_or_roles(self):
        for mutate in (
            lambda d:d["inputs"]["versions"].update({"go-coap":"3.6.0"}),
            lambda d:d["inputs"]["hashes"].update(coaptic=d["inputs"]["hashes"]["libcoap"]),
            lambda d:d["controls"].update(aiocoap=d["controls"]["libcoap"]),
            lambda d:d["results"].pop(),
            lambda d:d["results"][0].update(implementation="aiocoap"),
            lambda d:d["results"][0]["observed"].update(client_exit=False),
            lambda d:next(x for x in d["results"] if x["status"]=="BLOCKED").update(status="PASS"),
            lambda d:next(x for x in d["results"] if x["status"]=="NOT TESTED").update(status="PASS"),
            lambda d:next(x for x in d["results"] if x["status"]=="FAIL")["observed"].update(fault="drop"),
            lambda d:next(x for x in d["results"] if x["case"]=="I-FIRST-LOSS")["observed"].update(request_retry_ms=0),
        ):
            d=deepcopy(self.doc)
            mutate(d)
            with self.assertRaises(ValueError):
                check.grade(d,self.inputs)

    def test_changed_repeat(self):
        for mutate in (
            lambda q:q["meta"]["pins"].pop("cryptography"),
            lambda q:q["results"][1].update(role="client"),
            lambda q:q["meta"].update(driver=self.inputs["worker"]),
            lambda q:q["results"][0]["observed"].update(stdout=""),
        ):
            r=deepcopy(self.repeat)
            mutate(r)
            with self.assertRaises(ValueError):
                check.recheck(r,self.inputs,self.doc["finished"])
