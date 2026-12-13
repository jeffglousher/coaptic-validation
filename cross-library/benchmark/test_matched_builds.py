"""Prevent mixing builds, clients, repeats and completed work."""
from copy import deepcopy
import json
from pathlib import Path
import unittest

import matched_builds as matrix


class SameBuilds(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root=Path(__file__).resolve().parent/"evidence/windows-20261211/extended"
        doc=json.loads((root/"progress.json").read_bytes())
        cls.common=doc["refresh"]
        cls.blocks=doc["current_blocks"]

    def test_roles(self):
        rows=matrix.join(self.common,self.blocks)["rows"]
        self.assertEqual(sum(sum(c.values()) for r in rows for c in r["counts"].values()),370)
        self.assertEqual(rows[0]["sha256"],rows[-1]["sha256"])
        self.assertFalse(rows[-1]["counts"])
        doc=dict(refresh=self.common,current_blocks=self.blocks,comparison=matrix.join(self.common,self.blocks))
        table=[line for line in matrix.markdown(doc).splitlines() if line.startswith("|")]
        self.assertEqual([line.count("|")-1 for line in table],[13]*8)
        self.assertEqual(rows[2]["counts"]["pair"]["FAIL"],8)
        self.assertEqual(rows[2]["counts"]["client"]["FAIL"],2)
        self.assertEqual(rows[4]["counts"]["server"]["BLOCKED"],1)

    def test_invented_case(self):
        a=deepcopy(self.common)
        a["rows"][0]["case"]="invented"
        with self.assertRaises(ValueError):
            matrix.join(a,self.blocks)

    def test_substitution(self):
        for mutate in (
            lambda b:b["inputs"]["versions"].update({"coap-rs":"0.28.1"}),
            lambda b:b["inputs"]["hashes"].update(repeat="0"*64),
            lambda b:b["inputs"].update(package="0"*64),
            lambda b:b["inputs"].update(worker="0"*64),
            lambda b:b["inputs"].update(driver="0"*64),
            lambda b:b["rows"][4].update(partial_prefix=0),
            lambda b:b["inputs"].update(suite=self.common["source"]),
            lambda b:b["rows"][0].update(label="libcoap 4.3.5"),
            lambda b:b["rows"][0].update(verified=18289,planned=18289),
            lambda b:b["rows"][0].update(late=-1),
            lambda b:b["rows"].pop(),
        ):
            b=deepcopy(self.blocks)
            mutate(b)
            with self.assertRaises(ValueError):
                matrix.join(self.common,b)
