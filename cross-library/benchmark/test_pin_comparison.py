"""Cross-build attribution, evidence binding and counterexample checks."""
from copy import deepcopy
from pathlib import Path
import unittest

import pin_comparison as pins
import development_replay as dev


ROOT=Path(__file__).resolve().parent/"evidence/windows-20261211/extended"


class PinExperiment(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.docs=[dev.read(ROOT,v) for v in (dev.Run(),pins.BEFORE,pins.AFTER)]

    def test_all_movements_survive(self):
        g=pins.load(ROOT)
        self.assertEqual(g["status"],"PASS")
        self.assertEqual(g["qualification"],"PARTIAL")
        self.assertEqual(g["server_bytes"],[9191936,9175552])
        self.assertEqual([r["delta"] for r in g["rows"]],[0]*28+[-72]*4)
        shifts=[r["rss"][1]-r["rss"][0] for r in g["rows"]]
        self.assertEqual((sum(d>0 for d in shifts),sum(d<0 for d in shifts)),(11,16))
        self.assertEqual(shifts[-4:],[16384,20480,16384,20480])
        self.assertEqual(len(pins.markdown(g).split("\n| ["))-1,32)

    def test_wrong_cache_or_moving_client(self):
        for i,field in ((0,"server"),(1,"core"),(2,"client")):
            docs=deepcopy(self.docs)
            image=docs[i]["preparation"]["binaries"][field] if i<2 else docs[2]["frozen_client"]["binary"]
            image["sha256"]="5"*64
            with self.assertRaises(ValueError):
                pins.controls(*docs)

    def test_ambiguous_source_and_accounting(self):
        for mutate in (
            lambda a,b:b["preparation"]["sources"]["core"].update(tree=a["preparation"]["sources"]["core"]["tree"]),
            lambda a,b:[d["host"].update(platform="Linux") for d in (a,b)],
            lambda a,b:[d["cells"][-1]["socket"]["server_resources"].update(app_requested_heap_bytes=282640)
                        for d in (a,b)],
        ):
            ref,a,b=deepcopy(self.docs)
            mutate(a,b)
            with self.assertRaises(ValueError):
                pins.controls(ref,a,b)

    def test_inflated_server_ticks_in_short_window(self):
        socket=deepcopy(self.docs[2]["cells"][0]["socket"])
        ticks=15
        socket["after"]["server"]["cpu_user_seconds"]=socket["before"]["server"]["cpu_user_seconds"]+ticks/64
        socket["after"]["server"]["cpu_system_seconds"]=socket["before"]["server"]["cpu_system_seconds"]
        socket["cpu_cost"]["server"].update(user_seconds=ticks/64,system_seconds=0,total_seconds=ticks/64,
                                             ns_per_verified_operation=ticks*15625000/32)
        with self.assertRaisesRegex(ValueError,"resolution"):
            dev.cpu(socket,"server",32)

    def test_substituted_process_or_boundary(self):
        for mutate in (
            lambda x:x["after"]["server"].update(memory=x["after"]["client"]["memory"]),
            lambda x:x.update(cpu_boundary="excluding formatting"),
        ):
            doc=deepcopy(self.docs[2])
            mutate(doc["cells"][-1]["socket"])
            with self.assertRaises(ValueError):
                dev.grade(doc,pins.AFTER)
        cell=deepcopy(self.docs[2]["cells"][-1])
        m=cell["socket"]["after"]["server"]["memory"]
        for key in ("vms","rss","wset","private","pagefile","peak_pagefile","peak_wset"):
            m[key]=4096
        with self.assertRaisesRegex(ValueError,"lifetime"):
            pins.memory(cell)

    def test_wrong_plan_or_post_read_counters(self):
        self.assertEqual(dev.digest(pins.PLAN.encode()),"9d2b59e32ff4eead9a100155f8f6dcd0b35af3cae4fd379809454a74e5711b98")
        self.assertEqual(dev.digest(pins.FOLLOW_UP.encode()),"5e917bba377061f71568cbc5f7a2fa8328217b13c9d184e13197f96fc8336935")
        for field in ("private","wset","rss","peak_pagefile","peak_wset"):
            cell=deepcopy(self.docs[2]["cells"][-1])
            cell["socket"]["after"]["server"]["memory"][field]=4096
            with self.assertRaises(ValueError):
                pins.memory(cell)
