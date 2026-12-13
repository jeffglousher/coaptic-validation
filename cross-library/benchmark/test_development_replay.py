"""Counterexamples for the original fixed profile receipt."""
from copy import deepcopy
import json
from pathlib import Path
import unittest

import development_replay as dev


ROOT=Path(__file__).resolve().parent/"evidence/windows-20261211/extended"


class Development(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc=json.loads((ROOT/dev.NAME).read_bytes())

    def test_all_configurations(self):
        g=dev.load(ROOT)
        self.assertEqual(len(g["rows"]),32)
        self.assertEqual(sum(r["completed"] for r in g["rows"]),1024)
        self.assertEqual(sum(r["core"]=="passed" for r in g["rows"]),6)
        for role in ("client_ticks","server_ticks"):
            self.assertEqual(sum(r[role]==0 for r in g["rows"]),29)
        for r in g["rows"]:
            self.assertEqual(r["concurrency"],r["peak"])
            if r["profile"]=="service-allocated":
                fixed=next(t for t in g["rows"] if t["profile"]=="service-fixed" and
                           t["kind"]==r["kind"] and t["security"]==r["security"])
                self.assertEqual(r["subtotal"]-fixed["subtotal"],2528)
                self.assertEqual(r["pool"],282000)
                self.assertEqual(fixed["future"],r["future"])
        for key in ("hostname","canonical_path","core_manifest_path","Users"):
            self.assertNotIn(key,json.dumps(self.doc))

    def test_reject_paired_understatement_and_excess_cpu(self):
        for i,key,value in ((25,"app_including_adapter_bytes",3000),(29,"app_requested_heap_bytes",281000),
                            (29,"owned_future_bytes",3),(25,"schema","other")):
            doc=deepcopy(self.doc)
            for j in (i,i+2):
                doc["cells"][j]["socket"]["server_resources"][key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):
                dev.grade(doc)
        doc=deepcopy(self.doc)
        s=doc["cells"][-1]["socket"]
        s["after"]["client"]["cpu_user_seconds"]+=10/64
        s["cpu_cost"]["client"].update(total_seconds=10/64,user_seconds=10/64,
                                       ns_per_verified_operation=10*15625000/32)
        with self.assertRaises(ValueError):
            dev.grade(doc)

    def test_false_success(self):
        for mutate in (
            lambda d:d["acquisition"]["artifacts"]["coaptic"].update(fresh=True),
            lambda d:d["configuration"].update(operations=1),
            lambda d:d["cells"].pop(),
            lambda d:d["preparation"].update(preparation_seconds=-1),
            lambda d:d["preparation"].update(build_seconds=1000),
            lambda d:d["observe"][0].update(worker_seconds=-0.1),
            lambda d:d["cells"][0]["socket"]["report"].update(latencies_ns=[0]*31+[1]),
            lambda d:d["cells"][0]["socket"]["report"].update(core_heap_limit_bytes=0),
            lambda d:d["cells"][0]["socket"]["report"].update(verification_heap_bytes=0),
            lambda d:d["cells"][0]["socket"]["report"].update(timing_heap_bytes=1),
            lambda d:d["reliability"][0].update(output="fresh protected Block2 PASS"),
            lambda d:d["cells"][-1]["socket"].update(concurrency=1,independent_endpoints=False,message_type="non"),
            lambda d:d["cells"][-1]["socket"]["report"].update(verified_completions=[29,1,1,1],
                                                                   overlapping_completions=[3,0,0,0]),
            lambda d:d["cells"][-1]["socket"]["report"]["endpoint_transport"].update(
                measured_sent_datagrams=[0,256,128,128],sent=[0,288,144,144]),
            lambda d:d["cells"][-1]["socket"]["report"]["endpoint_transport"].update(
                server="127.0.0.1:"+str(d["cells"][-1]["socket"]["report"]["endpoint_transport"]["local_ports"][0])),
            lambda d:d["cells"][0]["socket"]["report"].update(readability_waits=1,readability_timeouts=1),
            lambda d:d["cells"][0]["socket"]["report"].pop("dispatch_indices"),
            lambda d:d["cells"][0]["socket"].pop("phase_durations_seconds"),
            lambda d:d["cells"][0]["socket"].update(resource_window_ns=1),
            lambda d:d["cells"][0].update(socket_worker_seconds=-1),
            lambda d:d["cells"][-1].update(server_kind="coaptic-mio"),
            lambda d:d["cells"][0]["socket"].update(client_sha256="0"*64),
            lambda d:d["cells"][0]["socket"]["observed_sources"]["core"].update(status="dirty"),
            lambda d:d["cells"][0]["socket"]["report"].update(completed=31),
            lambda d:d["cells"][1]["socket"]["server_resources"].update(loop_future_borrowing_app_bytes=0),
            lambda d:d["cells"][0]["socket"]["cpu_cost"]["server"].update(total_seconds=1),
            lambda d:d["cells"][-1]["socket"]["report"]["endpoint_transport"].update(local_ports=[4]*4),
            lambda d:d["cells"][-1]["socket"]["server_resources"].update(app_requested_heap_bytes=0),
            lambda d:d["cells"][-1]["socket"]["server_resources"].update(app_requested_heap_bytes=281000),
            lambda d:d["cells"][0]["socket"]["report"].update(operation_deadline_ms=5000),
            lambda d:d["cells"][0]["core"].update(status="unsupported"),
            lambda d:d["cells"][1]["core"].update(status="passed"),
            lambda d:d["reliability"].pop(),
            lambda d:d["reliability"][1]["cells"][0].update(expected_client_refusals=0),
            lambda d:d["observe"][1]["report"].update(changed_notifications=0),
            lambda d:d["observe"][1].update(execution_mode="async"),
            lambda d:d.update(total_seconds=0.5),
        ):
            value=deepcopy(self.doc)
            mutate(value)
            with self.subTest(line=mutate.__code__.co_firstlineno),self.assertRaises(ValueError):
                dev.grade(value)
