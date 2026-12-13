"""Cross-check archived measurements independently of their ranking flags."""
from copy import deepcopy
import unittest

import benchmark_oct23 as oct23


class October23(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sources,cls.build,cls.data,cls.records=oct23.read()

    def test_coap_subset(self):
        doc=oct23.replay(self.sources,self.build,self.data,self.records)
        self.assertEqual((len(doc["rows"]),doc["verified"],doc["bytes"]),(504,336000,1004666880))
        self.assertEqual(sum(r["kind"]=="codec fixture" for r in doc["rows"]),36)
        self.assertEqual(sum(r["kind"]=="test DTLS adapter" for r in doc["rows"]),36)
        ws=[w for r in doc["rows"] for w in r["windows"]]
        self.assertEqual(len({w["line"] for w in ws}),2520)
        self.assertEqual(sum(w["echo"] for w in ws),90)
        self.assertEqual(sum(w["cpu_ms"]==0 for w in ws),776)
        self.assertEqual(sum(w["cpu_ms"]<312.5 for w in ws),2146)
        self.assertEqual(sum(w["elapsed_ns"]<15625000 for w in ws),1220)
        self.assertEqual(round(doc["diagnostics"]["matched"]["exposure"],2),17.67)
        self.assertEqual(len(oct23.markdown(doc).split("\n| ["))-1,504)

    def test_changed_sample_despite_updated_checksum(self):
        spec=next(oct23.specs())
        item=next(t for t in self.records if t["path"]=="native/window-0/coap-con-64-1--coaptic.json")
        for mutate in (
            lambda x:x["sample"].update(clock="wall"),
            lambda x:x["sample"].update(concurrency=16),
            lambda x:x["sample"].update(verified_bytes=256),
            lambda x:x["readiness"].update(warmup_failed=1),
            lambda x:x["server_cpu"]["after"].update(user_seconds=0.01),
            lambda x:x["server_cpu"]["before"]["processes"][0].update(pid=0),
            lambda x:x["server_cpu"]["before"]["processes"][0].update(name="bench-load.exe"),
            lambda x:x["server_cpu"]["after"]["memory"].update(private=1),
        ):
            r=deepcopy(item)
            mutate(r["receipt"])
            r["original_sha256"]=oct23.prior.member_digest(r["receipt"])
            with self.assertRaises(ValueError):
                oct23.check_window(spec,"native",0,r,1)

    def test_swapped_ownership_bootstrap_and_timer(self):
        for group,peer,mutate in (
            ("matched","aiocoap",lambda x:x["sample"].pop("bootstrap_echo_challenges")),
            ("matched","aiocoap",lambda x:x["readiness"].update(bootstrap="none")),
            ("native","coaptic",lambda x:x["sample"].update(endpoint_rotations=2000)),
            ("dtls","libcoap-dtls",lambda x:x["sample"].update(clock_resolution_ns=10000000)),
            ("native","coaptic",lambda x:x["sample"].update(measurement="setup included")),
            ("native","coaptic",lambda x:[x["server_cpu"][k]["processes"][0].update(pid=0)
                                         for k in ("before","after")]),
            ("native","coaptic",lambda x:[x["server_cpu"][k]["processes"][0].update(created_seconds=1)
                                         for k in ("before","after")]),
            ("matched","aiocoap",lambda x:[p.update(parent_pid=0) for k in ("before","after")
                                                  for p in x["server_cpu"][k]["processes"]]),
        ):
            spec=next(s for s in oct23.specs() if s["category"]==group and s["peer"]==peer)
            path=f"{group}/window-0/{spec['case']}--{peer}.json"
            record=deepcopy(next(r for r in self.records if r["path"]==path))
            oct23.check_window(spec,group,0,record,1)
            mutate(record["receipt"])
            record["original_sha256"]=oct23.prior.member_digest(record["receipt"])
            with self.assertRaises(ValueError):
                oct23.check_window(spec,group,0,record,1)

    def test_wrong_source_or_duplicate(self):
        build=deepcopy(self.build)
        build["suite"]["status"]=""
        with self.assertRaisesRegex(ValueError,"provenance"):
            oct23.replay(self.sources,build,self.data,self.records)
        with self.assertRaisesRegex(ValueError,"duplicate"):
            oct23.replay(self.sources,self.build,self.data,self.records[:-1]+self.records[:1])

    def test_measurement_schedule(self):
        item=deepcopy(self.records[0])
        item["receipt"]["readiness"].update(elapsed_ns=3600*10**9)
        with self.assertRaisesRegex(ValueError,"measurement boundary"):
            oct23.chronology([item]+self.records[1:])
        for change in (dict(window=2),dict(plan_sha256="0"*64),
                       dict(finished=self.records[0]["receipt"]["started"])):
            item=deepcopy(self.records[0])
            item["receipt"].update(change)
            with self.assertRaises(ValueError):
                oct23.chronology([item]+self.records[1:])
