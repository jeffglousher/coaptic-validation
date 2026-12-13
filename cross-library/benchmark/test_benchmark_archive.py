"""Verify the original benchmark denominators, medians and driver separation."""
from copy import deepcopy
from pathlib import Path
import tempfile
import unittest

import benchmark_archive as a


class Archived(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data,cls.samples,cls.index=a.verify_files(a.FOLDER)
        cls.doc=a.replay(cls.data,cls.samples,cls.index)

    def test_denominators(self):
        rows=self.doc["rows"]
        self.assertEqual(len({(r["category"],r["case"]) for r in rows}),72)
        self.assertEqual(sum(len(r["windows"]) for r in rows),1980)
        self.assertEqual(sum(r["kind"]=="codec fixture" for r in rows),36)
        self.assertEqual(sum(r["kind"]=="test DTLS adapter" for r in rows),36)
        self.assertEqual(len({(r["category"],r["case"],r["peer"]) for r in rows}),396)
        self.assertFalse(any("http3" in r["case"] for r in rows))
        self.assertEqual({(r["category"],r["peer"],r["failed"],r["unaccounted"],r["done"])
                          for r in rows if r["status"]!="PASS"},
                         {("native","go-coap",7,0,73),("matched","go-coap",0,32,48),
                          ("dtls","go-coap-dtls",0,16,64)})
        self.assertEqual(self.doc["totals"]["planned"],264000)

    def test_reject_changed_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp)/"SHA256SUMS").write_bytes(b"")
            with self.assertRaisesRegex(ValueError,"archive manifest"):
                a.verify_files(Path(tmp))

    def test_summary_must_match_individual_sessions(self):
        for key in ("median_completed_per_second","median_session_p50_ns","median_session_p99_ns",
                    "successful_latency_samples","failed_requests","invalid_sessions"):
            with self.subTest(key=key),self.assertRaises(ValueError):
                data=deepcopy(self.data)
                data["reports"]["native"]["summary"][0][key]+=1
                a.replay(data,self.samples,self.index)

    def test_mixed_sessions_and_missing_work(self):
        name="native/window-0/coap-non-65536-1--go-coap.json"
        for mut in (
            lambda x:x.update(window=1),
            lambda x:x.update(peer="coaptic"),
            lambda x:x["sample"].update(failed=0),
            lambda x:x["sample"].update(security="OSCORE"),
            lambda x:x["sample"].update(verified_bytes=65536*16),
            lambda x:x["sample"]["latencies_ns"].pop(),
            lambda x:x.update(error="cannot also be invalid"),
        ):
            row=deepcopy(self.samples[name])
            mut(row)
            with self.assertRaises(ValueError):
                a.replay(self.data,{**self.samples,name:row},self.index)
        data=deepcopy(self.data)
        data["failures"].pop()
        with self.assertRaisesRegex(ValueError,"hidden failed cell"):
            a.replay(data,self.samples,self.index)

    def test_reject_reordered_arm(self):
        name="matched/plan.json"
        plan=deepcopy(self.samples[name])
        plan["schedule"][0].reverse()
        with self.assertRaisesRegex(ValueError,"rotation"):
            a.replay(self.data,{**self.samples,name:plan},self.index)

    def test_summary_uses_successes_and_wall_time(self):
        row=next(r for r in self.doc["rows"] if r["failed"])
        w=row["windows"][0]
        self.assertEqual((w["done"],w["failed"]),(9,7))
        self.assertAlmostEqual(w["rate"],9e9/w["elapsed_ns"])
        self.assertGreater(row["rate"][0],w["rate"])
        self.assertEqual(row["rate"][1],w["rate"])

    def test_archived_controls(self):
        for name in ("native/plan.json","matched/plan.json","dtls/plan.json"):
            plan=deepcopy(self.samples[name])
            plan["cases"][0]["timeout_ms"]=30000
            with self.assertRaisesRegex(ValueError,"driver plan"):
                a.replay(self.data,{**self.samples,name:plan},self.index)
        plan=deepcopy(self.samples["native/plan.json"])
        plan["manifest"]["peers"][0]["driver"]=self.samples["dtls/plan.json"]["manifest"]["peers"][0]["driver"]
        with self.assertRaisesRegex(ValueError,"driver plan"):
            a.replay(self.data,{**self.samples,"native/plan.json":plan},self.index)
        name="native/window-1.json"
        changed={**self.samples[name],"started":self.samples["native/window-0.json"]["started"]}
        with self.assertRaisesRegex(ValueError,"window spacing"):
            a.replay(self.data,{**self.samples,name:changed},self.index)
        for kind in ("count","kind","eligible"):
            data=deepcopy(self.data)
            if kind=="count":
                data["failures"][0]["sample"]["failed"]=0
            elif kind=="kind":
                data["failures"][0]["kind"]="invalid"
            else:
                data["reports"]["matched"]["summary"][0]["comparison_eligible"]=False
            with self.assertRaises(ValueError):
                a.replay(data,self.samples,self.index)

    def test_substitution_below_median(self):
        key="native/window-0/coap-con-64-1--coaptic.json"
        for field,mutated in (("user_seconds",3000),("memory",{"private":1})):
            cell=deepcopy(self.samples[key])
            cell["server_cpu"]["after"][field]=mutated
            with self.assertRaisesRegex(ValueError,"member content"):
                a.replay(self.data,{**self.samples,key:cell},self.index)
        cell=deepcopy(self.samples[key])
        cell["sample"]["latencies_ns"].reverse()
        with self.assertRaisesRegex(ValueError,"member content"):
            a.replay(self.data,{**self.samples,key:cell},self.index)
        data=deepcopy(self.data)
        data["reports"]["native"]["reference"]="coap-lite-codec"
        with self.assertRaisesRegex(ValueError,"summary changed"):
            a.replay(data,self.samples,self.index)

    def test_reject_unsound_window(self):
        key="native/window-0/coap-con-64-1--coaptic.json"
        cell=self.samples[key]
        spec=next(x for x in self.samples["native/plan.json"]["cases"] if x["id"]==cell["case"])
        for field in ("max","sum","probe","cpu"):
            value=deepcopy(cell)
            sample=value["sample"]
            if field=="max":
                sample["latencies_ns"][0]=sample["elapsed_ns"]+1
            elif field=="sum":
                sample["latencies_ns"]=[sample["elapsed_ns"]]*sample["completed"]
            elif field=="probe":
                value["readiness"]["completed"]=0
            else:
                value["server_cpu"]["before"]["user_seconds"]=-1
            with self.subTest(field=field),self.assertRaises(ValueError):
                a.window(value,spec,0)
