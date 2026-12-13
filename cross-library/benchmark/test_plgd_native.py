"""Audit plgd-native wire, identity and deadlines independently of file hashes."""
from copy import deepcopy
import unittest

import plgd_native as p
import plgd_report as report


class NativeGo(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base,cls.repeat=report.documents()

    def test_run_separation(self):
        for doc in self.base,self.repeat:
            self.assertEqual(len(doc["runs"]),12)
            self.assertEqual(len(doc["summary"]["cases"]),8)
            self.assertTrue(all(t["status"]=="PASS" for t in doc["summary"]["cases"]))
        self.assertEqual(self.base["inputs"]["driver"],self.repeat["inputs"]["driver"])
        self.assertNotEqual(self.base["inputs"]["rust"]["binary"],self.repeat["inputs"]["rust"]["binary"])
        key=p.GO+"->coaptic/upload"
        self.assertEqual([r["id"] for r in self.base["summary"]["results"] if r["status"]=="FAIL"],[key])
        self.assertTrue(all(r["status"]=="PASS" for r in self.repeat["summary"]["results"]))

    def row(self,client,server,flow):
        return deepcopy(self.repeat["runs"][client+"->"+server+"/"+flow])

    def reject(self,row,client,server,flow):
        with self.assertRaises(ValueError):
            p.check_row(row,client,server,flow,0)

    def test_measured_span(self):
        for flow,n in (("oscore",6),("large",13)):
            row=self.row(p.GO,p.C,flow)
            step=row["steps"][-1]
            for event in step["trace"][1:]:
                event["time_ns"]+=n*10**9
            step["finish"]+=n*10**9
            self.reject(row,p.GO,p.C,flow)
        for field in ("elapsed_ns","host_total_ns"):
            row=self.row(p.APP,p.GO,"large")
            res=row["steps"][0]["result"]
            res[field]=1
            res[field.replace("_ns","_us")]=0.001
            self.reject(row,p.APP,p.GO,"large")

    def test_go_metadata_and_correlated_termination(self):
        for replace in (("456c61726765812ad20307d031","456c61726765d20b07d031"),
                        ("456c61726765","456f74686572")):
            row=self.row(p.APP,p.GO,"large")
            for event in row["steps"][0]["trace"][1:3]:
                self.assertIn(replace[0],event["hex"])
                event["hex"]=event["forwarded_hex"]=event["hex"].replace(*replace,1)
            self.reject(row,p.APP,p.GO,"large")
        for client,server in p.DIRECTIONS:
            row=self.row(client,server,"oscore")
            st=row["steps"][-1]
            event=st["trace"][1 if server!=p.C else 2]
            event["hex"]=event["forwarded_hex"]=event["hex"][:-2]+f"{int(event['hex'][-2:],16)^1:02x}"
            with self.assertRaisesRegex(AssertionError,"response authentication"):
                p.check_row(row,client,server,"oscore",0)

    def test_go_identity_and_no_fallback(self):
        row=self.row(p.GO,p.APP,"large")
        req=row["steps"][0]["trace"][0]
        msg=p.q.decode(bytes.fromhex(req["hex"]))
        self.assertEqual(len(p.q.tag(msg)[0]),8)
        req["hex"]=req["forwarded_hex"]=req["hex"][:-20]
        self.reject(row,p.GO,p.APP,"large")
        row=self.row(p.GO,p.APP,"upload")
        for event in row["steps"][1]["trace"][::2]:
            raw=bytes.fromhex(event["hex"])
            tag=p.q.tag(p.q.decode(raw))[0]
            self.assertEqual(len(tag),8)
            pos=raw.index(tag)
            # Keep the option number but replace the 8-byte tag by the empty tag.
            start=pos-2
            self.assertEqual(raw[start]&15,8)
            event["hex"]=event["forwarded_hex"]=(raw[:start]+bytes([raw[start]&240])
                                                 +raw[start+1:pos]+raw[pos+8:]).hex()
        self.reject(row,p.GO,p.APP,"upload")
        for client,server in p.DIRECTIONS:
            row=self.row(client,server,"large")
            row["steps"][0]["trace"].pop()
            self.reject(row,client,server,"large")

    def test_renderer_and_exact_fixture_metadata(self):
        doc=report.load()
        self.assertEqual(len(doc["rows"]),20)
        changes=[r for r in doc["rows"] if r["results"][0]["status"]!=r["results"][1]["status"]]
        self.assertEqual([r["id"] for r in changes],[report.EXIT])
        self.assertIn("effect unknown",changes[0]["results"][0]["actual"])
        self.assertIn("1:1",changes[0]["results"][1]["actual"])
        self.assertTrue(report.markdown(doc))
        for change in ("tag","clock","error","echo"):
            row=self.row(p.APP,p.GO,"upload")
            step=row["steps"][1]
            if change=="tag":
                for e in step["trace"][::2]:
                    e["hex"]=e["forwarded_hex"]=e["hex"].replace(b"upload-1".hex(),b"upload-9".hex(),1)
            elif change=="clock":
                step["result"]["clock"]["resolution_ns"]=1
            elif change=="echo":
                del step["result"]["echo_retries"]
            else:
                step["result"]["error"]="ambiguous receipt"
            with self.assertRaises(ValueError):
                report.fixture(row,p.APP)
        row=deepcopy(self.base["runs"][report.EXIT])
        row["steps"][0]["start"]=float(row["steps"][0]["start"])
        with self.assertRaises(ValueError):
            report.fixture(row,p.GO)

    def test_go_block_identity_and_failed_timeout(self):
        key=p.GO+"->coaptic/upload"
        for doc,failed in ((self.base,True),(self.repeat,False)):
            row=deepcopy(doc["runs"][key])
            trace=row["steps"][1]["trace"]
            token=p.q.decode(bytes.fromhex(trace[0]["hex"])).token.hex()
            for event in trace[2:]:
                raw=event["hex"]
                event["hex"]=event["forwarded_hex"]=raw[:8]+token+raw[24:]
            with self.assertRaisesRegex(ValueError,"reused Go token"):
                report.check_go_blocks(row,failed)
        for target in ("retry","timeout"):
            row=deepcopy(self.base["runs"][key])
            st=row["steps"][1]
            if target=="retry":
                st["trace"][-1]["time_ns"]=st["trace"][2]["time_ns"]+1
            else:
                st["finish"]=st["trace"][-1]["time_ns"]+1
            with self.assertRaisesRegex(ValueError,"retry or timeout"):
                report.check_go_blocks(row,True)

    def test_failed_evidence_needs_exact_prefix(self):
        actual=self.base["runs"][p.GO+"->coaptic/upload"]
        p.check_exit(actual)
        for i in range(len(actual["steps"][-1]["trace"])):
            row=deepcopy(actual)
            event=row["steps"][-1]["trace"][i]
            event["hex"]=event["forwarded_hex"]="00"
            with self.assertRaises(ValueError):
                p.check_exit(row)
        for change in (dict(server_exit=True),dict(alive=True),dict(server_events=[])):
            with self.assertRaises(ValueError):
                p.check_exit(dict(actual,**change))
