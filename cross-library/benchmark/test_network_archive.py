"""Offline counterexamples and coverage reconciliation for the historical network grids."""
from collections import Counter
from copy import deepcopy
import csv
from io import StringIO
from itertools import permutations
import unittest

import current_explorer
import current_ledger
import current_report
import earlier_host
import network_archive as net
import network_view as view


class HistoricalNetwork(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.archive=earlier_host.progress.load_release()
        cls.data=net.collect(cls.archive)
        cls.trials=list(view.trials(cls.data,current_ledger.entry))
        cls.csv=net.exports(cls.data,current_ledger.csv_text)

    def test_ordered_grid_and_distinct_legs(self):
        full=[(c,a,b) for c in net.CASES for a,b in permutations(net.PEERS,2)]
        self.assertEqual(len(full),60)
        seen=set()
        for run in self.data["runs"]:
            self.assertEqual(full,[(r["case"],r["client"],r["server"]) for r in run["cases"]])
            self.assertEqual(sum("coaptic" not in (r["client"],r["server"]) for r in run["cases"]),36)
            for row in run["cases"]:
                self.assertEqual(row["fresh"]["verified_bytes"],13)
                self.assertEqual(row["fresh"]["client_exit"],0)
                self.assertGreaterEqual(row["between_legs_ns"],0)
                for leg in ("trial","fresh"):
                    packets=row[leg]["datagrams"]
                    signature=tuple((e["direction"],e["sha256"],e["from_leg_start_ns"]-packets[0]["from_leg_start_ns"])
                                    for e in packets)
                    self.assertNotIn(signature,seen)
                    seen.add(signature)
        self.assertEqual(len(seen),240)

    def test_retry_clocks_and_ack_loss(self):
        for run,r,_ in net.indexed(self.data):
            if r["case"]==net.driver.STALE:
                self.assertIsNone(r["retry_ns"])
                continue
            first=r["case"]==net.driver.REQUEST
            index=1 if first else 3
            d=r["trial"]["datagrams"]
            self.assertEqual(len(d),index+4)
            for n in range(index):
                self.assertEqual(d[n]["sha256"],d[index+n]["sha256"])
            self.assertEqual(d[index]["from_leg_start_ns"]-d[0]["from_leg_start_ns"],r["retry_ns"])
            self.assertEqual(r["trial"]["verified_bytes"],13)
            self.assertEqual(r["status"],"PASS")
            self.assertEqual(d[index-1]["action"],"dropped request" if first else "dropped ACK")
        rows=dict((name,(one,two)) for name,one,two in view.intervals(self.data))
        self.assertEqual(rows["go-coap"],("4000.229 [3999.709, 4000.609]","3999.989 [3999.839, 4000.284]"))
        self.assertEqual(len(self.data["timer"]["sources"]),4)

    def test_stale_failure_and_missing_exit(self):
        for run,r,_ in net.indexed(self.data):
            if r["case"]!=net.driver.STALE:
                continue
            client=r["client"]
            p=r["trial"]["datagrams"]
            self.assertEqual(r["fault_reached"],client!="go-coap")
            if client=="go-coap":
                self.assertEqual(len(p),5)
                self.assertEqual(r["status"],"FAIL")
                self.assertIn("before",view.actual(r))
                self.assertIsNone(r["quiet_after_injection_ns"])
                continue
            self.assertEqual(p[3]["sha256"],p[11]["sha256"])
            if client=="coap-rs":
                self.assertEqual(len(p),12)
                self.assertTrue(r["early_exit_reported"])
                self.assertEqual(r["live_poll_before_injection_ns"] is None,run["label"]=="First")
                if run["label"]=="First":
                    self.assertEqual(r["status"],"PARTIAL")
                    self.assertIsNone(r["exit_observed_after_injection_ns"])
                    self.assertIsNone(r["trial"]["client_exit"])
                else:
                    self.assertEqual(r["status"],"FAIL")
                    self.assertEqual(r["trial"]["client_exit"],1)
                    self.assertGreaterEqual(r["exit_observed_after_injection_ns"],r["quiet_after_injection_ns"])
                self.assertEqual(r["trial"]["verified_bytes"],0)
                continue
            self.assertEqual(len(p),65)
            self.assertEqual(p[10]["sha256"],p[12]["sha256"])
            self.assertEqual(r["trial"]["verified_bytes"],1024)
            self.assertGreaterEqual(r["quiet_after_injection_ns"],25_000_000)

    def test_upload_timeout_and_effects(self):
        rows=self.data["atomic"]["rows"]
        self.assertEqual(len(rows),6)
        self.assertEqual(sum(len(r["steps"]) for r in rows),90)
        for r in rows:
            self.assertEqual(r["result"]["status"],"PASS" if r["server"]=="coaptic" else "FAIL")
            timeouts=[s for s in r["steps"] if s["timeout"]]
            if r["server"]=="libcoap":
                self.assertEqual([s["response_codes"] for s in timeouts],[[0]])
                self.assertFalse(timeouts[0]["client_acked_separate_con"])
                self.assertGreaterEqual(timeouts[0]["elapsed_ns"],2_000_000_000)
            else:
                self.assertFalse(timeouts)
            if r["mode"]=="gap" and r["server"]=="coap-rs":
                self.assertEqual(r["result"]["counts"],["0:0","0:1","1:2"])
            for i,x in enumerate(r["steps"]):
                self.assertEqual(x["findings"],[s for n,s in r["result"]["issues"] if n==i])

    def test_counter_payloads_and_continue_fields(self):
        rows=self.data["atomic"]["rows"]
        self.assertEqual(sum(s["observed_count"] is not None for r in rows for s in r["steps"]),15)
        for r in rows:
            self.assertEqual([s["observed_count"] for s in r["steps"] if s["method"]=="GET"],r["result"]["counts"])
            if r["server"]!="coap-rs":
                continue
            replies=[s for s in r["steps"] if s["response_codes"]==[95]]
            self.assertEqual(len(replies),8 if r["mode"]=="gap" else 14)
            for s in replies:
                self.assertEqual(s["response_body_lengths"],[0])
                self.assertEqual(s["response_block1"],[s["request_block1"] ^ 8])
            self.assertIn("cleared M",view.server_result(r))
            if r["mode"]=="gap":
                self.assertIn("4.00 instead of 4.08",view.server_result(r))

    def test_views_and_roles(self):
        self.assertEqual(len(self.trials),126)
        self.assertEqual(len(set(r["pointer"] for r in self.trials)),126)
        self.assertEqual(Counter((r["role"],r["verdict"]) for r in self.trials),
            {("pair","PASS"):104,("pair","FAIL"):12,("pair","PARTIAL"):4,("server","PASS"):2,("server","FAIL"):4})
        html=view.render(self.data,current_report.table)
        md="\n".join(view.markdown(self.data))
        self.assertEqual(html.count("<details>"),60)
        for text in (html,md):
            self.assertEqual(text.count("Outside plan"),15)
            self.assertEqual(text.count("FAIL before fault → FAIL before fault"),4)
            self.assertEqual(text.count("PARTIAL → FAIL"),4)
            self.assertIn("A causal test",text)
            self.assertIn("upper bound",text)
            self.assertIn("stronger evidence",text)
            self.assertIn("A fresh GET cannot",text)
        for r in self.trials:
            if r["role"]=="server":
                self.assertEqual(r["client"],"")
                self.assertIn("earlier-uploads.csv",r["evidence"])
            else:
                self.assertEqual(r["role"],"pair")
                self.assertEqual(r["coaptic_core"]!="","coaptic" in (r["client"],r["server"]))
                self.assertFalse(current_explorer.library_revisions(r))

    def test_csv_evidence_pointers(self):
        for file,n in zip(view.FILES,[120,2656,90],strict=True):
            rows=list(csv.DictReader(StringIO(self.csv[file])))
            self.assertEqual(len(rows),n)
            self.assertEqual(len({r["pointer"] for r in rows}),n)
            for r in rows:
                item={"network":self.data}
                for key in r["pointer"][2:].split("/"):
                    item=item[int(key)] if isinstance(item,list) else item[key]
                src=self.archive
                for key in r["evidence"].split("#/")[1].split("/"):
                    src=src[int(key)] if isinstance(src,list) else src[key]
                if "direction" in r:
                    self.assertEqual(item["direction"],src["direction"])
                    self.assertEqual(r["sha256"],net.sha256(bytes.fromhex(src["hex"])).hexdigest())
                elif "method" in r:
                    self.assertEqual(r["request_sha256"],net.sha256(bytes.fromhex(src["sent"])).hexdigest())
                else:
                    self.assertEqual(r["sha256"],net.digest(src))

    def test_reject_erasure_copy_wrong_images_or_invented_completion(self):
        for key in net.KEYS:
            for edit in ("copied","order","image","claim","gap","cross"):
                section=deepcopy(self.archive[key])
                r=section["rows"]
                if edit=="copied":
                    r[0]["trial"]=r[1]["trial"]
                elif edit=="order":
                    r.reverse()
                elif edit=="image":
                    section["identity"]["hashes"]["go-coap"]="0"*64
                elif edit=="claim":
                    r[-1]["outcome"]["status"]="PARTIAL"
                elif edit=="gap":
                    r[0]["trial"]["datagrams"].pop()
                else:
                    r[0]["fresh"]=self.archive[net.KEYS[1-net.KEYS.index(key)]]["rows"][0]["fresh"]
                with self.subTest(key=key,edit=edit),self.assertRaises(ValueError):
                    net.collect(dict(self.archive,**{key:section}))
        atom=deepcopy(self.archive["atomic_server"])
        atom["rows"]["libcoap"]["gap"]["events"][2]["timeout"]=False
        with self.assertRaises(ValueError):
            net.collect(dict(self.archive,atomic_server=atom))
