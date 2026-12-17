"""Exercise private physical LAN indexing, safe projection and time boundaries offline."""
from collections import Counter
from copy import deepcopy
import csv
from io import StringIO
import json
from statistics import median
import unittest

import current_explorer
import current_ledger
import current_report
import earlier_host
import edhoc_archive
import lan_display
import physical_lan as lan


class PhysicalLAN(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base=earlier_host.progress.load_release()
        cls.reviewed=edhoc_archive.sealed(current_report.BASE/"progress.json",current_report.PIN)["lan"]
        cls.items=lan.collect(cls.base,cls.reviewed)
        cls.files=lan.exports(cls.items,current_ledger.csv_text)
        cls.html=lan_display.render(cls.items,current_report.table)
        cls.md="\n".join(lan_display.markdown(cls.items))

    def test_all_groups_and_wire_intervals(self):
        rows=list(lan.sample_rows(self.items))
        self.assertEqual(len(rows),168)
        self.assertEqual(len({s["pointer"] for s in rows}),168)
        self.assertEqual(len({s["origin"] for s in rows}),168)
        for item,key,size,body,gets,callbacks,total in zip(self.items,lan.lan_view.EXPECTED,
                [32,24],[32112,16312],[50,32],[24,0],[148,64],strict=True):
            for n,b in enumerate(item["bursts"]):
                self.assertEqual([b[k] for k in ("reads","useful_bytes","gets","separate_responses","datagrams")],
                                 [size,body,gets,callbacks,total])
                group=self.base[key]["capture"]["groups"][n]
                covered=[]
                for pos,s in enumerate(b["samples"]):
                    op=group["rows"][pos+1] if key=="lan_client" else group["result"]["operations"][pos]
                    self.assertEqual((s["elapsed_ns"],s["path"]),(op["elapsed_ns"],op["path"]))
                    i=s["first_trace_index"]
                    width=s["datagrams"]
                    covered.extend(range(i,i+width))
                    trace=group["trace"][i:i+width]
                    self.assertEqual(trace[-1][0]-trace[0][0],s["trace_span_ns"])
                    self.assertEqual(sum(len(p)//2 for _,_,p in trace),s["sent_bytes"]+s["received_bytes"])
                    self.assertLessEqual(s["trace_span_ns"],s["elapsed_ns"])
                edge=2 if key=="ethernet_trial" else 0
                self.assertEqual(covered,list(range(edge,total-edge)))
            self.assertEqual(item["handler_calls"],3*(gets+callbacks))
            self.assertEqual(item["closure_timeouts"],3)

    def test_receipt_windows(self):
        for i,(key,item) in enumerate(zip(lan.lan_view.EXPECTED,self.items,strict=True)):
            cap=self.base[key]["capture"]
            stop=next(t for t,k,_ in cap["events"] if k=="CLEANUP")
            for j,(x,nominal) in enumerate(zip(item["monitoring"],item["nominal_monitoring"],strict=True)):
                raw=cap["health"]["during"]["samples"]["ABC"[j]]
                values=[r for t,r in raw if 0<=t-r and t<=stop]
                self.assertEqual(len(values),473 if i else 12)
                self.assertEqual(x["between"],len(values))
                self.assertEqual(x["between_ms"],round(median(values)/1e6,3))
                self.assertEqual(x["rtts_ns"],[r for _,r in raw])
                self.assertEqual(nominal["in_service"],474 if i else 12)
                self.assertEqual(x["zones"].count("after cleanup within nominal window"),i)
                self.assertEqual(x["zones"].count("crossing nominal boundary"),int(i==1 and j==2))
                if i:
                    self.assertEqual((x["burst"],x["background"],nominal["background"]),(6,467,468))
                    self.assertEqual(x["between_ms"],[3.363,3.274,3.189][j])
                else:
                    self.assertNotIn("burst",x)

    def test_stable_phase_samples(self):
        rows=list(lan.monitor_rows(self.items,False))
        self.assertEqual(Counter(r["phase"] for r in rows),{"before":1272,"idle":96,"during":3096,"after":240})
        cases={i["id"]:k for i,k in zip(self.items,lan.lan_view.EXPECTED,strict=True)}
        for row in rows:
            source=self.base[cases[row["trial"]]]["capture"]["health"][row["phase"]]
            self.assertEqual(row["rtt_ns"],source["samples"][row["proxy"]][row["ordinal"]-1][1])

    def test_transitions_preserve_missing_and_irregular_spacing(self):
        series=list(lan.monitor_rows(self.items,True))
        self.assertEqual(len(series),480)
        self.assertEqual(Counter(x["result"] for x in series),{"reply":464,"timeout":16})
        losses=[x for x in series if x["rtt_ns"] is None]
        self.assertEqual({x["proxy"] for x in losses},{"C"})
        self.assertEqual([x["ordinal"] for x in losses],[5,6,7,8]*4)
        self.assertEqual(sum(x["start_gap_ns"] is None for x in series),12)
        self.assertGreater(max(x["start_gap_ns"] or 0 for x in series),4_000_000_000)
        for s in (self.html,self.md):
            self.assertIn("replied again on attempt 9",s)
            self.assertIn("after the host received CLEANUP",s)
            self.assertIn("No ranking",s)
            self.assertIn("No outage duration",s)
            self.assertIn("467 / 3.185",s)

    def test_source_and_grades(self):
        events=list(lan_display.trials(self.items,current_ledger.entry))
        self.assertEqual(len({r["pointer"] for r in events}),9)
        reads=[x for x in events if x["role"]=="pair"]
        self.assertEqual(Counter(x["client"] for x in reads),{lan.CODEC:4,"coaptic":3})
        self.assertEqual([x["verdict"] for x in events if x["role"]=="monitor"],["NOT TESTED","PARTIAL"])
        for x in reads:
            self.assertEqual(x["server"],"libcoap")
            self.assertEqual(current_explorer.library_revisions(x),[lan.SERVER])
            self.assertEqual("7959" in x["references"],"large" in x["profile"])
            self.assertEqual(bool(x["coaptic_core"]),x["client"]=="coaptic")
            if x["client"]=="coaptic":
                self.assertNotEqual(x["collector"],x["suite"])
        self.assertEqual(self.html.count("<circle "),168)
        self.assertEqual(self.html.count("24 readings in ms"),7)

    def test_exports_and_redaction(self):
        out=json.dumps(self.items)+self.html+self.md+"".join(self.files.values())
        for key in lan.lan_view.EXPECTED:
            cap=self.base[key]["capture"]
            self.assertNotIn(cap["events"][3][2]["run_id"],out)
            self.assertNotIn(cap["groups"][0]["trace"][0][2],out)
            self.assertNotIn(str(cap["groups"][0]["start"]),out)
            self.assertNotIn(str(cap["events"][-2][0]),out)
        for image in self.base["ethernet_trial"]["capture"]["images"]:
            self.assertNotIn(image["sha256"],out)
        for name,count in zip(lan_display.FILES,[168,6,4704,480],strict=True):
            rows=list(csv.DictReader(StringIO(self.files[name])))
            self.assertEqual(len(rows),count)
            self.assertEqual(len({r["pointer"] for r in rows}),count)
            for row in rows:
                value={"lan":self.items}
                for path in row["pointer"][2:].split("/"):
                    value=value[int(path)] if isinstance(value,list) else value[path]
                if "rtt_ns" in row:
                    self.assertEqual(row["rtt_ns"],"" if value is None else str(value))
                else:
                    self.assertEqual(row["origin"],value["origin"])

    def test_refuse_changed_grades_clocks_and_events(self):
        altered=deepcopy(self.reviewed)
        altered[1]["monitoring"][0]["in_service"]=473
        with self.assertRaises(ValueError):
            lan.collect(self.base,altered)
        for key in lan.lan_view.EXPECTED:
            for change in ("marker","wire","crossing","alias","status"):
                doc=deepcopy(self.base[key])
                cap=doc["capture"]
                if change=="marker":
                    doc["raw"]="private"
                elif change=="wire":
                    cap["groups"][0]["trace"].pop()
                elif change=="crossing":
                    cap["events"][-2][0]+=1
                elif change=="alias":
                    cap["groups"][1]=deepcopy(cap["groups"][0])
                else:
                    doc["status"]="UNVERIFIED"
                with self.subTest(key=key,change=change),self.assertRaises(ValueError):
                    lan.collect(dict(self.base,**{key:doc}),self.reviewed)
