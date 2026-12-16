"""Checks for archive joins, dropped GETs and distinct write semantics."""
from collections import Counter
from copy import deepcopy
import json
from pathlib import Path
import unittest

import current_report
import current_ledger
import historical_methods as methods
import process_inventory as inv
import process_view as view
from process_inventory import relay
import independent_view as alt


class Inventory(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = json.loads((Path(__file__).parent/"evidence/windows-20261211/results.json").read_bytes())
        cls.raw = cls.source["process_campaign"]["capture"]
        cls.originals = {x["name"]:x["evidence"] for x in cls.raw["cases"]}
        cls.history = current_report.historical()
        cls.projection = inv.collect(dict(cases=methods.archive()),dict(past=methods.old.past()),cls.history)

    def test_inventory(self):
        data = self.projection
        self.assertEqual(methods.old.digest(data),inv.PIN)
        self.assertEqual(len(data["rows"]),362)
        self.assertEqual(len({r["sha256"] for r in data["rows"]}),290)
        self.assertEqual(len({r["pointer"] for r in data["rows"]}),362)
        self.assertTrue(all(r["schedule"]!=r["executed"] for r in data["rows"]))
        self.assertEqual(sum(bool(r["linked"]) for r in data["rows"]),255)
        links = [r["linked"] for r in data["rows"] if r["linked"].startswith("#/historical/")]
        self.assertEqual(len(links),3)
        for r in data["rows"]:
            self.assertEqual(r["matches"],[i for i,s in enumerate(data["rows"]) if s["sha256"]==r["sha256"]])
        self.assertIn("102 entries",view.summary(data))
        self.assertEqual(len(list(view.inventory(data))),362)
        self.assertTrue(all(r["approved_exclusion"]=="no" for r in view.gaps(data)))
        self.assertEqual(len(list(view.gaps(data))),11)
        timings = list(view.samples(data))
        self.assertEqual(len({(s["request_ns"],s["host_total_ns"]) for s in timings}),60)
        self.assertTrue(all(s["eligible"]=="UNRANKED" for s in timings))
        self.assertEqual(Counter(s["request_resolution_ns"] for s in timings),{100:12,None:48})
        self.assertTrue(all(s["host_clock"]=="QueryPerformanceCounter()" and s["host_resolution_ns"]==100
                            for s in timings))
        with self.assertRaises(ValueError):
            inv.times(dict(self.raw,host_clock=None),set())

    def test_reference_senders_keep_declared_clients(self):
        rows=list(view.inventory(self.projection))
        self.assertEqual(sum(r["sender_note"].startswith("Python") for r in rows),38)
        self.assertEqual(sum(r["sender_note"].startswith("Declared") for r in rows),16)
        for i in (167,348):
            self.assertEqual(rows[i]["declared_client"],"coaptic")
            self.assertIn("Python reference sender",rows[i]["sender_note"])
            self.assertIn("cannot verify problem body",rows[i]["sender_note"])
            self.assertEqual(rows[i]["fixture"],"tools/interop/run.py:problem_details_mix")
        self.assertIn("168 and 349"," ".join(view.markdown(self.projection)))

    def test_problem_details_cannot_be_recovered_from_summaries(self):
        data=self.projection
        rows=[r for r in data["rows"] if r["name"]=="problem-details:coaptic"]
        self.assertEqual(len(rows),2)
        for r in rows:
            self.assertEqual((r["review"],r["linked"],r["matches"]),(inv.SUMMARY,"",[167,348]))
            self.assertEqual(r["summary"],dict(code=130,readback="0:0"))
        profile=data["manifest"]["cases"][rows[0]["schedule"]]
        for change in [dict(code=130.0),dict(readback="1:1"),dict(body="invented")]:
            with self.assertRaises(ValueError):
                inv.mixed_summary(profile,dict(evidence=dict(rows[0]["summary"],**change)))

    def test_schedule_rejects_duplicate_and_reordered_labels(self):
        catalog = self.projection["manifest"]["cases"]
        for change in ("duplicate","missing","empty","status","order"):
            c = dict(self.raw,cases=list(self.raw["cases"]),coverage=deepcopy(self.raw["coverage"]))
            c["cases"][0] = dict(c["cases"][0])
            if change=="duplicate":
                c["cases"][0] = c["cases"][1]
            elif change=="missing":
                c["cases"].pop()
            elif change=="empty":
                c["cases"][0]["evidence"] = {}
            elif change=="status":
                c["cases"][0]["passed"] = 1
            else:
                c["coverage"]["cases"].reverse()
            with self.subTest(change=change),self.assertRaises(ValueError):
                inv.scheduled(catalog,c)
        repeated = dict(self.raw,benchmarks=list(self.raw["benchmarks"]))
        repeated["benchmarks"][0] = repeated["benchmarks"][1]
        with self.assertRaises(ValueError):
            inv.times(repeated,set())

    def test_archived_uploads_remain_partial(self):
        data=self.projection
        cases=list(inv.uploads.trials(data,current_ledger.entry))
        receipts=list(inv.uploads.export(data))
        self.assertEqual(len(cases),40)
        self.assertEqual({r["verdict"] for r in cases},{"PARTIAL"})
        self.assertEqual({r["role"] for r in cases},{"pair"})
        self.assertEqual(len({r["pointer"] for r in cases}),40)
        self.assertEqual(Counter(r["profile"] for r in cases),
                         {f"{family} {mode}":10 for family in ("IPv4","IPv6")
                          for mode in ("unprotected UDP","PSK-DTLS")})
        self.assertEqual(len({r["source"] for r in receipts}),80)
        self.assertEqual(len({r["case_evidence"] for r in receipts}),40)
        self.assertEqual(Counter((r["requests_2000"],r["requests_4096"]) for r in receipts),
                         {(2,4):40,(6,8):40})
        for r in receipts:
            self.assertEqual((r["expected_code"],r["expected_hex"]),(r["observed_code"],r["observed_hex"]))
            self.assertEqual(r["eligible"],"UNRANKED")
        self.assertIn("partial workflows",inv.uploads.render(data,current_report.table))
        self.assertIn("All 40 workflows remain partial", "\n".join(view.markdown(data)))

    def test_cloned_elapsed_and_host_durations_across_fixtures(self):
        first=deepcopy(self.originals["upload-udp:coaptic->coaptic"]["readback"])
        second=deepcopy(self.originals["reliability:coaptic->drop-reply"]["result"])
        for k in ("elapsed_ns","host_total_ns"):
            second[k]=first[k]
        records={a:dict(capture=dict(cases=[dict(evidence=e)])) for a,e in zip(inv.ARCHIVES,[first,second])}
        with self.assertRaisesRegex(ValueError,"repeated process receipt"):
            inv.check_receipt_clocks(records)

    def test_changed_uploads(self):
        t,r,p,b=next(inv.uploads.parts(self.projection))
        original=self.originals[t["name"]]
        seen=set()
        inv.uploads.assess(p,original,seen)
        with self.assertRaisesRegex(ValueError,"repeated upload timing"):
            inv.uploads.assess(p,original,seen)
        for k,v in (("features",[]),("address_family","ipv6-loopback"),("security","psk-dtls"),
                    ("client","libcoap"),("server","coap-rs")):
            with self.subTest(field=k),self.assertRaises(ValueError):
                inv.uploads.assess(dict(p,**{k:v}),original,set())
        for key,val in (("lengths",[2000,4096.0]),("transport","dtls"),("family","ipv6"),
                        ("sha256",{}),("request_datagrams",{"2000":2,"4096":True}),
                        ("request_datagrams",{"2000":1,"4096":4}),("missing",False),
                        ("wrong_byte",dict(original["wrong_byte"],code=65)),
                        ("wrong_byte",dict(original["wrong_byte"],payload_hex="00")),
                        ("readback",dict(original["readback"],payload_hex=b"1:2".hex())),
                        ("readback",dict(original["readback"],elapsed_ns=0))):
            with self.subTest(field=key),self.assertRaises(ValueError):
                inv.uploads.assess(p,dict(original,**{key:val}),set())

    def test_copied_timeout_is_not_a_second_attempt(self):
        r=self.originals[inv.separate.IPV6]["schedules"]["permanent"]["result"]
        records={k:dict(capture=dict(cases=[dict(evidence=deepcopy(r))])) for k in inv.ARCHIVES}
        with self.assertRaisesRegex(ValueError,"repeated host-only"):
            inv.check_receipt_clocks(records)

    def test_missing_format_and_premature_recovery(self):
        for mode in ("fresh","permanent","loss"):
            e=deepcopy(self.originals[inv.separate.IPV6])
            for q in e["schedules"][mode]["proof"]["trace"]:
                if q["direction"]=="response" and q["hex"].startswith("4845"):
                    self.assertEqual(q["hex"][24:26],"c0")
                    q["hex"]=q["forwarded_hex"]=q["hex"][:24]+q["hex"][26:]
            with self.subTest(mode=mode),self.assertRaisesRegex(ValueError,"missing IPv6 text/plain"):
                inv.separate.ipv6(e,set())
        e=deepcopy(self.originals[inv.separate.IPV6])
        d=e["schedules"]
        trace=d["fresh"]["proof"]["trace"]
        delta=trace[0]["time_ns"]-d["permanent"]["proof"]["trace"][-1]["time_ns"]-100
        for q in trace:
            q["time_ns"]-=delta
        with self.assertRaisesRegex(ValueError,"overlapping"):
            inv.separate.ipv6(e,set())

    def test_q_loss_workflow_attribution(self):
        data=self.projection
        trials=list(view.q_view.trials(data,current_ledger.entry))
        self.assertEqual(Counter(r["verdict"] for r in trials),{"PASS":30,"PARTIAL":6})
        self.assertEqual(sum("Client timed out" in r["actual"] for r in trials),10)
        self.assertEqual(sum("No retained client" in r["actual"] for r in trials),6)
        self.assertEqual(sum("1:1 → 1:1" in r["actual"] for r in trials),4)
        self.assertEqual(sum("Discovery first" in r["actual"] for r in trials),2)
        self.assertEqual(sum("Request attribution ambiguous" in r["actual"] for r in trials),10)
        self.assertEqual(sum("Distinct GET tokens" in r["actual"] for r in trials),2)
        self.assertIn("SZX from 6 to 4",view.q_view.render(data,current_report.table))
        self.assertTrue(all(r["verdict"]=="PARTIAL" for r in trials if r["server"]=="coaptic"))
        cases=[c for t in data["qloss"] for c in t["cases"]]
        self.assertEqual(Counter(c["forwarded_body_bytes"] for c in cases),{2000:26,256:4,1024:4,1744:2})
        events=list(view.q_view.export(data))
        self.assertEqual(len(events),382)
        self.assertEqual(sum(len(e["packet_hex"])//2 for e in events),92448)
        self.assertEqual(sum(e["step"]=="Discovery" for e in events),38)
        self.assertEqual(sum(e["rewritten"] for e in events),24)
        self.assertEqual(sum(e["forwarded_hex"]=="" for e in events),46)
        self.assertEqual(len({e["source"] for e in events}),len(events))
        self.assertEqual(len({e["pointer"] for e in events}),len(events))
        for event in events:
            obj=self.source
            for key in event["source"].split("/")[1:]:
                obj=obj[int(key)] if type(obj) is list else obj[key]
            self.assertEqual(obj["hex"],event["packet_hex"])
            self.assertEqual(obj["forwarded_hex"] if obj["action"]=="forward" else "",event["forwarded_hex"])

    def test_q_loss_wire_mutations(self):
        def corrupt(packet,index):
            raw=bytearray.fromhex(packet["hex"])
            raw[index]^=1
            packet["hex"]=packet["forwarded_hex"]=raw.hex()
        changes=[
            (155,lambda t:corrupt(t[1],3)),(155,lambda t:corrupt(t[3],-1)),
            (155,lambda t:[corrupt(t[j],35) for j in (2,3)]),
            (156,lambda t:t[3].update(action="drop")),
            (157,lambda t:t[0].update(forwarded_hex=t[0]["hex"])),
            (157,lambda t:corrupt(t[3],13)),(157,lambda t:corrupt(t[5],13)),
            (157,lambda t:corrupt(t[5],21)),(157,lambda t:corrupt(t[6],2)),
            (157,lambda t:t[4].update(source=t[4]["destination"])),
            (158,lambda t:t.pop()),(158,lambda t:t[2].update(action="forward")),
            (159,lambda t:t[2].update(relay=t[2]["source"])),(159,lambda t:corrupt(t[-2],-1)),
            (159,lambda t:t[-2].update(time_ns=t[-3]["time_ns"]+1000)),
            (154,lambda t:t[3].update(action="forward")),(160,lambda t:corrupt(t[-1],-1)),
            (161,lambda t:corrupt(t[3],-1)),(161,lambda t:corrupt(t[16],-1)),
            (161,lambda t:corrupt(t[29],-1)),(161,lambda t:corrupt(t[30],5))]
        for j,(i,modify) in enumerate(changes):
            p=self.projection["manifest"]["cases"][i]
            raw=deepcopy(self.originals[p["id"]])
            proof=raw["schedules"]["recovery"]["proof"] if "schedules" in raw else raw
            modify(proof["trace"])
            with self.subTest(i=i,j=j),self.assertRaises(ValueError):
                inv.qloss.campaign(p,raw,set())

    def test_q_loss_serial_receipts_and_budget(self):
        profiles=self.projection["manifest"]["cases"]
        for i in (155,156):
            for mode,field in (("recovery","after"),("partial_refusal","before"),
                               ("partial_refusal","after"),("fresh_recovery","before")):
                raw=deepcopy(self.originals[profiles[i]["id"]])
                raw["schedules"][mode][field].update(host_total_ns=2_000_000_000,host_total_us=2_000_000.0,
                                                      elapsed_ns=1_950_000_000,elapsed_us=1_950_000.0)
                with self.subTest(i=i,mode=mode,field=field),self.assertRaisesRegex(ValueError,"readbacks"):
                    inv.qloss.campaign(profiles[i],raw,set())
        for i in (154,160,161):
            raw=deepcopy(self.originals[profiles[i]["id"]])
            raw["trace"][-1]["time_ns"]+=30_000_000_000
            with self.subTest(i=i),self.assertRaisesRegex(ValueError,"late Q capture"):
                inv.qloss.campaign(profiles[i],raw,set())
        trials=list(view.q_view.trials(self.projection,current_ledger.entry))
        for window in ("Original POST retry window 1.95–4 s","Retrospective CON retry window 1.95–4 s",
                       "Retrospective NON gap window 3.95–5 s"):
            self.assertEqual(sum(window in t["expected"] for t in trials),12)

    def test_q_loss_receipts_and_effects(self):
        changes=[
            (155,lambda s:s["partial_refusal"].update(after=s["fresh_recovery"]["after"])),
            (155,lambda s:s["recovery"]["after"].update(payload_hex="313a32")),
            (156,lambda s:s["partial_refusal"]["proof"].update(accepted_before=True)),
            (156,lambda s:s["partial_refusal"]["result"].update(host_total_ns=1000,host_total_us=1)),
            (157,lambda s:s["recovery"]["result"].update(payload_hex="00")),
            (157,lambda s:s["recovery"]["proof"].update(nstart=True)),
            (158,lambda s:s["partial_refusal"]["result"].update(code=69)),
            (158,lambda s:s["partial_refusal"]["proof"]["endpoints"].update(v6only=[True,True])),
            (158,lambda s:s["fresh_recovery"].update(result=s["recovery"]["result"])),
            (159,lambda s:s["fresh_recovery"]["ownership"].update(client=s["recovery"]["ownership"]["client"])),
            (159,lambda s:s["partial_refusal"]["proof"].update(partial_bytes=2000)),
            (159,lambda s:s.pop("fresh_recovery"))]
        for j,(i,modify) in enumerate(changes):
            p=self.projection["manifest"]["cases"][i]
            raw=deepcopy(self.originals[p["id"]])
            modify(raw["schedules"])
            with self.subTest(i=i,j=j),self.assertRaises(ValueError):
                inv.qloss.campaign(p,raw,set())
        for i in (154,155,157,159,161):
            p=self.projection["manifest"]["cases"][i]
            raw=self.originals[p["id"]]
            seen=set()
            inv.qloss.campaign(p,raw,seen)
            with self.assertRaisesRegex(ValueError,"repeated Q timing history"):
                inv.qloss.campaign(p,raw,seen)

    def test_oscore_process_schedules(self):
        data=self.projection
        view35=view.protected_view
        trials=list(view35.trials(data,current_ledger.entry))
        export=list(view35.export(data))
        self.assertEqual(Counter(t["verdict"] for t in trials),{"PASS":12,"PARTIAL":48})
        self.assertEqual({t["pointer"] for t in trials},{r["pointer"] for r in export})
        self.assertEqual(len({r["source"] for r in export}),60)
        self.assertEqual(sum(r["checked_packets"] for r in export),365)
        self.assertEqual(sum(r["relay_drops"] for r in export),21)
        self.assertEqual(sum(r["relay_duplicates"] for r in export),12)
        self.assertEqual(sum(bool(r["body_sha256"]) for r in export),46)
        self.assertEqual(sum("Empty ACK dropped" in r["actual"] for r in trials),4)
        self.assertEqual(sum("Protected response dropped" in r["actual"] for r in trials),8)
        self.assertEqual(sum("Additional unprotected 4.01" in r["actual"] for r in trials),4)
        self.assertEqual(sum("Final Block1 option absent" in r["actual"] for r in trials),6)
        self.assertEqual(sum("repeated after the next request" in r["actual"] for r in trials),6)
        self.assertEqual(sum("repeated before the next request" in r["actual"] for r in trials),2)
        self.assertEqual(sum("One authenticated Echo round" in r["actual"] for r in trials),2)
        self.assertTrue(all("Counter" not in r["case"] or "Only receipt" in r["limits"] for r in trials))
        html=view35.render(data,current_report.table)
        self.assertEqual(html.count("<details>"),60)
        for v in (html,"\n".join(view35.markdown())):
            self.assertIn("Empty ACK",v)
            self.assertIn("3:3 to 4:4",v)
            self.assertIn("unchanged 4:4",v)
            self.assertIn("retrospective archive checks",v)
            self.assertIn("1.95–3.25 s",v)
        self.assertTrue(all(t["pointer"] in html for t in trials))
        self.assertNotIn("payload_hex",html)
        self.assertNotIn("pids",json.dumps(export))
        for r,t in zip(export,trials,strict=True):
            self.assertEqual((r["verdict"],r["observed"]),(t["verdict"],t["actual"]))
            raw=self.source
            for part in r["source"].split("/")[1:]:
                raw=raw[int(part)] if type(raw) is list else raw[part]
            traces=raw.get("traces",[])
            if "trace" in raw:
                traces=[raw["trace"]]
            self.assertEqual(r["trace_sha256"].split(),[methods.old.digest(x) for x in traces])
            self.assertEqual(r["checked_packets"],sum(map(len,traces)))
            self.assertEqual(r["parent_sha256"],data["rows"][r["entry"]-1]["sha256"])

    def test_protected_body_and_outcome_are_independent(self):
        cases=[c for a in self.projection["protected"] if "qblock1-recovery" in a["name"] for c in a["cases"]]
        self.assertEqual([c["drops"] for c in cases],[0,0,1,3,0,0,0,0,1,2,0,0])
        self.assertEqual([(c["before"],c["after"]) for c in cases if c["result_ns"] is None],
                         [(3,4),(4,4)]*2)
        self.assertEqual(sum(c["request_repairs"] for c in cases),2)
        self.assertEqual(sum(c["response_repairs"] for c in cases),5)
        self.assertEqual(sum(bool(c.get("last_readback_ns")) for c in cases),2)
        self.assertEqual([c["body"] for c in cases if c["mode"]=="wrong-key"],[1024,1024])
        self.assertEqual(len({c["trace_sha256"] for c in cases}),12)

    def test_oscore_unverifiable_receipts(self):
        p=inv.protected
        profiles=self.projection["manifest"]["cases"]
        def same_trace(e):
            e["transfers"][1]["trace"]=deepcopy(e["transfers"][0]["trace"])
        def stale(e):
            for r in e["schedules"][1]["trace"]:
                r["time_ns"]-=e["schedules"][0]["trace"][0]["time_ns"]
        def long_read(e):
            e["schedules"][0]["after"].update(host_total_ns=2_000_000_000,host_total_us=2_000_000)
        for i,change in (
                (72,lambda e:e["server"].update(port=True)),
                (72,lambda e:e["traces"][0].pop()),
                (73,lambda e:e["results"][0].update(echo_retries=True)),
                (74,lambda e:e["plaintext_refusal"].update(code=69)),
                (74,lambda e:e["results"].__setitem__(4,e["results"][3])),
                (75,lambda e:e["refused"].update(exit_code=False)),
                (76,lambda e:e["final"].update(payload_hex="31")),
                (77,lambda e:e["corrupted_trace"].pop()),
                (78,same_trace),
                (78,lambda e:e["transfers"][1]["trace"][1].update(action="forward")),
                (79,lambda e:e["transfers"][1]["trace"][2].update(action="drop")),
                (80,lambda e:e["transfers"][1]["result"].update(elapsed_ns=100,elapsed_us=0.1)),
                (176,lambda e:e["transfers"][2].update(preserved=e["transfers"][0]["preserved"])),
                (177,lambda e:e["transfers"][2]["trace"].pop(3)),
                (178,lambda e:e.update(expected_length=2000.0))):
            profile=profiles[i]
            raw=deepcopy(self.originals[profile["id"]])
            change(raw)
            with self.subTest(i=i),self.assertRaises((ValueError,AssertionError)):
                (p.state_readback if i<75 else p.counter if i<78 else p.classic)(profile,raw,set())
        original=self.originals[profiles[107]["id"]]
        for j,change in enumerate((stale,long_read,lambda e:e.update(complete=1),
                       lambda e:e["schedules"][3].update(after=e["schedules"][2]["after"]),
                       lambda e:e["schedules"][3]["result"].update(host_total_ns=400,host_total_us=0.4),
                       lambda e:e["schedules"][0]["before"].update(echo_retries=0),
                       lambda e:e["schedules"][4]["proof"].update(body_bytes_observed=2000),
                       lambda e:e["schedules"][5].update(sequence_start=200),
                       lambda e:e["proof"].update(distinct_request_pivs=10),
                       lambda e:e.update(final_readback=e["schedules"][5]["after"]))):
            raw=deepcopy(original)
            change(raw)
            with self.subTest(j=j),self.assertRaises((ValueError,AssertionError)):
                p.q_transfer(raw,set())
        seen=set()
        p.q_transfer(original,seen)
        with self.assertRaisesRegex(ValueError,"copied"):
            p.q_transfer(original,seen)

    def test_protected_retry_and_settlement_review(self):
        p=inv.protected
        q=self.originals["oscore-qblock1-recovery:coaptic->libcoap"]
        for gap in (100,3_950_000_000):
            # The second synthetic gap fits the broad second window but
            # disagrees with this capture's first interval.
            raw=deepcopy(q)
            t=raw["schedules"][3]["trace"]
            t[-1]["time_ns"]=t[-2]["time_ns"]+gap
            with self.subTest(gap=gap),self.assertRaisesRegex(ValueError,"backoff"):
                p.q_transfer(raw,set())
        raw=deepcopy(q)
        t=raw["schedules"][0]["trace"]
        t.append(dict(t[3],time_ns=t[-1]["time_ns"]+100))
        with self.assertRaisesRegex(ValueError,"settlement"):
            p.q_transfer(raw,set())
        profile=self.projection["manifest"]["cases"][78]
        raw=deepcopy(self.originals[profile["id"]])
        trace=raw["transfers"][1]["trace"]
        shift=trace[2]["time_ns"]-trace[1]["time_ns"]-100
        for r in trace[2:]:
            r["time_ns"]-=shift
        with self.assertRaisesRegex(ValueError,"backoff"):
            p.classic(profile,raw,set())
        for start in (1_950_000_000,3_250_000_000):
            self.assertEqual(p.check_backoff([0,start,3*start]),[start,2*start])
        for gap in (1_949_999_999,3_250_000_001):
            with self.assertRaisesRegex(ValueError,"backoff"):
                p.check_backoff([0,gap])

    def test_protected_budgets_and_extra_readback_source(self):
        v=view.protected_view
        data=self.projection
        trials=list(v.trials(data,current_ledger.entry))
        recipients=set()
        totals=0
        intervals=0
        for x,t in zip(v.export(data),trials,strict=True):
            self.assertEqual((x["transport"],x["security"],x["profile"]),("UDP","OSCORE",t["profile"]))
            budgets=list(map(int,x["client_budgets_ms"].split()))
            host=list(map(int,x["host_totals_ns"].split()))
            self.assertEqual(len(budgets),len(host))
            totals+=len(host)
            intervals+=len(x["retry_gaps_ns"].split())
            self.assertEqual(v.RETRY in x["limitations"],bool(x["retry_gaps_ns"]))
            self.assertEqual(v.RETRY in t["limits"],bool(x["retry_gaps_ns"]))
            if x["workflow"]=="Q-Block1 POST":
                self.assertEqual(budgets[1],700 if x["schedule"]==5 else 6500)
                if x["schedule"] in (4,5):
                    self.assertIn(f"{budgets[1]:,} ms budget",t["expected"])
            if ptr:=x["additional_readback_source"]:
                recipients.add((x["entry"],x["schedule"]))
                self.assertIn(ptr,t["evidence"])
                source=self.source
                for k in ptr.split("/")[1:]:
                    source=source[int(k)] if type(source) is list else source[k]
                self.assertEqual(source["host_total_ns"],host[3])
                self.assertEqual(source["payload_hex"],b"5:5".hex())
        self.assertEqual(recipients,{(108,6),(289,6)})
        self.assertEqual((totals,intervals),(194,15))

    def test_protected_summaries_are_not_trials(self):
        for i in (108,137,289,318):
            row=self.projection["rows"][i]
            self.assertEqual(row["review"],inv.SUMMARY)
            self.assertNotIn("pids",row["summary"])
            self.assertFalse(row["linked"])
        for i,modify in ((108,lambda e:e["transfers"][1].update(requests=3.0)),
                         (137,lambda e:e.update(pids=[1,1])),(137,lambda e:e.update(ports=[True,30]))):
            name=self.projection["rows"][i]["name"]
            raw=deepcopy(self.originals[name])
            modify(raw)
            with self.assertRaises(ValueError):
                inv.protected.summary(name,raw)

    def test_dtls_record_history(self):
        data=self.projection
        workflows=data["dtls"]["workflows"]
        trials=list(view.dtls_view.trials(data,current_ledger.entry))
        self.assertEqual(len(workflows),28)
        self.assertEqual(Counter(r["verdict"] for r in trials),{"PARTIAL":28})
        self.assertEqual(sum("Shared backend" in r["profile"] for r in trials),18)
        self.assertEqual(sum("Short client Alert" in r["actual"] for r in trials),16)
        self.assertEqual(sum("request timed out" in r["actual"] for r in trials),6)
        self.assertEqual(sum("Counter value unverified" in r["actual"] for r in trials),6)
        self.assertEqual(sum(r["client"]=="libcoap" and r["server"]=="coap-rs" for r in trials),2)
        self.assertEqual(sum(r["client"]=="coap-rs" and r["server"]=="coap-rs" for r in trials),2)
        for r in trials:
            if "coaptic" not in (r["client"],r["server"]):
                self.assertFalse(r["coaptic_core"])
                self.assertEqual(r["suite"],data["builds"]["process_campaign"]["controls"])
        self.assertEqual(sum(t["packets"] for t in workflows),10152)
        self.assertEqual(sum(t["records"] for t in workflows),14618)
        attempts=[a for t in workflows for a in t["attempts"]]
        self.assertEqual(Counter((a["suite"],a["alert_0214"]) for a in attempts),
                         {("c0a8",True):14,("00a8",True):8,("c0a8",False):620,("00a8",False):314})
        self.assertEqual(sum(len(a["application_lengths"]) for a in attempts),1888)
        html=view.dtls_view.render(data,current_report.table)
        self.assertIn("fatal bad_record_mac",html)
        self.assertIn("decrypt_error",html)
        self.assertIn("1,500 ms budget",html)
        self.assertIn("mbedTLS 3.6.7",html)
        self.assertIn("webrtc-dtls 0.12.0",html)
        for text in (html," ".join(view.dtls_view.markdown())):
            self.assertIn("FEFD in HelloVerifyRequest and FEFD in ServerHello",text)
            self.assertIn("agreement remains ungraded",text)
            self.assertIn("tls-passages.csv",text)
            self.assertIn("tls-errata.csv",text)
            self.assertIn("cannot identify a failing",text)
            self.assertNotIn("awaiting requirement",text)
            for label,url in view.dtls_view.EXTERNAL:
                self.assertIn(url,text)

    def test_scoped_tls_sources(self):
        tls=inv.dtls.tls_references
        data=self.projection["dtls"]["references"]
        self.assertEqual(data,tls.current())
        passages=data["passages"]
        self.assertEqual(len(passages),9)
        self.assertEqual({p["verified_correction"] for p in passages},{"","4750","4507"})
        terms=data["errata"]
        self.assertEqual(terms["scope"],["RFC5246","RFC5487"])
        rows=terms["items"]
        self.assertEqual({r["doc-id"] for r in rows},{"RFC5246"})
        self.assertEqual(len(rows),22)
        self.assertTrue(all(r["effect"] and len(r["content_sha256"])==64 for r in rows))
        self.assertEqual({r["errata_id"] for r in rows if r["errata_status_code"]=="Verified"},set(tls.VERIFIED))
        self.assertTrue(all("whole" in r["effect"] for r in rows if r["errata_id"]=="4750"))
        html=tls.html(data,current_report.table)
        self.assertEqual(html.count("<tr>"),10)
        for ref in ("eid4750","eid4507","rfc5246.html#section-7.2.2","rfc5487.html#section-2"):
            self.assertIn(ref,html)
        with self.assertRaisesRegex(ValueError,"changed TLS original"):
            tls.verify_text("RFC5246",b"truncated")
        with self.assertRaisesRegex(ValueError,"changed errata"):
            tls.errata_review.check([{"doc-id":"RFC7250"}],terms)
        altered=deepcopy(self.projection)
        altered["dtls"]["references"]["passages"].pop()
        self.assertNotEqual(methods.old.digest(altered),inv.PIN)

    def test_dtls_each_attempt_resolves_exactly_once(self):
        attempts=list(view.dtls_view.export(self.projection))
        self.assertEqual(len(attempts),956)
        self.assertEqual(len({a["trace_sha256"] for a in attempts}),956)
        self.assertEqual(len({a["pointer"] for a in attempts}),956)
        covered=set()
        for a in attempts:
            source=self.source
            for k in a["source"].split("/")[1:]:
                source=source[int(k)] if type(source) is list else source[k]
            start=a["first_index"]
            end=start+a["packets"]
            packets=source[start:end]
            self.assertEqual(a["trace_sha256"],methods.old.digest(packets))
            self.assertEqual(a["offered_suite_count"],63 if a["client"]=="libcoap" else 2)
            for i,key in ((1,"hello_verify_version"),(3,"server_hello_version")):
                self.assertEqual(a[key],packets[i]["hex"][50:54])
                self.assertEqual(a[key],"fefd")
            self.assertEqual(a["span_ns"],packets[-1]["time_ns"]-packets[0]["time_ns"])
            covered.update((a["source"],j) for j in range(start,end))
            self.assertFalse({"hex","forwarded_hex","cookie","random","session_id","source_port"}&set(a))
        self.assertEqual(len(covered),10152)

    def test_dtls_altered_records_and_copied_attempts(self):
        profiles=self.projection["manifest"]["cases"]
        def change(pkt,pos):
            wire=bytearray.fromhex(pkt["hex"])
            wire[pos]^=1
            pkt["forwarded_hex"]=pkt["hex"]=wire.hex()
        def shift(e):
            first=e["traces"][0]
            second=e["traces"][1]
            delta=second[0]["time_ns"]-first[0]["time_ns"]
            for a,b in zip(first,second,strict=True):
                b["time_ns"]=a["time_ns"]+delta
        changes=[
            (10,lambda e:change(e["trace"][4],2)),
            (10,lambda e:change(e["trace"][4],12)),
            (10,lambda e:change(e["trace"][4],18)),
            (10,lambda e:change(e["trace"][4],21)),
            (10,lambda e:change(e["trace"][0],28)),
            (10,lambda e:change(e["trace"][1],-1)),
            (10,lambda e:change(e["trace"][3],61)),
            (10,lambda e:change(e["trace"][7],9)),
            (10,lambda e:change(e["trace"][8],4)),
            (10,lambda e:change(e["trace"][38],-1)),
            (10,lambda e:e["trace"][7].update(time_ns=e["trace"][6]["time_ns"])),
            (12,lambda e:e["wrong_key_result"].update(exit_code=True)),
            (12,lambda e:e["wrong_key_result"].update(host_total_ns=1_500_000_000,host_total_us=1_500_000)),
            (12,lambda e:e["server_endpoint"].__setitem__(1,True)),
            (13,lambda e:e["trace"].pop(600)),
            (17,lambda e:e["trace"][1250].update(action="drop")),
            (18,lambda e:e.update(client_alert_records=140)),
            (18,lambda e:e["trace"][25].update(relay=e["trace"][26]["relay"])),
            (54,lambda e:e["traces"].pop()),
            (54,lambda e:e.update(ipv6_only=1)),
            (54,lambda e:e["traces"][2][10].update(direction="response")),
            (55,lambda e:e["server"].update(stack="webrtc-dtls 0.12.0")),
            (56,lambda e:e["traces"][1][0]["source"].__setitem__(3,False)),
            (57,lambda e:e["traces"][0][2].update(forwarded_hex="")),
            (58,shift)]
        for j,(i,modify) in enumerate(changes):
            p=profiles[i]
            raw=deepcopy(self.originals[p["id"]])
            modify(raw)
            with self.subTest(i=i,j=j),self.assertRaises(ValueError):
                inv.dtls.campaign(p,raw,set())
        seen=set()
        inv.dtls.campaign(profiles[10],self.originals[profiles[10]["id"]],seen)
        with self.assertRaisesRegex(ValueError,"repeated hello"):
            inv.dtls.campaign(profiles[10],self.originals[profiles[10]["id"]],seen)

    def test_dtls_independent_review_cases(self):
        p=self.projection["manifest"]["cases"][54]
        def short(traces):
            for i in (7,9):
                row=traces[2][i]
                wire=bytes.fromhex(row["hex"])
                row["hex"]=row["forwarded_hex"]=(wire[:11]+bytes([0,20])+wire[13:33]).hex()
        def copied(traces):
            row=traces[4][6]
            row["hex"]=row["forwarded_hex"]=traces[0][6]["hex"]
        def size(traces,client):
            row=traces[0][4 if client else 3]
            wire=bytearray.fromhex(row["hex"])
            at=0 if client else 13+int.from_bytes(wire[11:13],"big")
            wire[at+25]^=1
            row["hex"]=row["forwarded_hex"]=wire.hex()
        def late(traces,at=4):
            for row in traces[4][at:]:
                row["time_ns"]+=12_000_000_000
        for mutate,reason in ((short,"insufficient response"),(copied,"copied opaque"),
                              (lambda t:size(t,True),"vector"),(lambda t:size(t,False),"vector"),
                              (late,"outer runner budget")):
            raw=deepcopy(self.originals[p["id"]])
            mutate(raw["traces"])
            with self.subTest(reason=reason),self.assertRaisesRegex(ValueError,reason):
                inv.dtls.campaign(p,raw,set())
        raw=deepcopy(self.originals[p["id"]])
        late(raw["traces"],8)
        inv.dtls.campaign(p,raw,set())

    def test_opaque_dtls_data_never_receives_credit(self):
        p=self.projection["manifest"]["cases"][10]
        raw=deepcopy(self.originals[p["id"]])
        pkt=raw["trace"][6]
        pkt["hex"]=pkt["forwarded_hex"]=pkt["hex"][:-2]+f'{int(pkt["hex"][-2:],16)^1:02x}'
        # A structural decoder cannot verify an encrypted application record.
        # The archive and per-attempt seals must still detect the change.
        changed=inv.dtls.campaign(p,raw,set())
        r=self.projection["dtls"]["workflows"][0]
        self.assertNotEqual(changed["attempts"][0]["digest"],r["attempts"][0]["digest"])
        self.assertNotEqual(methods.old.digest(raw),self.projection["rows"][10]["sha256"])
        data=deepcopy(self.projection)
        data["dtls"]["workflows"][0].update(changed)
        self.assertEqual(next(view.dtls_view.trials(data,current_ledger.entry))["verdict"],"PARTIAL")
        self.assertNotEqual(methods.old.digest(data),inv.PIN)

    def test_cap_history(self):
        data=self.projection
        cases=list(view.cap_view.trials(data,current_ledger.entry))
        self.assertEqual(Counter(r["verdict"] for r in cases),{"PASS":16})
        self.assertEqual(sum("Client timed out" in r["actual"] for r in cases),4)
        self.assertIn("removing the cap",view.cap_view.render(data,current_report.table))
        events=list(view.cap_view.export(data))
        self.assertEqual((len(events),sum(e["wire_bytes"] for e in events)),(58,26486))
        self.assertEqual(len({e["source"] for e in events}),len(events))
        self.assertEqual(len({e["pointer"] for e in events}),len(events))
        drops=[e for e in events if e["action"]=="drop"]
        self.assertEqual([e["reply_etag"] for e in drops],["02","03"]*4+["04"])
        self.assertTrue(all(e["wire_bytes"]==1048 and e["forwarded_hex"]=="" for e in drops))
        self.assertEqual(sum(e["forwarded_hex"]==e["packet_hex"] for e in events),49)
        self.assertEqual([c["proof"]["requests"] for t in data["cap"] for c in t["cases"]
                          if c["mode"]=="refusal"],[2,2,2,3])

    def test_cap_evidence_challenges(self):
        name="ipv6-relay-cap-256:coaptic->libcoap"
        profile=next(p for p in self.projection["manifest"]["cases"] if p["id"]==name)
        original=self.originals[name]
        seen=set()
        inv.cap.campaign(profile,original,seen)
        with self.assertRaisesRegex(ValueError,"repeated cap timing"):
            inv.cap.campaign(profile,original,seen)
        def change(packet,index):
            raw=bytearray.fromhex(packet["hex"])
            raw[index]^=1
            packet["hex"]=packet["forwarded_hex"]=raw.hex()
        def early(run):
            trace=run["trace"]
            trace[2]["time_ns"]=trace[0]["time_ns"]+1_000_000_000
            run["proof"]["first_retry_interval_ns"]=1_000_000_000
        changes=[
            ("baseline",lambda r:change(r["trace"][3],13)),
            ("baseline",lambda r:change(r["trace"][1],-1)),
            ("baseline",lambda r:r["result"].update(payload_hex="")),
            ("control",lambda r:r["trace"][1].update(action="drop")),
            ("control",lambda r:r["endpoints"]["front"].__setitem__(3,False)),
            ("control",lambda r:r["trace"][0].update(forwarded_hex="")),
            ("control",lambda r:r["trace"][0].update(hex="00",forwarded_hex="00")),
            ("refusal",lambda r:change(r["trace"][2],2)),
            ("refusal",lambda r:r["result"].update(host_total_ns=1000,host_total_us=1)),
            ("refusal",lambda r:r["trace"][1].update(action="forward")),
            ("refusal",lambda r:r["trace"].pop()),
            ("refusal",lambda r:r["proof"].update(delivered_bytes=False)),
            ("refusal",early),
            ("recovery",lambda r:r.update(result=deepcopy(original["schedules"]["baseline"]["result"]))),
            ("recovery",lambda r:r.update(deadline_ms=6500.0)),
            ("recovery",lambda r:r["trace"][3].update(source=r["trace"][3]["relay"])),
            ("recovery",lambda r:r.update(deepcopy(original["schedules"]["baseline"])))]
        for j,(mode,modify) in enumerate(changes):
            case=deepcopy(original)
            modify(case["schedules"][mode])
            with self.subTest(j=j,mode=mode),self.assertRaises(ValueError):
                inv.cap.campaign(profile,case,set())

    def test_separate_history(self):
        from process_view import separate
        from current_explorer import library_revisions
        p=self.projection
        trials=list(separate.trials(p,current_ledger.entry))
        events=list(separate.export(p))
        self.assertEqual(Counter((r["role"],r["verdict"]) for r in trials),
                         {("pair","PARTIAL"):12,("fixture","PASS"):6,("fixture","PARTIAL"):4})
        self.assertEqual(len({r["source"] for r in events}),100)
        self.assertEqual(sum(r["action"]=="drop" for r in events),12)
        self.assertEqual(sum("Repeated GET" in r["actual"] for r in trials),2)
        self.assertEqual(sum("Content-Format absent" in r["actual"] for r in trials),2)
        self.assertEqual(sum("timed out" in r["actual"] for r in trials),2)
        for t in trials:
            if t["role"]=="fixture":
                self.assertEqual(t["fixture_peer"],"coap-rs")
                self.assertEqual(current_ledger.direction(t),"coaptic → coap-rs fixture")
                self.assertIn(methods.RUST_CRATE,library_revisions(t))
            if t["verdict"]=="PASS":
                self.assertTrue(t["profile"].startswith("IPv6"))
            self.assertNotEqual(t["server"],"coap-rs")
        self.assertIn("standalone coap-rs",separate.render(p,current_report.table))
        self.assertIn("100 relay events", "\n".join(view.markdown(p)))
        summaries=[r for r in p["rows"] if r["name"].startswith("separate:")]
        self.assertEqual(len(summaries),4)
        self.assertTrue(all(r["summary"]["ack_mid"]==33 and not r["linked"] and
                            r["review"]==inv.SUMMARY for r in summaries))

    def test_every_process_link_names_one_actual_trial(self):
        rows=list(view.inventory(self.projection))
        keys=("linked_trial","second_trial","third_trial","fourth_trial","fifth_trial","sixth_trial")
        linked=[r[k] for r in rows for k in keys if r[k]]
        self.assertEqual(len(linked),325)
        self.assertEqual([r["entry"] for r in rows if r["third_trial"]],
                         [79,80,81,108,115,156,157,158,159,160,177,178,179,180,181,
                          260,261,262,289,296,337,338,339,340,341,358,359,360,361,362])
        self.assertEqual([r["entry"] for r in rows if r["fourth_trial"]],[108,180,181,289,361,362])
        for key in ("fifth_trial","sixth_trial"):
            self.assertEqual([r["entry"] for r in rows if r[key]],[108,289])
        sep=list(view.separate.trials(self.projection,current_ledger.entry))
        self.assertEqual({t["pointer"] for t in sep},{p for p in linked if p.startswith("#/process/separate/")})
        trials=[dict(pointer=k) for k in linked]
        view.check_links(self.projection,trials)
        for bad in (trials[:-1],trials+[trials[0]]):
            with self.assertRaisesRegex(ValueError,"trial pointer"):
                view.check_links(self.projection,bad)

    def test_separate_altered_sequences(self):
        sep=inv.separate
        raw=self.originals["separate-loss:coap-rs->coaptic"]
        seen=set()
        sep.ipv4(raw,"coap-rs","loss",seen)
        shifted=deepcopy(raw)
        for q in shifted["trace"]:
            q["time_ns"]+=1_000_000
        with self.assertRaisesRegex(ValueError,"repeated separate clock"):
            sep.ipv4(shifted,"coap-rs","loss",seen)
        for change in ("get","empty","mid","action","late","drop","route","retry","early","reported","stamp"):
            d=deepcopy(raw)
            t=d["trace"]
            def change_wire(i,j):
                raw=bytearray.fromhex(t[i]["hex"])
                raw[j]^=1
                t[i]["hex"]=t[i]["forwarded_hex"]=raw.hex()
            if change=="get":
                change_wire(3,-1)
            elif change=="empty":
                change_wire(1,1)
            elif change=="mid":
                change_wire(-1,2)
            elif change=="action":
                t[2]["action"]="forward"
            elif change=="late":
                t[-2]["time_ns"]=t[2]["time_ns"]+46_000_000_000
                t[-1]["time_ns"]=t[-2]["time_ns"]+1
            elif change=="drop":
                t.pop(2)
            elif change=="route":
                t[-2]["source"][1]+=1
            elif change=="retry":
                change_wire(-2,5)
            elif change=="early":
                t[-1],t[-2]=t[-2],t[-1]
            elif change=="reported":
                d["request_retries"]=True
            elif change=="stamp":
                t[1]["time_ns"]=t[0]["time_ns"]
            with self.subTest(change=change),self.assertRaises(ValueError):
                sep.ipv4(d,"coap-rs","loss",set())

    def test_separate_ipv6_custody_and_receipts(self):
        sep=inv.separate
        for change in ("mapped","aliased","time","id","token","deadline","timeout","receipt","absent",
                       "family","drop","reorder","probe","copied"):
            e=deepcopy(self.originals[sep.IPV6])
            runs=e["schedules"]
            loss=runs["loss"]
            proof=loss["proof"]
            wire=proof["trace"]
            negative=runs["permanent"]["result"]
            if change=="mapped":
                wire[0]["destination"][0]="::ffff:127.0.0.1"
            elif change=="aliased":
                proof["ownership"]["front"]=proof["ownership"]["server"]
            elif change=="time":
                loss["result"].update(elapsed_ns=1,elapsed_us=.001)
            elif change in ("id","token"):
                for q in wire[2:4]:
                    data=bytearray.fromhex(q["hex"])
                    if change=="id":
                        data[2:4]=bytes.fromhex(wire[0]["hex"])[2:4]
                    else:
                        data[4]^=1
                    q["hex"]=q["forwarded_hex"]=data.hex()
            elif change=="deadline":
                runs["permanent"]["deadline_ms"]=500
            elif change=="timeout":
                negative.update(host_total_ns=1,host_total_us=.001)
            elif change=="receipt":
                negative["payload_hex"]=""
            elif change=="absent":
                runs.pop("fresh")
            elif change=="family":
                proof["endpoints"]["v6only"][1]=True
            elif change=="drop":
                proof["drops"]=False
            elif change=="reorder":
                for q in runs["fresh"]["proof"]["trace"]:
                    q["time_ns"]-=9_000_000_000
            elif change=="probe":
                e["probe"]["response_hex"]+="00"
            else:
                runs["fresh"]=loss
            with self.subTest(change=change),self.assertRaises(ValueError):
                sep.ipv6(e,set())

    def test_probes_are_distinct_from_named_clients(self):
        data=self.projection
        trials=list(view.field_view.trials(data,current_ledger.entry))
        probes=[r for r in trials if r["campaign"]==view.field_view.GROUP]
        self.assertEqual(len(probes),10)
        self.assertEqual(Counter(r["server"] for r in probes),{"libcoap":2,"coaptic":6,"coap-rs":2})
        self.assertTrue(all(not r["client"] and r["verdict"]=="DIAGNOSTIC" for r in probes))
        self.assertEqual(sum("Content-Format 42" in r["actual"] for r in probes),2)
        self.assertEqual(Counter(data["manifest"]["cases"][r["schedule"]]["security"]
                                 for r in data["rows"] if r["review"]==inv.OPEN),
                         {})
        startup=[r for r in data["rows"] if r["review"]==inv.fields.READY]
        self.assertEqual(len(startup),20)
        self.assertTrue(all(r["timing"] and not r["linked"] for r in startup))
        items=list(view.inventory(data))
        self.assertEqual(sum("IPv6 GET probe" in r["sender_note"] for r in items),30)
        self.assertEqual(sum("both POST" in r["sender_note"] for r in items),4)
        self.assertEqual(sum("Coaptic writer" in r["sender_note"] for r in items),20)

    def test_receipt_chronology(self):
        trials=[r for r in view.field_view.trials(self.projection,current_ledger.entry)
                if r["campaign"]==view.field_view.PROTECTED]
        self.assertEqual(len(trials),8)
        self.assertEqual(Counter(r["profile"] for r in trials),{"IPv4 OSCORE · Block1":6,"IPv4 OSCORE · Q-Block1":2})
        for t in trials:
            self.assertEqual(t["verdict"],"PARTIAL")
            timing="after" if "Q-Block1" in t["profile"] else "before"
            self.assertIn("2:3 "+timing+" the wrong-key POST",t["actual"])
            self.assertIn("before and after the wrong-key POST",t["expected"])
        self.assertIn("### Scope of retained fields",view.field_view.markdown())

    def test_summary_evidence_counterexamples(self):
        cases=self.projection["manifest"]["cases"]
        changes=[(0,("server","transport"),"dtls"),(0,("server","port"),True),
                 (5,("server","stack"),"coaptic UDP"),(34,("ipv6_socket_probe","sender"),["::1",1,0,0]),
                 (34,("ipv6_socket_probe","request_hex"),"410176608db464617461"),
                 (37,("ipv6_socket_probe","response_hex"),"614576608dc12a213bff636f72652d746573742d7061796c6f6164"),
                 (101,("body_limit",),4096.0),(104,("missing",),True),(111,("links",),"</test>"),
                 (129,("bodies",),"0,2,1"),(132,("transport",),"oscore"),(138,("steps",0,1),68),
                 (148,("post_datagrams",),1),(163,("blocks",),17),(168,("posts",),True),
                 (106,("wrong_key","exit_code"),True),(173,("sha256","2000"),"x"*64),
                 (174,("readback","payload_hex"),"31"),(175,("wrong_key","message"),"other")]
        for i,keys,v in changes:
            profile=cases[i]
            e=deepcopy(self.originals[profile["id"]])
            parent=e
            for k in keys[:-1]:
                parent=parent[k]
            parent[keys[-1]]=v
            with self.subTest(i=i,keys=keys),self.assertRaises(ValueError):
                inv.fields.assess(profile,e)

    def test_roles(self):
        data = self.projection["reliability"]
        rows = list(relay.trials(data,current_ledger.entry))
        self.assertEqual(len(rows),40)
        self.assertEqual(len({r["pointer"] for r in rows}),40)
        self.assertEqual(Counter((r["role"],r["verdict"]) for r in rows),
                         {("client","PASS"):10,("pair","PASS"):20,("pair","PARTIAL"):10})
        for r in rows:
            if r["case"]=="blackhole":
                self.assertEqual(r["server"],"")
                self.assertEqual(r["profile"],"IPv4 UDP · GET")
                self.assertEqual(bool(r["coaptic_core"]),r["client"]=="coaptic")
                self.assertNotIn("single POST effect",r["actual"])
            if r["case"]=="restart":
                self.assertEqual(r["verdict"],"PARTIAL")
                self.assertEqual(r["stimulus"],"")
        self.assertEqual(sum(r["stimulus"]=="injected" for r in rows),20)
        self.assertTrue(all(not r["stimulus"] for r in rows if r["case"]=="duplicate-request"))
        self.assertEqual(len(list(relay.export(data))),80)
        self.assertIn("Execution count unknown",relay.render(data,current_report.table))
        self.assertEqual(sum(r["mode"]=="duplicate-request" and r["received"]==68
                             and r["operation"]=="PUT" for r in data),1)

    def test_timeout_shape_and_duration(self):
        for change in (dict(exit_code=True),dict(code=69),dict(payload_hex=""),dict(message="optional timeout"),
                       dict(host_total_ns=99_000_000_000,host_total_us=99_000_000),
                       dict(host_total_ns=2,host_total_us=.002),dict(host_total_us=10)):
            r = deepcopy(self.originals["reliability:coaptic->blackhole"])
            r["result"].update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                relay.audit(r,"coaptic","coaptic","blackhole")

    def test_relay_changes(self):
        for change in ("before","mid","route","repeat","drop","readback","code","timestamp","label"):
            r = deepcopy(self.originals["reliability:coaptic->drop-reply"])
            t = r["trace"]
            if change=="before":
                r["result"].update(host_total_ns=2,host_total_us=.002,elapsed_ns=1,elapsed_us=.001)
            elif change=="mid":
                raw = bytearray.fromhex(t[3]["hex"])
                raw[2] ^= 1
                t[3]["forwarded_hex"] = t[3]["hex"] = raw.hex()
            elif change=="route":
                t[1]["destination"] = t[0]["relay"]
            elif change=="repeat":
                t[2]["hex"] = t[2]["forwarded_hex"] = t[2]["hex"][:-2]+"73"
            elif change=="drop":
                t[1]["action"]="forward"
            elif change=="readback":
                r["readback"]["payload_hex"]="32"
            elif change=="code":
                r["result"]["code"]=65
            elif change=="timestamp":
                t[1]["time_ns"]=t[0]["time_ns"]
            else:
                r["effect_oracle"]="idempotent PUT state"
            with self.subTest(change=change), self.assertRaises(ValueError):
                relay.audit(r,"coaptic","coaptic","drop-reply")

    def test_reply_metadata(self):
        for peer,change in (("coaptic",dict(clock=None)),("coaptic",dict(echo_retries=55)),
                            ("coap-rs",dict(echo_retries=0)),("libcoap",dict(echo_retries=None)),
                            ("libcoap",dict(clock=dict(name="QueryPerformanceCounter",resolution_ns=None)))):
            for side in ("readback","result"):
                item=deepcopy(self.originals[f"reliability:{peer}->drop-reply"])
                item[side].update(change)
                with self.subTest(peer=peer,side=side,change=change),self.assertRaises(ValueError):
                    relay.audit(item,peer,"coaptic","drop-reply")

    def test_recovery_identity(self):
        index=alt.history
        spec=index.read(index.ROOT/index.SPEC,index.PIN)
        meta=spec["receipts"][index.OPTIONS]
        doc=index.read(index.ROOT/meta["path"],meta["sha256"])
        self.assertEqual(len(doc["cases"]),11)
        for i,r in enumerate(doc["cases"]):
            key="recovery" if i==1 else "coaptic"
            digest=doc["fixtures"][key]["sha256"]
            chosen,label=alt.used_images(doc,r)
            self.assertEqual(label,key)
            self.assertEqual(chosen["coaptic"],digest)
            for mutation in ("image","role","exit","duplicate"):
                sample=deepcopy(r)
                first=sample["processes"][0]
                if mutation=="image":
                    first["command"][0]=doc["fixtures"]["coaptic" if i==1 else "recovery"]["path"]
                elif mutation=="role":
                    first["role"]=sample["processes"][1]["role"]
                elif mutation=="exit":
                    first["exit_code"]=False
                else:
                    sample["processes"][1]=first
                with self.subTest(case=i,mutation=mutation),self.assertRaises(ValueError):
                    alt.used_images(doc,sample)

    def test_fixture_roles_and_losses(self):
        d=alt.collect()
        rows=list(alt.trials(d,current_ledger.entry))
        self.assertEqual(Counter(r["verdict"] for r in rows),{"PASS":18,"FAIL":15})
        self.assertEqual(sum(r["role"]=="fixture" and not r["server"] and not r["client"]
                             and r["fixture_peer"]=="libedhoc" for r in rows),11)
        self.assertEqual(sum(r["suite"]!=r["collector"] for r in rows),3)
        self.assertEqual(sum(r["suite"].startswith("da96572") for r in rows),5)
        self.assertEqual(len({(r["receipt"],r["case_index"]) for r in d["rows"]}),33)
        self.assertIn("cancelled run",alt.summary(d))
        self.assertFalse(any("aiocoap" in (r["client"],r["server"]) for r in rows))
