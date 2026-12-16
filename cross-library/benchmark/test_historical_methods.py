"""Recompute application results without promoting historical claim strength."""
from collections import Counter
from copy import deepcopy
import json
from pathlib import Path
import unittest

import current_ledger
import current_report
import method_view as view
from method_view import ev


class TestHistory(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records = json.loads((Path(__file__).parent/"evidence/windows-20261211/results.json").read_bytes())
        cls.rows = ev.archive()

    def test_model(self):
        self.assertEqual(ev.transition(None,"PUT",b"x"*64),(65,b"",b"x"*64))
        self.assertEqual(ev.transition(None,"PUT",b"x"*65),(141,None,None))
        self.assertEqual(ev.transition(b"ab","PATCH",b"+c"),(68,b"",b"abc"))
        self.assertEqual(ev.transition(b"abc","PATCH",b"+c"),(68,b"",b"abcc"))
        self.assertEqual(ev.transition(b"final","IPATCH",b"=final"),(68,b"",b"final"))
        self.assertEqual(ev.transition(b"abc","IPATCH",b"+c"),(128,None,b"abc"))
        self.assertEqual(ev.transition(b"abc","FETCH",b"value"),(69,b"abc",b"abc"))
        self.assertEqual(ev.transition(b"abc","POST",b"X"*62),(141,None,b"abc"))

    def test_replay_and_provenance(self):
        rows = self.rows
        self.assertEqual(ev.old.digest(rows),ev.CASES_PIN)
        steps = [s for r in rows for s in r["steps"]]
        self.assertEqual(len(steps),1160)
        self.assertEqual(len({s["receipt"] for s in steps}),1160)
        self.assertEqual(len({r["trace"] for r in rows if not r["steps"]}),8)
        self.assertEqual(len({r["core"] for r in rows}),2)
        self.assertEqual(len({r["executables"]["coaptic"] for r in rows}),2)
        self.assertEqual(sum(r["suite"]!=r["build"] for r in rows),28)
        for peer in ("libcoap","coap-rs"):
            self.assertEqual(len({r["executables"][peer] for r in rows if peer in r["executables"]}),1)
        self.assertEqual(Counter(r["facts"].get("opaque_traces") for r in rows),{None:16,0:30,30:10})
        self.assertEqual(sum(bool(r["facts"].get("refusal")) for r in rows),20)
        self.assertEqual(sum(bool(r["facts"].get("probe")) for r in rows),10)
        self.assertEqual(sum(r["case_index"]!=r["coverage_index"] for r in rows),56)

    def test_no_circular_or_missing_evidence(self):
        original = self.records[ev.ARCHIVES[0]]["capture"]["cases"][19]["evidence"]["steps"]
        for scenario in ("missing","extra","copy","reorder","agree-on-error","alter-input","bad-readback","zero"):
            steps = deepcopy(original)
            if scenario=="missing":
                steps.pop()
            elif scenario=="extra":
                steps.append(steps[0])
            elif scenario=="copy":
                steps[9]["response"] = steps[7]["response"]
            elif scenario=="reorder":
                steps[7],steps[8] = steps[8],steps[7]
            elif scenario=="agree-on-error":
                steps[16]["expected_code"] = steps[16]["response"]["code"] = 69
            elif scenario=="alter-input":
                steps[9]["request_hex"] = "2b62"
            elif scenario=="bad-readback":
                steps[10]["response"]["payload_hex"] = steps[10]["expected_payload_hex"] = "616263"
            else:
                steps[0]["response"]["exit_code"] = False
            with self.subTest(scenario=scenario), self.assertRaises(ValueError):
                ev.replay(steps,set(),"coaptic")

    def test_no_missing_controls(self):
        for change in ("opaque","forwarded","probe","error","summary","status","roster","duplicate"):
            src = self.records[ev.ARCHIVES[0]]["capture"]
            cases = list(src["cases"])
            coverage = dict(src["coverage"],cases=deepcopy(src["coverage"]["cases"]))
            for i in (19,24,29,34,91):
                cases[i] = deepcopy(cases[i])
            if change=="opaque":
                cases[34]["evidence"]["ipv6_dtls_traces"].pop()
            elif change=="forwarded":
                cases[34]["evidence"]["ipv6_dtls_traces"][0][0]["forwarded_hex"] = "ff"
            elif change=="probe":
                cases[29]["evidence"]["ipv6_socket_probe"]["response_hex"] = "61"
            elif change=="error":
                cases[24]["evidence"]["wrong_key_result"]["message"] = "input error"
            elif change=="summary":
                cases[91]["evidence"]["deleted"] = 1
            elif change=="status":
                cases[19]["passed"] = False
            elif change=="roster":
                coverage["cases"].pop(self.rows[0]["coverage_index"])
            else:
                cases[24] = cases[19]
            with self.subTest(change=change),self.assertRaises(ValueError):
                ev.project(ev.ARCHIVES[0],dict(capture=dict(src,cases=cases,coverage=coverage)),set())

    def test_grades_and_coordinates(self):
        data = dict(cases=self.rows,local=[])
        events = list(view.trials(data,{},current_ledger.entry))
        self.assertEqual(Counter(row["verdict"] for row in events),{"PASS":40,"PARTIAL":16})
        self.assertEqual(len({row["pointer"] for row in events}),56)
        self.assertTrue(all(r["role"]=="pair" and r["coaptic_core"] for r in events))
        self.assertTrue(all("repeated" in r["applicability"] for r in events if r["verdict"]=="PARTIAL"))
        exported = list(view.export(data))
        self.assertEqual(len({r["pointer"] for r in exported}),1160)
        self.assertEqual(len({r["source"] for r in exported}),1160)
        self.assertTrue(exported[0]["check_body"])
        self.assertFalse(exported[-1]["check_body"])
        self.assertEqual(exported[10]["actual_hex"],b"abcc".hex())
        self.assertTrue(all(r["actual_code"]==r["expected_code"] for r in exported))
        html=view.render(data,current_report.table)
        self.assertEqual(html.count("<summary>"),56)
        self.assertIn("PARTIAL",html)
        self.assertIn("1,160","\n".join(view.markdown(data)))
        with self.assertRaises(ValueError):
            view.render(dict(cases=self.rows[:-1]),current_report.table)

    def test_named_owner_scope(self):
        self.assertFalse(ev.LOCAL_PATTERN.search("dispatch"))
        self.assertTrue(ev.LOCAL_PATTERN.search("module::ipatch"))
        record = dict(owner="fetch_observe_refusal",name="query_observe",profile="core-all",status="passed",
                      listing="A",run="B",executable_label="C")
        row, = view.trials(dict(cases=[],local=[record]),dict(plan=dict(suite="s",core="c")),current_ledger.entry)
        self.assertEqual(row["role"],"local test")
        self.assertIn("owner only",row["applicability"])

    def test_full_contract_index(self):
        import host_contracts as hc
        cases=hc.catalog()
        names=hc.names(cases)
        self.assertEqual(len(cases),52)
        self.assertEqual(sum(len(req["tests"]) for req in cases),289)
        self.assertEqual(len(names),288)
        self.assertEqual([n for n,links in names.items() if len(links)>1],
                         ["nonzero_initial_observe_registers_whole_resource_direct_and_deferred"])
        other=[name for name,items in names.items() if any(c["rfc"] in (8132,8516) for c in items)
               and not ev.LOCAL_PATTERN.search(name)]
        self.assertEqual(len(other),6)
        other.remove("q_upload_first_preencoded_non_counts_once_in_ten_block_set")
        self.assertTrue(ev.LOCAL_PATTERN.search("q_fetch_etag_upload"))
        self.assertEqual(len(other),5)
        source=dict(name=other[0],owner="coaptic",profile="core-all",status="passed",
                    listing="A",run="B",executable_label="C")
        data=dict(requirements=cases,local=[])
        used=dict(local=[source])
        linked=hc.lookup(data,used,dict(local=[]))
        self.assertEqual(linked[other[0],"core-all"][1],"#/methods/local/0")
        with self.assertRaises(ValueError):
            hc.lookup(dict(data,local=[source]),used,dict(local=[]))
        with self.assertRaises(ValueError):
            hc.lookup(dict(data,local=[dict(source,owner="new")]),used,dict(local=[]))

    def test_selector_receipts(self):
        import selector_history as sel
        data=sel.collect()
        events=list(sel.trials(data,current_ledger.entry))
        self.assertEqual(len(events),8)
        self.assertEqual(len({row["trace"] for row in data["rows"]}),8)
        self.assertEqual(sum(len(r["steps"]) for r in data["rows"]),168)
        self.assertTrue(all(row["role"]=="server" and not row["client"] for row in events))
        self.assertTrue(all(bool(r["coaptic_core"])==(r["server"]=="coaptic") for r in events))
        self.assertEqual(sum("FETCH" in r["case"] for r in events),4)
        self.assertEqual(sum("4.00" in r["actual"] for r in events),4)
        self.assertEqual(sum("2.05" in r["actual"] for r in events),4)
        self.assertIn("Pacing remains PARTIAL",sel.render(data,current_report.table))

    def test_unconstrained_diagnostics_and_repeated_delete(self):
        steps=[s for r in self.rows for s in r["steps"]]
        self.assertEqual(sum(s["expected"] is not None for s in steps),880)
        self.assertEqual(sum(s["index"]==28 and s["method"]=="DELETE" and s["code"]==132 and
                             s["before"] is None for s in steps),40)
        content=view.render(dict(cases=self.rows),current_report.table)
        self.assertIn("280 error bodies were unconstrained",content)
        self.assertIn("prefers 2.02",content)
        self.assertIn("share the Rust MethodResource",content)
        self.assertEqual(len({s.split("</caption>")[0] for s in content.split("<caption>")[1:]}),41)
