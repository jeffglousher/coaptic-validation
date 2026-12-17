"""Preserve direct pair failures and the distinct role and timing boundaries of first PUT."""
from collections import Counter
from copy import deepcopy
import unittest
from unittest.mock import patch

import current_ledger as ledger
import current_report as report
import sequential_view as view


class Sequential(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data=view.collect(report.BASE,report.PIN)
        cls.language=report.language.current()

    def test_ordinals_images_and_trials(self):
        data=self.data
        view.check(data,report.BASE,report.PIN,self.language)
        trials=list(view.trials(data,ledger.entry))
        self.assertEqual(len(trials),39)
        self.assertEqual(len({t["pointer"] for t in trials}),39)
        self.assertEqual(Counter(t["verdict"] for t in trials),{"PARTIAL":36,"FAIL":2,"BLOCKED":1})
        self.assertEqual(len({r["packet_sha256"] for r in view.packets(data)}),216)
        history=report.historical()["rows"]
        for key in ("first","direct"):
            for index,row in enumerate(data[key]):
                name,path=row["evidence"].split("#/rows/")
                raw=view.json.loads((report.BASE/name).read_bytes())["rows"][int(path)]
                self.assertEqual(view.digest(raw),row["source_sha256"])
                self.assertEqual(row["events"],raw["events" if key=="first" else "packets"])
                event=trials[index+(32 if key=="direct" else 0)]
                self.assertEqual(event["pointer"],f"#/sequential/{key}/{index}")
                self.assertIn(row["source_sha256"],event["evidence"])
                if key=="direct":
                    for case,ref in row["related"].items():
                        parent=history[int(ref.rsplit("/",1)[1])]
                        self.assertEqual([parent["actor"],parent["server"]],row["release_pair"])
                        self.assertEqual((parent["case"],parent["status"]),(case,"NOT TESTED"))
                        self.assertIn(ref,event["related_tests"])
                    self.assertEqual(bool(event["coaptic_core"]),"coaptic" in row["release_pair"])
                else:
                    self.assertEqual((event["role"],event["subject"],event["fixture_peer"]),
                                     ("fixture","coaptic","libedhoc"))
                    self.assertIn(data["inputs"]["images"][row["core"]],event["identities"])
                    self.assertEqual((row["status"],event["verdict"]),("PASS","PARTIAL"))

    def test_direct_profile_limits(self):
        rows=list(view.direct_rows(self.data))
        self.assertEqual(len(rows),7)
        self.assertEqual([r["formats"] for r in rows if r["verdict"]=="FAIL"],
                         ["65 / missing / 65 / ACK","missing / 64 / missing / 64"])
        self.assertEqual([r["index"] for r in rows if r["verdict"]=="BLOCKED"],[3])
        self.assertEqual(self.data["direct"][3]["events"],[])
        self.assertTrue(all("coap-rs 0.29.0 + edhoc" in [r["initiator"],r["responder"]] for r in rows))
        self.assertNotIn("PASS",[r["verdict"] for r in rows])

    def test_observer_boundaries(self):
        for output in (view.render(self.data,lambda *args:"")," ".join(view.markdown(self.data))):
            for note in (view.PUT_SETUP,view.DIRECT_SETUP,view.CLOCKS,view.OBSERVERS):
                self.assertIn(note,output)
        attempts=list(view.direct_rows(self.data))
        packets=list(view.packets(self.data))
        for r in packets:
            first="/first/" in r["trial"]
            self.assertEqual(r["origin"],"before child launch" if first else "relay ready")
            if not first:
                self.assertLessEqual(r["at_ns"],attempts[int(r["trial"].rsplit("/",1)[1])]["relay_elapsed_ns"])
        self.assertEqual(attempts[2]["relay_elapsed_ns"],113909300)
        self.assertEqual(attempts[2]["trial_elapsed_ns"],3305912200)
        self.assertEqual(attempts[3]["recorded_boundary"],"deadline")
        self.assertIsNone(attempts[3]["relay_elapsed_ns"])
        self.assertIn("cannot establish",attempts[3]["observer"])
        self.assertEqual([r["index"] for r in attempts if r["completion_before_stop"]],[4,5])
        self.assertIn("wildcard",attempts[6]["observer"])
        for event in list(view.trials(self.data,ledger.entry))[32:]:
            self.assertIn(view.OBSERVERS,event["limits"])
            self.assertIn("only triggers setup",event["applicability"])
            self.assertNotIn("Fresh processes",event["applicability"])

    def test_paired_boundaries(self):
        original=self.data["first"]
        samples=list(view.samples(self.data))
        self.assertEqual(len(samples),32)
        self.assertEqual(len(self.data["controls"]),16)
        for i,s in enumerate(samples):
            a,b=original[i],original[s["matched_index"]]
            self.assertEqual((a["core"],a["role"],a["round"]),(b["core"],b["role"],b["round"]))
            self.assertIsNot(a["repeat"],b["repeat"])
            self.assertEqual(samples[s["matched_index"]]["matched_index"],i)
            events=a["events"]
            self.assertEqual(s["verified_ns"],a["verified_at_ns"]-events[0]["at"])
            self.assertEqual(s["put_ns"],events[5]["at"]-events[4]["at"])
            self.assertEqual(s["setup_ns"],events[3]["at"]-events[0]["at"])
            self.assertGreater(s["verified_ns"],s["setup_ns"]+s["setup_to_put_ns"]+s["put_ns"])
        self.assertEqual(len(list(view.time_cells(self.data))),4)
        self.assertIn("No speed ranking",view.TIME)
        self.assertIn("same-role",view.CAPTION)

    def test_rejects_detached_history_or_modified_result(self):
        for key,index,change in [
            ("first",0,dict(events=self.data["first"][1]["events"])),
            ("first",5,dict(setup=0)),("first",15,dict(repeat=1)),
            ("direct",3,dict(status="PASS")),("direct",6,dict(related={})),
            ("controls",2,dict(repeat=3)),("controls",3,dict(put_delta_ns=0))]:
            modified=deepcopy(self.data)
            modified[key][index].update(change)
            with self.subTest(key=key,index=index),patch.object(view,"collect",return_value=self.data):
                with self.assertRaises(ValueError):
                    view.check(modified,report.BASE,report.PIN,self.language)
        with self.assertRaises(ValueError):
            view.paired(self.data["first"][:-1])
        with self.assertRaises(ValueError):
            view.packet_rows(view.first.FILE,"0"*64,report.BASE)
        detached={"first_put":{},"direct":{}}
        with patch.object(view.edhoc_archive,"sealed",return_value=detached):
            with self.assertRaises(ValueError):
                view.collect(report.BASE,report.PIN)
