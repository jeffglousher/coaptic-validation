"""Reject detached, reused, unbound or misattributed archival state evidence."""
from collections import Counter
from copy import deepcopy
import csv
from io import StringIO
import json
import unittest

import audit_release
import boundary_archive as ev
import boundary_view as view
import current_ledger as ledger
import current_report as report
import earlier_host


class ArchivedBoundaries(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.archive=audit_release.load_archive()
        cls.extra=ev.release_progress.pinned("protected-1",(report.BASE/ev.FILE).read_bytes())
        cls.data=ev.collect(cls.archive,cls.extra)
        cls.rows=cls.data["rows"]
        cls.steps=[s for r in cls.rows for s in r["steps"]]
        cls.packets=[p for s in cls.steps for p in s["packets"]]

    def test_complete_and_sanitized(self):
        self.assertEqual(Counter(r["kind"] for r in self.rows),{ev.STATE:10,ev.ORDINARY:8,ev.COUNTER:10})
        self.assertEqual(len(self.data["controls"]),6)
        self.assertEqual(len(self.steps),96)
        self.assertEqual(len({s["trace"] for s in self.steps}),96)
        self.assertEqual(len({s["receipt"] for s in self.steps}),95)
        self.assertEqual(len(self.packets),256)
        self.assertEqual(len({p["received_sha256"] for p in self.packets}),256)
        self.assertEqual(sum(p["received_sha256"]!=p["sent_sha256"] for p in self.packets),2)
        self.assertEqual(len({s["wire_sha256"] for s in self.steps} |
                             {w for c in self.data["controls"] for w in c["wire"]} |
                             set(self.data["previous"]["wire"])),130)
        text=json.dumps(self.data)
        for field in ("hex","payload_hex","forwarded_hex","time_ns","destination","relay","port"):
            self.assertNotIn('"'+field+'":',text)

    def test_client_timeout_is_not_wire_silence(self):
        pairs=Counter((r["steps"][2]["wire"],r["steps"][2]["client"]) for r in self.rows if r["kind"]==ev.STATE)
        self.assertEqual(pairs,{(ev.QUIET,"request timed out"):1,(ev.QUIET,"TimeoutError"):2,
                                (ev.WIRE,"request timed out"):3,(ev.WIRE,"4.00"):2,
                                (ev.WIRE,"NotAProtectedMessage"):2})
        self.assertEqual(sum(s["wire"]=="unprotected 4.01" for s in self.steps),10)

    def test_only_the_capability_probe_was_refused(self):
        probe,=[r for r in self.rows if r["token"]==64]
        a,b=probe["steps"]
        self.assertEqual(a["client"],"send failed")
        self.assertIn("no application POST",a["wire"])
        self.assertEqual([p["outer"] for p in a["packets"]],["0.02","2.04"])
        self.assertEqual([p["token_bytes"] for p in a["packets"]],[64,64])
        self.assertIn("counter 1",b["wire"])
        for peer,expected in [("coaptic","1112"),("libcoap","123445")]:
            rows=[r for r in self.rows if r["server"]==peer and r["kind"]==ev.COUNTER]
            self.assertEqual("".join(r["steps"][1]["wire"][-1] for r in rows),expected)
        for i,r in enumerate(self.rows[22:]):
            refs=view.markers(r)
            self.assertIn("7252-1958-1",refs)
            for marker in ("7252-1955-1","7252-1956-1"):
                self.assertEqual(marker in refs,i in (0,4))
        controls=[s for s in self.steps if s["step"]=="Changed tag"]
        self.assertEqual(len({s["receipt"] for s in controls}),1)
        self.assertEqual(len({s["trace"] for s in controls}),2)

    def test_refuse_reuse_even_with_changed_clock_or_port(self):
        row=self.extra["rows"]["coaptic->libcoap"]
        trace=row["plaintext"]
        for duplicate in ("wire","clock","interval"):
            copy=deepcopy(trace)
            if duplicate!="clock":
                for p in copy:
                    p["time_ns"]+=900000
                    p["relay"][1]+=1
            if duplicate!="wire":
                copy[0]["hex"]="00"
            seen=set()
            ev.unique(trace,seen)
            with self.assertRaisesRegex(ValueError,duplicate):
                ev.unique(copy,seen)
        for stamp in (True,trace[0]["time_ns"]):
            with self.assertRaisesRegex(ValueError,"chronology"):
                ev.unique([trace[0],dict(trace[1],time_ns=stamp)],set())

    def test_missing_sources_and_swapped_bindings(self):
        for key in ev.PINS:
            src=self.extra if key==ev.FILE else self.archive[key]
            wrong=dict(src,runner="0"*40)
            with self.assertRaisesRegex(ValueError,"changed archived source"):
                ev.sources(self.archive|{key:wrong},wrong if key==ev.FILE else self.extra)
        row=deepcopy(self.extra["rows"]["coaptic->libcoap"])
        ack=row["plaintext"][1]
        raw=bytearray.fromhex(ack["hex"])
        raw[2]^=1
        ack["hex"]=ack["forwarded_hex"]=raw.hex()
        with self.assertRaisesRegex(ValueError,"unbound"):
            ev.check_plain(row)

    def test_inherited_fields_are_bound_without_outer_file_hash(self):
        group=ev.EARLY
        cap=self.archive[group]["capture"]
        source=cap["executables"]
        for change in (dict(source="0"*40),dict(executables=source|{"coaptic":{"sha256":"0"*64}})):
            v=self.archive|{group:self.archive[group]|{"capture":cap|change}}
            with self.assertRaisesRegex(ValueError,"inherited build"):
                ev.sources(v,self.extra)
        for wrong_name in (False,True):
            rows=list(cap["cases"])
            i,j,_=[i for i,c in enumerate(rows) if c["name"].startswith("oscore-state:")]
            rows[i]=deepcopy(rows[i])
            if wrong_name:
                rows[i]["name"]=rows[j]["name"]
            else:
                rows[i]["evidence"]["traces"][0][0]["hex"]="00"
            v=self.archive|{group:self.archive[group]|{"capture":dict(cap,cases=rows)}}
            with self.assertRaisesRegex(ValueError,"native comparison"):
                ev.native_controls(v,set())

    def test_receipt_links_are_one_to_one(self):
        events=list(ledger.historical_rows(report.historical()))
        extras=list(view.trials(self.data,events,ledger.entry))
        linked=[e for e in events if view.ROOT in e["evidence"]]
        self.assertEqual((len(linked),len(extras)),(6,22))
        self.assertEqual(len({e["pointer"] for e in linked+extras}),28)
        self.assertEqual(sum(not e["coaptic_core"] for e in linked+extras),4)
        for e in linked+extras:
            revs=view.revisions(e)
            for role in ("client","server"):
                self.assertEqual(ev.C_SOURCE in revs[role],e[role]=="libcoap")
                self.assertEqual(ev.AIO in revs[role],e[role]=="aiocoap")
                self.assertTrue(all(revs[role]))
        original=[e for e in ledger.historical_rows(report.historical()) if e["evidence"].startswith(ev.FILE)]
        for bad in (original[:-1],original+[original[0]],original[:-1]+[dict(original[-1],server="go-coap")]):
            with self.assertRaises(ValueError):
                list(view.trials(self.data,deepcopy(bad),ledger.entry))

    def test_exports_match_record(self):
        ids={m:True for r in self.rows for m in view.markers(r)}
        csvs=view.exports(self.data,ledger.csv_text,ids)
        self.assertEqual([len(list(csv.DictReader(StringIO(t)))) for t in csvs.values()],[28,96,256])
        records=list(csv.DictReader(StringIO(csvs[view.FILES[0]])))
        for r in records:
            expected=self.data["file_sha256"] if r["linked_history"]=="True" else audit_release.ARCHIVE_SHA256
            self.assertEqual(r["lf_file_sha256"],expected)
            self.assertNotEqual(r["canonical_section_sha256"],expected)
        from current_explorer import options
        variants=["a"*40,"a"*39+"b","a"*64,ev.AIO,"1"*40]
        result=options("revision","Build",variants)
        for key in variants[:-1]:
            self.assertIn(">"+key+"<",result)
        self.assertIn(">"+"1"*12+"<",result)
        with self.assertRaisesRegex(ValueError,"missing archival obligation"):
            view.exports(self.data,ledger.csv_text,{})
        rendered=view.render(self.data,report.table)
        self.assertEqual(rendered.count("Steps for record "),28)
        self.assertEqual(rendered.count("<li><strong>"),96)
        self.assertIn("no application POST"," ".join(view.markdown(self.data)))
        for key in ("indexed","receipt","origin"):
            copy=deepcopy(self.data)
            copy["rows"][0][key]=1
            with self.assertRaises(ValueError):
                earlier_host.exact(copy,self.data,"alteration")
