"""Reject substitutions and test both tails of the eligibility rule without a running host."""
from copy import deepcopy
import gzip
import json
from pathlib import Path
import unittest

import secure_view as view

ROOT=Path(__file__).resolve().parent/"evidence/windows-20261211/extended"
screen=view.run


class SecureReplay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data=view.load(ROOT)
        cls.shared,cls.long,cls.candidate,cls.repeat,cls.doc=cls.data["campaigns"]
        cls.manifest=json.loads((ROOT/cls.doc["manifest"]).read_bytes())
        cls.row=json.loads(gzip.decompress((ROOT/cls.doc["windows"][0]["evidence"]).read_bytes()))

    def test_current_wire_cannot_authorize_a_different_profile(self):
        trial=self.shared
        self.assertEqual(trial["build"]["binaries"],screen.METADATA.binaries)
        self.assertEqual(trial["observed_core"],screen.METADATA.core)
        self.assertEqual(trial["policy"],self.candidate["policy"])
        self.assertEqual(len(trial["timers"]),5)
        self.assertEqual(len(trial["windows"]),32)
        self.assertEqual(sum(w["completed"] for w in trial["windows"]),204800)
        self.assertEqual(sum(w["verified_bytes"] for w in trial["windows"]),425984000)
        wire=self.data["metadata_wire"]
        self.assertEqual(wire["suite"],trial["suite"])
        self.assertEqual(sum(r["verified_reads"] for r in wire["rows"]),128)
        self.assertEqual(sum(r["events"] for r in wire["rows"]),1484)
        manifest=view.pinned(ROOT/trial["manifest"],trial["sha256"])
        info=manifest["info"]
        with self.assertRaisesRegex(ValueError,"before timing"):
            view.witness(ROOT,view.META,before=0)
        for change in (dict(wire_sha256=self.data["candidate_wire"]["sha256"]),
                       dict(build=self.candidate["build"]),dict(policy=self.long["policy"]),
                       dict(sources={}),dict(checkouts=dict(info["checkouts"],core=dict(
                           info["checkouts"]["core"],revision=screen.CANDIDATE.core)))):
            altered=dict(info,**change)
            with self.assertRaises(ValueError):
                view.metadata(altered,trial["suite"],screen.sha256(screen.encoded(altered)).hexdigest(),False)

    def test_timers_bracket_both_sizes_without_adjusting_misses(self):
        rows=self.data["timing_context"]
        self.assertEqual(len(rows),8)
        self.assertEqual(sorted(i for r in rows for i in r["slots"]),list(range(32)))
        for r in rows:
            self.assertEqual(r["before"],self.shared["timers"][r["turn"]-1]["missed"])
            self.assertEqual(r["after"],self.shared["timers"][r["turn"]]["missed"])
        for comp in self.shared["comparisons"]:
            for kind,total in comp["totals"].items():
                self.assertEqual(sum(r["misses"][kind] for r in rows if r["size"]==comp["size"]),
                                 total["scheduled_misses"])
        self.assertEqual([r["before"] for r in rows if r["turn"]==4],[1530,1530])
        with self.assertRaisesRegex(ValueError,"timer"):
            view.timing_context(dict(self.shared,timers=self.shared["timers"][:-1]))

    def test_timer_backlog_distinguishes_already_due_and_already_late(self):
        self.assertEqual(view.catchup_view.backlog([0,30,42,49,51],10),
                         dict(max_gap_ns=30,already_due=3,forced=2,streak=4))
        # The second slot missed but the third caught up, despite already being due.
        self.assertEqual(view.catchup_view.backlog([0,21,24],10)["already_due"],0)
        t=self.shared["timers"][3]
        self.assertEqual([t[k] for k in ("already_due","forced","streak","max_gap_ns")],
                         [1417,1232,535,37130400])

    def test_backlog_control_checks_order_pause_transcript_and_elapsed(self):
        study=view.catchup_view
        original=json.loads((ROOT/study.FILE).read_bytes())
        for reason in ("order","timeline","pause","stdout","duration","plan"):
            doc=deepcopy(original)
            sample=doc["windows"][0]["samples"]
            if reason=="order":
                doc["windows"][1]["arm"]="A"
            elif reason=="pause":
                sample[32][0]=32*2_500_000
            elif reason=="timeline":
                sample[-1][0]=False
            elif reason=="stdout":
                sample[32][1]-=1
            elif reason=="duration":
                doc["elapsed_ns"]=10**9
            else:
                doc["plan"]["policy"]["late_slots"]=17
            with self.subTest(reason=reason),self.assertRaisesRegex(ValueError,reason):
                study.audit(doc)

    def test_backlog_control_requires_all_rotations_to_clear_repeat_gap(self):
        trial=self.data["catchup"]
        self.assertEqual(trial["guard_ns"],57.8125)
        self.assertEqual(trial["zeros"],dict(always=0,skip=308))
        self.assertEqual(trial["verdict"],"Skipping overdue waits took less time")
        for d in (0,trial["guard_ns"],-500):
            rows=deepcopy(trial["rows"])
            rows[-1]["delta_ns"]=d
            self.assertEqual(view.catchup_view.decide(rows)[1],"Inconclusive")

    def test_layout_uses_every_window_and_matched_profile(self):
        before,after=self.candidate,self.shared
        for doc,wrong in ((after,screen.CANDIDATE),(before,screen.METADATA)):
            for window in doc["windows"]:
                row=json.loads(gzip.decompress((ROOT/window["evidence"]).read_bytes()))
                with self.assertRaisesRegex(ValueError,"layout"):
                    screen.check_layout(row,pins=wrong)
        for index,field,component in ((-1,"client_layout","timing_heap_bytes"),
                                      (1,"client_layout","app_inline_bytes"),
                                      (0,"ledger","loop_future_borrowing_app_bytes")):
            altered=deepcopy(after)
            altered["windows"][index][field][component]+=1
            with self.assertRaisesRegex(ValueError,"storage changed"):
                view.compare_storage(before,altered)
        with self.assertRaisesRegex(ValueError,"incomplete"):
            view.compare_storage(before,dict(after,windows=after["windows"][1:]))
        with self.assertRaisesRegex(ValueError,"unmatched"):
            view.compare_storage(self.long,after)
        changes={(r["size"],r["component"]):r["change"] for r in self.data["components"]}
        self.assertEqual(len(changes),14)
        for size in (64,4096):
            self.assertEqual(changes[size,"core_heap_limit_bytes"],-48)
            self.assertEqual(changes[size,"loop_future_borrowing_app_bytes"],-120)
            self.assertEqual(changes[size,"app_including_adapter_bytes"],0)

    def test_all_windows_and_clock_controls(self):
        self.assertEqual(len(self.data["pilot"]["windows"]),4)
        self.assertEqual(len(self.doc["windows"])+len(self.doc["failures"]),32)
        self.assertEqual({f["slot"] for f in self.doc["failures"]},set(view.INTERRUPTED))
        self.assertEqual(len(self.doc["timers"]),5)
        self.assertEqual(sum(r["completed"] for r in self.doc["windows"]),6400*len(self.doc['windows']))
        self.assertEqual(sum(r["verified_bytes"] for r in self.doc["windows"]),425984000-sum(6400*f['size'] for f in self.doc['failures']))
        self.assertEqual(len({r["evidence"] for r in self.doc["windows"]}),len(self.doc['windows']))
        for group in self.doc["comparisons"]:
            self.assertEqual(len(group["rounds"]),4-len({r["turn"] for r in self.doc["failures"] if r["size"]==group["size"]}))
            self.assertEqual(set(group["totals"]),{"coaptic-async","libcoap"})
            self.assertEqual(sum(r["windows"] for r in group["totals"].values()),16-group['interrupted'])
            if any(t["timing"]<8 or t["resolved"]<8 for t in group["totals"].values()):
                self.assertEqual(group["direction"],"Inconclusive")

    def test_repeat_is_independent_and_cannot_repair_the_interruption(self):
        self.assertEqual([c["name"] for c in self.data["campaigns"]],[view.META,view.RESOLUTION,view.CURRENT,"run-2","run-1"])
        self.assertEqual(self.repeat["failures"],[])
        self.assertEqual(len(self.repeat["windows"]),32)
        self.assertEqual(len(self.repeat["timers"]),5)
        self.assertEqual(sum(r["completed"] for r in self.repeat["windows"]),204800)
        self.assertEqual(sum(r["verified_bytes"] for r in self.repeat["windows"]),425984000)
        self.assertEqual(self.repeat["build"],self.doc["build"])
        self.assertEqual(self.repeat["policy"],self.doc["policy"])
        self.assertNotEqual(self.repeat["suite"],self.doc["suite"])
        for group in self.repeat["comparisons"]:
            self.assertEqual(len(group["rounds"]),4)
            self.assertTrue(all(t["windows"]==8 for t in group["totals"].values()))
            if any(t["timing"]<8 or t["resolved"]<8 for t in group["totals"].values()):
                self.assertEqual(group["direction"],"Inconclusive")
        for name in ("run-1","run-2"):
            self.assertIn(f"{name}/clock-4.json.gz",view.markdown(self.data))
        with self.assertRaisesRegex(ValueError,"mixed campaigns"):
            view._compare(self.doc["windows"]+[self.repeat["windows"][19]],64)
        self.assertIn("19.incomplete.json.gz",view.markdown(self.data))

    def test_long_capture_cannot_reuse_short_control_or_windows(self):
        current=self.long
        self.assertEqual(current["build"],self.candidate["build"])
        self.assertEqual(current["policy"],screen.RESOLUTION_POLICY)
        self.assertEqual(len(current["windows"]),16)
        self.assertEqual(len(current["timers"]),5)
        self.assertEqual([c["size"] for c in current["comparisons"]],[64])
        self.assertEqual([r["completed"] for r in current["windows"]],[16000]*16)
        self.assertEqual([r["arm"] for r in current["windows"]],list("ABDCBCADCDBADACB"))
        wire=self.data["resolution_wire"]
        self.assertEqual(wire["suite"],current["suite"])
        self.assertEqual(sum(r["verified_reads"] for r in wire["rows"]),128)
        self.assertIn(wire["sha256"],view.markdown(self.data))
        doc=json.loads((ROOT/current["manifest"]).read_bytes())
        info=doc["info"]
        for change in (dict(wire_sha256=self.data["candidate_wire"]["sha256"]),
                       dict(policy=self.candidate["policy"]),
                       dict(checkouts=dict(info["checkouts"],core=dict(
                            info["checkouts"]["core"],revision=screen.CANDIDATE.core)))):
            altered=dict(info,**change)
            with self.assertRaises(ValueError):
                view.metadata(altered,current["suite"],screen.sha256(screen.encoded(altered)).hexdigest(),False)
        first=current["windows"][0]
        row=json.loads(gzip.decompress((ROOT/first["evidence"]).read_bytes()))
        with self.assertRaisesRegex(ValueError,"layout"):
            screen.check_layout(row)
        with self.assertRaises(ValueError):
            screen.check_window(row,doc["plan"][0],info,set(),set(),screen.CANDIDATE)
        with self.assertRaisesRegex(ValueError,"mixed window lengths"):
            view._compare([dict(first,completed=6400)]+current["windows"][1:],64)

    def test_tied_cycle_totals_cannot_break_ties_by_rounding(self):
        cycles=dict(A=4312730319,B=4600636365,C=4490563645,D=4202657599)
        self.assertEqual(cycles["A"]+cycles["C"],cycles["B"]+cycles["D"])
        rows=deepcopy(self.long["windows"])
        for r in rows:
            ticks=100 if r["arm"] in "AC" else 120
            r.update(timing_eligible=True,cpu_floor_met=True)
            r["server"].update(cpu_ns_per_completion=ticks*screen.grade.TICK/16000,
                               cycles_per_completion=cycles[r["arm"]]/16000)
        result=view._compare(rows,64)
        self.assertEqual(result["direction"],"Inconclusive")
        self.assertEqual(result["reasons"],["cycle agreement"])
        self.assertTrue(all(p["server"]["delta_cycles"]==0 for p in result["rounds"]))

    def test_long_guard_uses_global_max_and_strict_two_tick_floor(self):
        rows=deepcopy(self.long["windows"])
        unit=screen.grade.TICK/16000
        for r in rows:
            r.update(timing_eligible=True,cpu_floor_met=True)
            cost=(100 if r["arm"] in "AC" else 102)*unit
            r["server"].update(cpu_ns_per_completion=cost,cycles_per_completion=cost*2)
        equal=view._compare(rows,64)
        self.assertEqual(equal["guard_ns"],1953.125)
        self.assertEqual(equal["direction"],"Inconclusive")
        for r in rows:
            if r["arm"] in "BD":
                r["server"]["cpu_ns_per_completion"]+=unit
        self.assertEqual(view._compare(rows,64)["direction"],"Lower")
        changed=deepcopy(rows)
        changed[0]["server"]["cycles_per_completion"]*=2
        self.assertEqual(view._compare(changed,64)["direction"],"Inconclusive")
        # Last round alone clears its own repeat gap. It vetoes the other three.
        rows[-1]["server"]["cpu_ns_per_completion"]+=4*unit
        result=view._compare(rows,64)
        self.assertEqual(result["guard_ns"],4*unit)
        self.assertEqual(result["direction"],"Inconclusive")

    def test_current_images_are_bound_to_their_own_control(self):
        current=self.candidate
        self.assertEqual(current["build"]["sources"]["core"]["commit"],screen.CANDIDATE.core)
        self.assertEqual(current["build"]["sources"]["suite"]["commit"],screen.CANDIDATE.suite)
        self.assertEqual(current["build"]["binaries"],screen.CANDIDATE.binaries)
        self.assertEqual(len(current["timers"]),5)
        self.assertEqual(len(current["windows"]),32)
        self.assertEqual(sum(r["completed"] for r in current["windows"]),204800)
        wire=self.data["candidate_wire"]
        doc=json.loads((ROOT/current["manifest"]).read_bytes())
        self.assertEqual(doc["info"]["wire_sha256"],wire["sha256"])
        self.assertEqual(wire["suite"],current["suite"])
        self.assertEqual(sum(r["events"] for r in wire["rows"]),1484)
        self.assertEqual(sum(r["verified_reads"] for r in wire["rows"]),128)
        proof=view.pinned(ROOT/wire["evidence"],wire["sha256"])
        with self.assertRaisesRegex(ValueError,"before timing"):
            view.witness(ROOT,view.CURRENT,before=proof["rows"][-1]["end"])
        with self.assertRaisesRegex(ValueError,"binary mismatch"):
            screen.verify_wire(proof,screen.ORIGINAL,current["suite"])
        for key in ("client","coaptic-async","libcoap"):
            wrong=deepcopy(proof)
            if key=="client":
                wrong["client_sha256"]=screen.ORIGINAL.binaries[key]
            else:
                wrong["server_hashes"][key]="0"*64
            with self.assertRaisesRegex(ValueError,"binary mismatch"):
                screen.verify_wire(wrong,screen.CANDIDATE,current["suite"])
        # The correct window must fail the original build check.
        trial=json.loads(gzip.decompress((ROOT/current["windows"][0]["evidence"]).read_bytes()))
        with self.assertRaisesRegex(ValueError,"runtime or binary mismatch"):
            screen.check_window(trial,doc["plan"][0],doc["info"],set(),set(),screen.ORIGINAL)
        self.assertIn(wire["sha256"],view.markdown(self.data))

    def test_control_swap_even_with_new_info_hash(self):
        suite,seal,_=view.PROFILES[view.CURRENT]
        info=view.pinned(ROOT/self.candidate["manifest"],seal)["info"]
        for key,value in (("wire_sha256",self.data["wire"]["sha256"]),
                          ("build",self.repeat["build"])):
            changed=dict(info,**{key:value})
            with self.assertRaises(ValueError):
                view.metadata(changed,suite,screen.sha256(screen.encoded(changed)).hexdigest(),False)

    def test_wire_evidence_and_preflight_boundary(self):
        rows=self.data["wire"]["rows"]
        self.assertEqual(sum(t["events"] for t in rows),1484)
        self.assertEqual(sum(t["verified_bytes"] for t in rows),266240)
        self.assertEqual(sum(t["verified_reads"] for t in rows),128)
        record=view.pinned(ROOT/self.doc["failures"][0]["evidence"],view.INTERRUPTED[19]["sha256"])
        for change in (dict(partial_report={}),dict(operations=1),dict(server_log="AddrInUse")):
            altered=deepcopy(record)
            altered["diagnostic"].update(change)
            with self.assertRaises(ValueError):
                view.verify_interruption(altered,self.manifest["plan"][19],view.INTERRUPTED[19],0)

    def test_pinned_compressed_data_is_read_once(self):
        from unittest.mock import patch
        wire=self.data["wire"]
        path=ROOT/wire["evidence"]
        real_open=Path.open
        calls=[]
        def once(path,*args,**kwargs):
            calls.append(path)
            return real_open(path,*args,**kwargs)
        with patch.object(Path,"open",once), patch.object(gzip,"open",side_effect=AssertionError):
            proof=view.pinned(path,wire["sha256"])
        self.assertEqual(calls,[path])
        self.assertEqual(proof["suite"],wire["suite"])

    def test_separate_pins(self):
        for name,profile in view.PROFILES.items():
            folder=ROOT/view.FOLDER/name
            doc=view.pinned(folder/("incomplete.json" if name=="run-1" else "campaign.json"),profile[1])
            for key in ("policy","sources","build","checkouts"):
                corrupt=deepcopy(doc["info"])
                corrupt[key]={}
                with self.assertRaises(ValueError):
                    view.metadata(corrupt,profile[0],profile[2],name=="pilot-1")
            with self.assertRaises(ValueError):
                view.pinned(folder/"01.json.gz",doc["receipts"][0]["sha256"])
            with self.assertRaises(ValueError):
                view.pinned(folder/("incomplete.json" if name=="run-1" else "campaign.json"),"0"*64)
        with self.assertRaises(ValueError):
            view.metadata(self.manifest["info"],*view.PROFILES["pilot-1"][::2],True)

    def test_window_order_and_unique_inputs(self):
        owners,samples=set(),set()
        def check(owned,marks,row=None):
            return screen.check_window(row or self.row,self.manifest["plan"][0],
                                       self.manifest["info"],owned,marks)
        check(owners,samples)
        for a,b in ((owners,set()),(set(),samples)):
            with self.assertRaises(ValueError):
                check(a,b)
        for mutation in (
            lambda r:r["spec"].update(arm="C"),
            lambda r:r.update(end=r["start"]+100),
            lambda r:r["raw"]["observed_sources"]["suite"].update(revision="8"*40),
            lambda r:r["bindings"]["server"].update(port=r["bindings"]["client"]["port"]),
            lambda r:r["bindings"]["client"].update(image=r["bindings"]["server"]["image"]),
            lambda r:r["raw"]["report"].update(pending_call_metadata_bytes=1),
        ):
            row=deepcopy(self.row)
            mutation(row)
            with self.assertRaises(ValueError):
                check(set(),set(),row)
        row=deepcopy(self.row)
        row["raw"]["server_resources"]["adapter_inline_bytes"]+=1
        with self.assertRaises(ValueError):
            screen.check_layout(row)
        for triple in ((5,6,5),(6,6,3),(6,5,3),(4,5,7),(4,5.0,3)):
            with self.assertRaises(ValueError):
                view.clock(*triple)

    def test_pressure_counts_classify_overlap_once(self):
        p=view.PERIOD
        row=dict(start_delays_ns=[0,p,p,0],latencies_ns=[2*p,0,0,p])
        self.assertEqual(view.attribution(row),dict(forced=1,other_late=1,service_late=2,late_both=0))
        row["start_delays_ns"][1]-=1
        with self.assertRaises(ValueError):
            view.attribution(row)

    def test_deadline_partition_boundaries_and_totals(self):
        p=view.PERIOD
        raw=dict(start_delays_ns=[p,0,p,p,p//2,0],latencies_ns=[0,p,p,0,p//2,p-1])
        row=dict(view.attribution(raw),missed_starts=3,scheduled_misses=5,completed=6)
        self.assertEqual(view.missed_parts(row),(2,1,1,1))
        for change in (dict(late_both=3),dict(scheduled_misses=3),dict(forced=5)):
            with self.assertRaisesRegex(ValueError,"partition"):
                view.missed_parts(dict(row,**change))
        for c in [self.shared,self.long,self.candidate,self.repeat,self.doc]:
            for comp in c["comparisons"]:
                for kind,t in comp["totals"].items():
                    wins=[view.missed_parts(w) for w in c["windows"]
                          if w["size"]==comp["size"] and w["kind"]==kind]
                    self.assertEqual(tuple(map(sum,zip(*wins))),view.missed_parts(t))
        self.assertEqual(view.missed_parts(self.shared["comparisons"][1]["totals"]["coaptic-async"]),
                         (1437,160,83,835))

    def test_identical_noise_and_deadline_vetoes(self):
        # Only the decision math is under test. These are synthetic summaries.
        def sample():
            rows=[dict(spec,kind=spec["server"],timing_eligible=True,cpu_floor_met=True,
                       **{k:deepcopy(v) for k,v in self.doc["windows"][0].items()
                          if (k not in spec or k=="server") and k not in ("kind","timing_eligible","cpu_floor_met")})
                  for spec in screen.schedule(False) if spec["size"]==64]
            for r in rows:
                r.update(timing_eligible=True,cpu_floor_met=True)
                cost=100_000 if r["kind"]=="coaptic-async" else 120_000
                r["server"].update(cpu_ns_per_completion=cost,cycles_per_completion=cost*2)
            return rows
        def direction(rows):
            return view._compare(rows,64)["direction"]
        rows=sample()
        self.assertEqual(direction(rows),"Lower")
        for r in rows:
            if r["kind"]=="coaptic-async":
                r["server"].update(cpu_ns_per_completion=140_000,cycles_per_completion=280_000)
        self.assertEqual(direction(rows),"Higher")
        for field in ("timing_eligible","cpu_floor_met"):
            rows=sample()
            rows[0][field]=False
            self.assertEqual(direction(rows),"Inconclusive")
        for change in (dict(cpu_ns_per_completion=135_000),dict(cycles_per_completion=500_000)):
            rows=sample()
            rows[0]["server"].update(change)
            self.assertEqual(direction(rows),"Inconclusive")
        rows=sample()
        for r in rows:
            if r["arm"] in "AC":
                r["server"]["cpu_ns_per_completion"]=120_000-2*screen.grade.TICK/screen.grade.OPS
        self.assertEqual(direction(rows),"Inconclusive")
        with self.assertRaises(ValueError):
            direction(rows[:-1])
        rows=sample()
        result=view._compare(rows[:-1],64,[rows[-1]])
        self.assertEqual(result["direction"],"Inconclusive")
        self.assertIn("interrupted window",result["reasons"])
        self.assertEqual(len(result["rounds"]),3)
