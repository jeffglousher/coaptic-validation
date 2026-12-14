"""Frozen comparison schedule and adapter boundaries."""
import unittest
from collections import Counter
from pathlib import Path

import five_native as f
import two_peer as pair


class NativeFive(unittest.TestCase):
    def test_ten_controls_precede_balanced_identical_image_pairs(self):
        rows = f.plan()
        self.assertEqual(len(rows),90)
        self.assertEqual(rows[:10], [dict(slot=i*2+j,server=server,size=size)
                                    for i,server in enumerate(f.SERVERS) for j,size in enumerate((64,4096))])
        for size in (64,4096):
            for server in f.SERVERS:
                sample = [r for r in rows[10:] if r["size"]==size and r["server"]==server]
                self.assertEqual(len(sample),8)
                self.assertEqual(Counter(r["slot"]%2 for r in sample), {0:4,1:4})
                self.assertEqual(sum(r["slot"]%5 for r in sample),16)
                self.assertEqual([(r["turn"],r["repeat"]) for r in sample],
                                 [(i,j) for i in range(4) for j in range(2)])

    def test_shared_rust_binary_requires_explicit_mode(self):
        images=f.image_map("a"*64)
        self.assertEqual(images[f.RUST],images[f.RS])
        self.assertNotEqual(pair.arguments(f.RUST,6543,4096,{}),pair.arguments(f.RS,6543,4096,{}))
        spec = dict(server=f.RS)
        row=dict(spec=spec,bindings={"server":{"mode":f.RUST}})
        with self.assertRaisesRegex(ValueError,"executable mode"):
            pair.check(row,spec,True,set(),set(),images=images)
        with self.assertRaisesRegex(ValueError,"unexpected original"):
            pair.check(row,spec,True,set(),set())

    def test_processor_limit_does_not_scale_cost(self):
        import gzip
        import json
        path = Path(__file__).parent/"evidence/windows-20261211/extended/two-native/04.json.gz"
        row = json.loads(gzip.decompress(path.read_bytes()))
        row.update(resource_window_ns=16_000_000_000,phase_durations_seconds=dict(total=18))
        row["after"]["server"]["cpu_user_seconds"] += 20
        with self.assertRaisesRegex(ValueError,"lifetime"):
            pair.grade.endpoint(row,"server",6400)
        value = pair.grade.endpoint(row,"server",6400,processors=3)
        self.assertGreater(value["cpu_ns_per_completion"],20e9/6400)
        with self.assertRaisesRegex(ValueError,"processor limit"):
            pair.grade.endpoint(row,"server",6400,processors=True)

    def test_profiles_only_listen_on_loopback(self):
        paths={f.GO:Path("workspace/bin/bench-go.exe")}
        for server in f.SERVERS:
            cmd=pair.arguments(server,60120,4096,paths)
            self.assertIn("60120",cmd)
            self.assertIn("4096",cmd)
            if server==f.PY:
                self.assertEqual(cmd[:3],["-I","-S","-B"])
            else:
                self.assertIn("127.0.0.1",cmd)
        with self.assertRaisesRegex(ValueError,"unknown server"):
            pair.arguments("unexpected",6543,4096,{})


class FiveReplay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import five_native_view as view
        cls.view=view
        cls.root=Path(__file__).parent/"evidence/windows-20261211/extended"
        cls.data=view.load(cls.root)
        cls.folder=cls.root/view.FOLDER

    def test_all_client_denominators_and_direct_clocks(self):
        from statistics import median
        windows=self.data["windows"]
        self.assertEqual(len(windows),80)
        self.assertEqual(sum(r["packets"] for r in self.data["controls"]),700)
        for c in self.data["comparisons"]:
            self.assertEqual(set(c["totals"]) | set(c["blocked"]),set(f.SERVERS))
            for server,t in c["totals"].items():
                rows=[r for r in windows if r["size"]==c["size"] and r["server"]==server]
                self.assertEqual(t["completed"],51200)
                self.assertEqual(t["late"],sum(s["late"] for r in rows for s in r["clients"].values()))
                slow=[max(s["scheduled_p99_ns"] for s in r["clients"].values()) for r in rows]
                self.assertEqual(t["scheduled_p99_ns"],[median(slow),min(slow),max(slow)])
                for r in rows:
                    for role,k in r["costs"].items():
                        self.assertEqual(k["cpu_ns_per_completion"],k["cpu_ns"]/(6400 if role=="server" else 3200))
                    self.assertEqual(r["cpu_floor"],all(k["ticks"]>=20 for k in r["costs"].values()))

    def test_order_and_same_image_mode_cannot_be_substituted(self):
        from copy import deepcopy
        rows = deepcopy(self.data["windows"])
        rows[1],rows[2]=rows[2],rows[1]
        with self.assertRaisesRegex(ValueError,"schedule"):
            self.view.compare(rows,64)
        rows = deepcopy(self.data["windows"])
        rows[0]["repeat"]=False
        with self.assertRaisesRegex(ValueError,"schedule"):
            self.view.compare(rows,64)

    def test_cpu_differences_reconstruct_from_total_ticks(self):
        for c in self.data["comparisons"]:
            for server,p in c["pairs"].items():
                selected=[r for r in self.data["windows"] if r["server"] in (f.RUST,server)
                          and r["size"]==c["size"]]
                self.assertEqual(len(selected),16)
                if any("interrupted" in r for r in selected):
                    self.assertEqual(p["rounds"],[])
                    self.assertEqual(p["direction"],"Inconclusive")
                    continue
                self.assertEqual(len(p["rounds"]),4)
                repeats=[]
                for turn,entry in enumerate(p["rounds"]):
                    def ticks(name):
                        return [w["costs"]["server"]["ticks"] for w in selected
                                if w["server"]==name and w["turn"]==turn]
                    a,b=ticks(f.RUST),ticks(server)
                    self.assertEqual(entry["delta"],(sum(a)-sum(b))*15625000/12800)
                    repeats.extend(abs(q[1]-q[0])*15625000/6400 for q in (a,b))
                self.assertEqual(p["guard_ns"],max([2*15625000/6400]+repeats))
                if not all(r["timing"] and r["cpu_floor"] for r in selected):
                    self.assertEqual(p["direction"],"Inconclusive")

    def test_one_missing_peer_does_not_erase_unrelated_trials(self):
        from copy import deepcopy
        rows=deepcopy(self.data["windows"])
        sample=next(w for w in rows if w["server"]==f.GO and w["size"]==4096)
        sample["interrupted"]={"error":"test","reason":"test"}
        comparison=self.view.compare(rows,4096)
        self.assertIn(f.GO,comparison["blocked"])
        self.assertEqual(comparison["pairs"][f.GO]["rounds"],[])
        self.assertNotIn(f.GO,comparison["totals"])
        self.assertEqual(comparison["pairs"][f.C],self.data["comparisons"][1]["pairs"][f.C])

    def test_go_requires_its_declared_size_option(self):
        import gzip
        import json
        from base64 import b64decode,b64encode
        from hashlib import sha256
        row=json.loads(gzip.decompress((self.folder/"05.json.gz").read_bytes()))
        entry=row["events"][2]
        raw=b64decode(entry["wire"])
        self.assertEqual(pair.wire.decode(raw).options[-1],(28,b"\x10\x00"))
        self.assertIn(b"\x52\x10\x00\xff",raw)
        wrong=raw.replace(b"\x52\x10\x00\xff",b"\x52\x10\x01\xff",1)
        entry.update(wire=b64encode(wrong).decode(),forwarded_sha256=sha256(wrong).hexdigest())
        with self.assertRaises((ValueError,pair.wire.Mismatch)):
            pair.witness(row)

    def test_build_and_host_substitutions_do_not_pass(self):
        import json
        from copy import deepcopy
        info=json.loads((self.folder/"plan.json").read_bytes())["inputs"]
        for key,k in (("images",f.GO),("go","source"),("python","tree"),("build","compiler")):
            tampered=deepcopy(info)
            tampered[key][k]="0"*64
            with self.assertRaises(ValueError):
                self.view.validate_inputs(tampered)

    def test_missing_window_vetoes_aggregation_and_preserves_failed_timing(self):
        from copy import deepcopy
        rows=deepcopy(self.data["windows"])
        own=[r for r in rows if r["server"]==f.RS and r["size"]==64]
        own[0]["timing"]=False
        own[1]["interrupted"]={"error":"test","reason":"missing"}
        result=self.view.compare(rows,64)
        self.assertNotIn(f.RS,result["totals"])
        self.assertEqual(result["blocked"][f.RS]["status"],"FAIL")
        self.assertEqual(result["blocked"][f.RS]["completed"],sum(
            r["completed"] for r in own if "interrupted" not in r))
        self.assertEqual(result["pairs"][f.RS]["rounds"],[])
        for r in own:
            r.update(interrupted={"reason": "fixture"}, interrupted_ns=1_000_000_000)
        summary = self.view.compare(rows, 64)
        report = self.view.markdown(dict(self.data, windows=rows,
                                        comparisons=[summary, self.data["comparisons"][1]]))
        self.assertIn("BLOCKED · no observed windows", report)
        self.assertNotIn("0/0", report)


    def test_readiness_timeout_and_start_delay_remain_separate(self):
        cell=self.data["comparisons"][1]["blocked"]["aiocoap"]
        self.assertEqual((cell["complete"],cell["resolved"],cell["passed"],cell["status"]),(7,7,0,"FAIL"))
        self.assertEqual(cell["completed"],44800)
        self.assertEqual(set(cell["costs"]),{"server","left","right"})
        blocked=[w for w in self.data["windows"] if "interrupted" in w]
        self.assertEqual([w["slot"] for w in blocked],[27])
        self.assertNotIn("costs",blocked[0])
        delayed=[(w["slot"],s["beyond_second"]) for w in self.data["windows"]
                 for s in w.get("clients",{}).values() if s["beyond_second"]]
        self.assertEqual({n for n,_ in delayed},{24})
        self.assertEqual(sum(k for _,k in delayed),2523)
        self.assertTrue(all(s["service_max_ns"]<10**9 for w in self.data["windows"]
                            for s in w.get("clients",{}).values()))
        md=self.view.markdown(self.data)
        self.assertIn("7/7 observed",md)
        self.assertEqual(md.count("aiocoap · incomplete (7/8 observed)"),3)
        self.assertIn("20.230 s",md)


    def test_preflight_failure_cannot_claim_readiness_or_delay(self):
        import gzip
        import json
        row = json.loads(gzip.decompress((self.folder/"37.json.gz").read_bytes()))
        self.assertEqual(set(self.view.startup(row)),{"interrupted_ns"})
        for change in (dict(ready=123),dict(bound=123),dict(events=[{}]),
                       dict(bindings={}),dict(report={"left":{}}),dict(before={})):
            with self.assertRaisesRegex(ValueError,"conflicting readiness"):
                self.view.startup(dict(row,**change))
        row["incomplete"]["at"]=row["start"]+999_999_999
        with self.assertRaisesRegex(ValueError,"timeout extent"):
            self.view.startup(row)

    def test_direct_setup_partitions_exclude_idle_and_service(self):
        import gzip
        import json
        for w in self.data["windows"]:
            if "interrupted" in w:
                self.assertNotIn("setup_ns",w)
                continue
            row=json.loads(gzip.decompress((self.root/w["evidence"]).read_bytes()))
            self.assertEqual(w["launch_ns"],row["bound"]-row["start"])
            self.assertEqual(w["launch_ns"]+w["bootstrap_ns"],w["setup_ns"])
            self.assertEqual(w["setup_ns"],row["ready"]-row["start"])
            self.assertLess(w["setup_ns"],row["run"]-row["start"]-10**9)
        with self.assertRaisesRegex(ValueError,"setup interval"):
            self.view.startup(dict(start=2,bound=1,ready=3))
