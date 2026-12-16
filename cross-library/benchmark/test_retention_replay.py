"""Counterexamples for the private two-window retention replay."""
from copy import deepcopy
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
import unittest

import retention_replay as r


def example(sampled=True,slot=None):
    port,seed = 5683,54627
    image = "b"*64
    spec = r.policy.schedule()[(0 if sampled else 1) if slot is None else slot]
    plan = dict(inputs=dict(proof=dict(images={spec["actor"]:image}),logical_cpus=8),seed=seed)
    second = 10**9
    origin = 34*second

    def marker(at):
        m = dict(owner="a"*64,image=image,port=port,at=origin+at)
        return dict(m,binding=r.binding(m))

    def probe(at):
        def process():
            return dict(kernel=0,user=at//second*r.p.TICK_NS,cycles=at+1,
                        peak=9_000_000,rss=12000,private=4_000_000)
        return dict(server=process(),driver=dict(process(),rss=16000,cycles=at+7),at=at,end=at+100)

    row = dict(spec=spec,status="complete",image=image,driver_pid=101,server_pid=333,
               started="2026-12-01T12:00:00+00:00",finished="2026-12-01T12:04:45+00:00",
               server=marker(1),resumed=marker(272*second),final=marker(284*second),
               origin_ns=origin,stopped_ns=origin+285*second,duration_ns=285*second,
               clients=[3331,3332,3333,3334],idle_start=probe(10),idle_end=probe(second),
               waves=[],traces=[])
    traces = []
    for n,start in enumerate((3*second,275*second)):
        interior = [probe(start+i*second) for i in range(1,8)] if sampled else []
        wave = dict(index=n,first=16444,primed=64,useful=16384,samples=interior,
                    warm_offset=start-second,warm_ns=1000000,before=probe(start-1000),
                    offset_ns=start,elapsed_ns=8*second,after=probe(start+8*second))
        row["waves"].append(wave)
        data = bytearray()
        for k in range(16448):
            seq = k+16448*n
            lane = k%4
            target = k//4*2000 if k<64 else (k//4*4-64)*second//2048
            sent = target+200+lane+n+2*(slot or 0)
            received = target+500+lane*100
            if k == 67:
                received = 4*second//2048-10
            data.extend(struct.pack("<QQQHHB",sent,received,received+10,k,port,22))
            data.extend(struct.pack(">BBHHH",100,69,seq+1,seed^spec["index"],seq)+b"\xffqualification")
        row["traces"].append(dict(size=len(data),sha256=r.digest(data)))
        traces.append(bytes(data))
    row["idle"] = [probe(11*second+100+i*second) for i in r.policy.IDLE_SECONDS]
    return row,traces,spec,plan


class RetentionReplay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = example()

    def test_windows_have_separate_metrics_and_exact_boundary_misses(self):
        for args in (self.fixture,example(False)):
            result = r.analyze(*args)
            self.assertEqual(len(list(r.samples(result["observation"]))),28 if args[2]["sampled"] else 14)
            for w in result["windows"]:
                t = w["traffic"]
                self.assertEqual((t["late"],t["late_groups"],t["groups"],t["rate"]),(1,1,4096,2048))
                self.assertEqual(sum(t["bins"]["scheduled"]),16384)
                self.assertEqual(t["stats"]["scheduled"]["maximum"],1953125)
                self.assertIsNone(w["costs"]["server"]["cpu_per_reply"])

    def test_thresholds_are_applied_before_rounding(self):
        a = dict(private=0,rss=2**20+1)
        b = dict(private=2**20,rss=0)
        d = r.delta(a,b)
        self.assertFalse(d["private"]["material"])
        self.assertEqual(d["rss"],dict(material=True,bytes=-1048577))
        wave = deepcopy(self.fixture[0]["waves"][0])
        wave["after"]["server"]["user"] = wave["before"]["server"]["user"]+20*r.p.TICK_NS
        self.assertEqual(r.costs(wave,"server")["cpu_per_reply"],20*r.p.TICK_NS/16384)

    def test_wrong_port_seed_response_body_and_sequence_even_when_resealed(self):
        original,traces,spec,plan = self.fixture
        for pos in (24,26,28,29,30,31,33,35,37,50):
            with self.subTest(pos=pos),self.assertRaises(ValueError):
                edited = bytearray(traces[0])
                edited[pos] ^= 1
                row = deepcopy(original)
                row["traces"][0]["sha256"] = r.digest(edited)
                r.analyze(row,[bytes(edited),traces[1]],spec,plan)
        for data in (traces[1],traces[0][51:],traces[0][:-1],traces[0]+traces[0][:51],
                     traces[0][:51]*2+traces[0][102:],traces[0][204:408]+traces[0][:204]+traces[0][408:]):
            with self.assertRaises(ValueError):
                r.traffic(data,original["waves"][0],spec,plan["seed"],5683)

    def test_colliding_ports_process_replacement_or_late_teardown(self):
        original,_,spec,plan = self.fixture
        for phase in ("server","resumed","final"):
            for key,value in (("port",3332),("owner","c"*64),("image","d"*64),("at",original["origin_ns"])):
                row = deepcopy(original)
                m = row[phase]
                m[key] = value
                m["binding"] = r.binding(m)
                with self.assertRaises(ValueError):
                    r.validate_trial(row,spec,plan["inputs"])
        row = deepcopy(original)
        row.update(duration_ns=320000000001,stopped_ns=row["origin_ns"]+321000000000)
        with self.assertRaises(ValueError):
            r.validate_trial(row,spec,plan["inputs"])

    def test_misplaced_probes_partial_trials_and_clock_faults(self):
        original,traces,spec,plan = self.fixture
        for alter in (
                lambda t:t.update(reason="process fault"),
                lambda t:t["waves"][0].update(waiting=[]),
                lambda t:t["waves"][0].update(index=False),
                lambda t:t["waves"][1].update(useful=16380),
                lambda t:t["waves"][1]["samples"].pop(),
                lambda t:t["waves"][1]["before"]["driver"].update(peak=2000),
                lambda t:t["idle"][1]["server"].update(cycles=2),
                lambda t:t["idle"][3].update(at=t["idle"][3]["at"]-1),
                lambda t:t["idle"][4].update(at=134*10**9,end=134*10**9),
                lambda t:t["idle"].reverse(),
                lambda t:t["waves"][1].update(warm_offset=12345)):
            row = deepcopy(original)
            alter(row)
            with self.assertRaises(ValueError):
                r.validate_trial(row,spec,plan["inputs"])
        for shift in (-1,500):
            row = deepcopy(original)
            shot = row["waves"][0]["samples"][0]
            shot.update(at=shot["at"]+shift,end=shot["end"]+shift)
            with self.assertRaisesRegex(ValueError,"misplaced"):
                r.analyze(row,traces,spec,plan)

    def test_reencoded_replies_cannot_mask_identical_timing(self):
        original,traces,spec,plan = self.fixture
        for start in (0,64):
            row = deepcopy(original)
            copy = bytearray(traces[1])
            for i in range(start*51,len(copy),51):
                copy[i:i+24] = traces[0][i:i+24]
            row["traces"][1]["sha256"] = r.digest(copy)
            with self.assertRaisesRegex(ValueError,"copied wire timing"):
                r.analyze(row,[traces[0],bytes(copy)],spec,plan)

    def test_identical_counters_frozen_cycles_and_invalid_outer_clocks(self):
        original,_,spec,plan = self.fixture
        for field in ("copy","memory","cycles","freeze","UTC","monotonic","span","diagnostic"):
            row = deepcopy(original)
            if field == "copy":
                for _,sample in list(r.samples(row))[1:]:
                    sample["server"] = sample["driver"]
            if field == "memory":
                for _,sample in r.samples(row):
                    for key in ("private","rss","peak"):
                        sample["server"][key] = sample["driver"][key]
            if field == "cycles":
                for _,sample in r.samples(row):
                    sample["server"]["cycles"] = sample["driver"]["cycles"]
            if field == "freeze":
                for _,sample in r.samples(row):
                    sample["server"]["cycles"] = 20
            if field == "UTC":
                row["finished"] = row["started"]
            if field == "monotonic":
                row["stopped_ns"] += 9000*10**9
            if field == "span":
                row["idle"][0]["end"] = row["idle"][0]["at"]
            if field == "diagnostic":
                row["stderr_sha256"] = "invalid"
            with self.subTest(field=field),self.assertRaises(ValueError):
                r.validate_trial(row,spec,plan["inputs"])

    def test_interruption_keeps_prefix_without_approving_it(self):
        original,traces,spec,plan = self.fixture
        row = deepcopy(original)
        partial = [traces[0][:51*65],b""]
        row.update(status="incomplete",waves=[dict(index=0,useful=1,primed=64)],
                   error="ValueError",reason="group timeout",
                   traces=[dict(size=len(t),sha256=r.digest(t)) for t in partial])
        result = r.interrupted(row,partial,spec,plan)
        self.assertEqual([x["unobserved"] for x in result["open"]],[16383,16384])
        self.assertEqual(result["windows"],[])
        self.assertIsNone(result["changes"])
        row["waves"][0]["useful"] = 4
        with self.assertRaises(ValueError):
            r.interrupted(row,partial,spec,plan)

    def test_incomplete_second_wave_needs_real_resumption(self):
        original,traces,spec,plan = self.fixture
        row = dict(original,status="incomplete",reason="queued UDP traffic",error="ValueError")
        self.assertEqual(len(r.interrupted(row,traces,spec,plan)["open"]),2)
        late = dict(row["resumed"],at=row["stopped_ns"]+1)
        late["binding"] = r.binding(late)
        empty = deepcopy(row["idle"])
        empty[3]["end"] = empty[3]["at"]
        for fault in (dict(resumed=late),dict(idle=empty),dict(idle=[None]*8),dict(resumed=None),dict(idle=[]),dict(resumed=row["server"])):
            with self.assertRaises(ValueError):
                r.interrupted(dict(row,**fault),traces,spec,plan)

    def test_absent_driver_during_interruption_is_not_a_reset(self):
        first = self.fixture[0]
        stopped = first["stopped_ns"]
        incomplete = dict(origin_ns=stopped+10,stopped_ns=stopped+100,status="incomplete",
                          started=first["finished"],finished=first["finished"])
        runs = [dict(observation=first),dict(observation=incomplete)]
        third = dict(deepcopy(first),origin_ns=stopped+200,started=first["finished"])
        with self.assertRaisesRegex(ValueError,"driver discontinuity"):
            r.continuity(runs,third)
        third["idle_start"]["driver"] = first["waves"][1]["after"]["driver"]
        r.continuity(runs,third)
        third["driver_pid"] += 1
        with self.assertRaisesRegex(ValueError,"changed driver"):
            r.continuity(runs,third)

    def test_missing_stream_and_duplicate_keys(self):
        with TemporaryDirectory() as folder:
            with self.assertRaises(ValueError):
                r.review(Path(folder),"d"*64)
            path = Path(folder)/"duplicate.json"
            data = b'{"i":1,"i":1}\n'
            path.write_bytes(data)
            with self.assertRaises(ValueError):
                r.document(path,r.digest(data))


if __name__ == "__main__":
    unittest.main()
