"""Require two process readings per snapshot, even for interrupted attempts."""
import csv
from io import StringIO
import unittest

import current_ledger
import current_report
import pace_memory as memory
import pace_protocol as p
import pace_replay as replay


def window(spec, index, interrupted=False):
    def sample(n):
        start = (n+1)*p.SECOND
        server = dict(private=2048+1024*n, rss=4096+n, peak=65536, user=0, kernel=0, cycles=800+n)
        driver = dict(server, private=8192-256*n, rss=8192-n)
        return dict(at=start, end=start+100, server=server, driver=driver)
    obs = dict(spec=spec, driver_pid=1, server_pid=index+2, ports=list(range(1,spec["width"]+1)),
               server_port=5683, trace=f"{index:064x}", image=spec["actor"], phase="finished",
               process_ns=13*p.SECOND, ready_ns=128, warm_ns=256, primed=p.WARM, useful=p.COUNT,
               idle_start=sample(0), idle_end=sample(1), before=sample(2), offset_ns=3*p.SECOND+100,
               first=p.WARM+p.COUNT-spec["width"], samples=[sample(i) for i in range(3,10)],
               elapsed_ns=8*p.SECOND, after=sample(11), status="complete")
    if interrupted:
        del obs["after"], obs["elapsed_ns"]
        count=5*p.RATE+spec["width"]
        obs.update(phase="measurement", error="ValueError", reason="window time guard",
                   process_ns=16*p.SECOND, status="incomplete", useful=count, first=p.WARM+count,
                   samples=obs["samples"][:5])
    return dict(observation=obs, costs=None if interrupted else replay.costs(obs,4),
                traffic=dict(useful=obs["useful"]))


def fixtures():
    runs=[]
    for offset in (0,100):
        rows=[window(spec,offset+i,offset+i==38) for i,spec in enumerate(p.schedule())]
        runs.append(dict(windows=rows,plan=dict(inputs=dict(logical_cpus=4)),
                         receipt=dict(windows=[f"{offset+i:064x}" for i in range(100)])))
    return runs


class SampleTests(unittest.TestCase):
    def test_disjoint_counters_common_probe(self):
        groups=memory.analyze(fixtures())
        data=list(memory.export(groups))
        self.assertEqual(len(data),4400)
        self.assertEqual(len({(r["window_pointer"],r["endpoint"],r["phase"],r["planned_boundary"])
                              for r in data}),4400)
        self.assertEqual(data[10]["change_private_bytes"],9*1024)
        self.assertEqual(data[21]["change_private_bytes"],-9*256)
        self.assertIsNone(data[1]["change_private_bytes"])
        self.assertEqual(data[2]["change_private_bytes"],0)
        self.assertEqual(data[3]["pointer"],"#/paced/0/windows/0/observation/samples/0/server")
        self.assertEqual(data[2]["probe_start_ns"],-100)
        self.assertEqual(data[10]["probe_end_ns"],9*p.SECOND)
        probes=list(memory.overhead(groups))
        self.assertEqual(len(probes),200)
        self.assertEqual(probes[0]["interior_span_ns"],700)
        self.assertEqual(probes[0]["fraction_of_window"],700/(8*p.SECOND))
        self.assertEqual(probes[38]["interior_span_ns"],500)
        self.assertIsNone(probes[38]["fraction_of_window"])
        self.assertIsNone(probes[38]["window_ns"])

    def test_blank_missing_roles_are_not_zero_changes(self):
        groups=memory.analyze(fixtures())
        reader=csv.DictReader(StringIO(current_ledger.csv_text(list(memory.export(groups)))))
        missing=[r for r in reader if r["observed"]=="False"]
        self.assertEqual(len(missing),6)
        self.assertEqual({r["planned_boundary"] for r in missing},{"12288","14336","16384"})
        for r in missing:
            for k in ("private_bytes","working_set_bytes","change_private_bytes","verified_boundary",
                      "lifetime_peak_bytes","pointer","probe_end_ns","probe_start_ns"):
                self.assertEqual(r[k],"")
            self.assertEqual(r["window_pointer"],"#/paced/0/windows/38/observation")

    def test_flat_and_negative_changes_and_prefix_graph(self):
        groups=memory.analyze(fixtures())
        self.assertEqual(memory.bounds(groups,"server"),(0,1))
        self.assertEqual(memory.bounds(groups,"driver"),(-1,1))
        output=memory.render(groups,current_report.table)
        self.assertEqual(output.count('class="memory-series"'),400)
        self.assertEqual(output.count("<circle "),400*9-6)
        self.assertEqual(output.count("No observation"),6)
        self.assertEqual(output.count("Window 38 · Incomplete"),2)
        self.assertIn("65,536 lifetime peak",output)
        self.assertIn("-2,304 private change",output)
        self.assertIn("9 / 10","\n".join(memory.markdown(groups)))
        self.assertEqual(memory.plot([0]*9,(0,1)).count('cy="55.000"'),9)

    def test_reject_counter_and_schedule_substitutions(self):
        def reject(key, value):
            runs=fixtures()
            obs=runs[0]["windows"][0]["observation"]
            obs[key]=value
            with self.assertRaises(ValueError):
                memory.analyze(runs)
        reject("trace",f"{100:064x}")
        reject("spec",p.schedule()[1])
        reject("driver_pid",5000)
        reject("useful",100)
        runs=fixtures()
        runs[0]["windows"][0]["costs"]["driver"]["growth"]=0
        with self.assertRaises(ValueError):
            memory.analyze(runs)
        runs=fixtures()
        runs[0]["windows"][38]["observation"]["samples"].pop()
        with self.assertRaises(ValueError):
            memory.analyze(runs)


if __name__=="__main__":
    unittest.main()
