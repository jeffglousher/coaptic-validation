"""Agreement of the interactive retention view, individual trial index and data exports."""
from copy import deepcopy
import unittest

import current_report as report
import current_ledger as ledger
import retention_view as view
from test_retention_replay import example


class RetentionView(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        runs = []
        for spec in view.policy.schedule():
            run = view.replay.analyze(*example(spec["sampled"],slot=spec["index"]))
            runs.append(run)
        info = dict(observer="x"*40,proof=dict(suite="a"*40,core="b"*40,package="c"*64))
        cls.data = dict(source_notes=view.retention_sources.notes(),plan=dict(inputs=info,policy=view.policy.POLICY,seed=99),finish=dict(runs=["z"*64]*10),runs=runs)

    def test_side_by_side_tables_and_exact_points(self):
        text = view.render(self.data,report.table)
        self.assertEqual(text.count('class="quiet-curve"'),40)
        self.assertEqual(text.count('class="retention-time"'),20)
        self.assertEqual(text.count("<circle "),360)
        self.assertEqual(text.count("CPU Unresolved"),40)
        self.assertEqual(text.count("Late replies 1"),20)
        self.assertIn("1 by verification",text)
        self.assertIn("1,024.00 KiB",text)
        self.assertIn("/retention/runs/9/windows/1",text)
        self.assertIn("Boundary probes only","\n".join(view.markdown(self.data)))
        self.assertEqual([view.index(r) for r in view.arm_runs(self.data,True)],[0,8,2,6,4])

    def test_source_review_is_distinct_and_complete(self):
        from current_explorer import library_revisions
        notes = self.data["source_notes"]
        self.assertEqual(set(notes),set(view.p.PEERS))
        self.assertEqual(len(list(view.source_rows(self.data))),5)
        self.assertIn("did not measure cache occupancy",view.render(self.data,report.table))
        for row in view.trials(self.data,ledger.entry):
            source = notes[row["server"]]
            self.assertEqual(library_revisions(row),[source["revision"]])
            self.assertIn(source["revision"],row["identities"])
            self.assertTrue(all(len(f["lf_sha256"])==64 for f in source["files"]))

    def test_export_and_trial_units(self):
        for i,trial in enumerate(view.trials(self.data,ledger.entry)):
            self.assertTrue(trial["sample"].startswith(f"Trial {i:02} · "))
        rows = list(view.windows(self.data))
        self.assertEqual(len(rows),20)
        self.assertEqual(len({r["wire_sha256"] for r in rows}),20)
        self.assertEqual(sum(r["late"] for r in rows),20)
        self.assertEqual(sum(r["interior_probes"] for r in rows),70)
        self.assertEqual(len(list(view.probes(self.data))),420)
        self.assertTrue(all(r["driver_cpu_ns_per_reply"] is None for r in rows))
        trials = list(view.trials(self.data,ledger.entry))
        self.assertEqual(len(trials),10)
        self.assertEqual(len({r["pointer"] for r in trials}),10)
        self.assertTrue(all(r["verdict"] == "DIAGNOSTIC" and not r["client"] for r in trials))
        self.assertEqual(len([r for r in trials if r["coaptic_core"]]),2)
        with self.assertRaises(ValueError):
            view.check(self.data)

    def test_interrupted_process_carries_no_cost_or_grade(self):
        data = deepcopy(self.data)
        run = data["runs"][0]
        run.update(windows=[],changes=None,open=[dict(window=1,state="requires review",unobserved=120),
                                              dict(window=2,state="not reached",unobserved=16384)])
        html = view.render(data,report.table)
        self.assertIn("16,384 unobserved",html)
        self.assertEqual(html.count("<circle "),324)
        self.assertEqual(list(view.trials(data,ledger.entry))[0]["verdict"],"PARTIAL")
        self.assertIn("Unverified prefix","\n".join(view.markdown(data)))
        from unittest.mock import patch
        stages = view.deadline_stages
        with patch.object(stages,"PACED_PIN",stages.fingerprint([[],[]])):
            doc = dict(paced=[dict(windows=[])]*2,deadline_stages=[[],[]],retention=data)
            rows = list(stages.export(doc))
            self.assertEqual(len(rows),20)
            self.assertIsNone(rows[0]["late"])
            self.assertEqual((rows[0]["unverified"],rows[0]["unobserved"]),(16264,120))
            stage_view = stages.render(doc,report.table)
            self.assertIn("16,264",stage_view)
            self.assertEqual(stage_view.count("Trace SHA-256"),20)
            self.assertEqual(stage_view.count("No deadline credit"),2)
            self.assertIn("#/retention/runs/0/open/0",stage_view)
            self.assertIn("16,504"," ".join(stages.markdown(doc)))
        records = list(view.windows(data))
        self.assertTrue(all(r["useful"] is None and r["driver_cpu_ns_per_reply"] is None for r in records[:2]))
        self.assertEqual(len(records),20)
        self.assertEqual(len(list(view.probes(data))),364)

    def test_empty_probes_have_the_same_header(self):
        rows = list(view.probes(self.data))
        self.assertEqual(list(rows[0]),view.PROBE_FIELDS)
        self.assertEqual(ledger.csv_text([],view.PROBE_FIELDS),ledger.csv_text(rows).splitlines()[0]+"\n")

    def test_no_copied_active_timing_across_campaigns(self):
        stages = view.deadline_stages
        t = self.data["runs"][0]["windows"][1]["traffic"]
        for key in ("active","timing"):
            item = dict(active="x"*64,timing="b"*64)
            item[key] = t[key]
            doc = dict(paced=[],deadline_stages=[[item]],retention=self.data)
            with self.assertRaisesRegex(ValueError,"copied timing history"):
                stages.verify_histories(doc)

    def test_material_margin_has_direction(self):
        self.assertEqual(view.change(dict(bytes=0,material=False)),"0")
        self.assertEqual(view.change(dict(bytes=1048576,material=False)),"+1,024")
        self.assertEqual(view.change(dict(bytes=-1048577,material=True)),"-1,024.0009765625*")


if __name__ == "__main__":
    unittest.main()
