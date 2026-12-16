"""The GET, host and historical populations keep their own verdicts and rosters."""
from collections import Counter
from copy import deepcopy
import unittest

import current_ledger as ledger
import current_report
import response_view as view
from response_view import ev,rules
import test_response_rules as fixture


def sample():
    plan = dict(nonce=fixture.NONCE,servers=dict(suite="suite",core="core",package="wheel",
        versions={s:"version" for s in view.SERVERS},images={s:"image" for s in view.SERVERS}))
    rows = []
    for spec in rules.schedule():
        row = fixture.pass_row(spec)
        item = row["sockets"][8]["group"][0]
        item["rx"] = []
        row["results"] = ev.capture.grade(spec,fixture.NONCE,row)
        rows.append(row)
    raw = dict(plan=plan,rows=rows,started="",finished="",begin=1,end=2,freeze="plan")
    return dict(acquisition=ev.sanitize(raw),local=[],past=[])


class Projection(unittest.TestCase):
    def test_observation_slots(self):
        data = sample()
        rows = list(view.trials(data,{},ledger.entry))
        csv = list(view.export(data))
        self.assertEqual(len(rows),400)
        self.assertEqual(len({r["pointer"] for r in rows}),400)
        self.assertEqual([r["pointer"] for r in rows],[r["pointer"] for r in csv])
        self.assertEqual(Counter(r["verdict"] for r in rows),{"PASS":390,"PARTIAL":10})
        self.assertTrue(all(r["role"]=="server" and not r["client"] for r in rows))
        self.assertTrue(all((r["server"]=="coaptic")==bool(r["coaptic_core"]) for r in rows))
        self.assertEqual({r["server"] for r in rows},set(view.SERVERS))
        self.assertEqual(rows[8]["verdict"],"PARTIAL")
        self.assertIn("Silence",rows[8]["actual"])
        self.assertIn("not prove",rows[8]["expected"])
        self.assertNotIn("client",str(data["acquisition"]["rows"][0]["events"]))
        self.assertNotIn("source",str(data["acquisition"]["rows"][0]["events"]))
        html = view.render(data,current_report.table)
        self.assertEqual(html.count("<summary>"),400)
        self.assertEqual(html.count("Server run trace SHA-256"),400)
        self.assertNotIn("Pass trace",html)
        self.assertIn("GET /missing","\n".join(view.markdown(data)))
        data["acquisition"]["rows"].pop()
        with self.assertRaises(ValueError):
            view.render(data,current_report.table)

    def test_summary_only_history(self):
        data = sample()
        data["past"] = ev.past()
        old = [r for r in view.trials(data,{},ledger.entry) if r["campaign"]==view.OLD]
        self.assertEqual(len(old),6)
        self.assertEqual(len({r["coaptic_core"] for r in old}),2)
        self.assertTrue(all(r["verdict"]=="PARTIAL" and "passed" in r["actual"] for r in old))
        self.assertEqual({(r["case_index"],r["coverage_index"]) for r in data["past"]},
                         {(77,109),(78,110),(87,123)})

    def test_named_jobs_do_not_disappear_or_duplicate(self):
        jobs = {}
        for key,count in ev.COUNTS.items():
            cases = [f"no_response_{i}" for i in range(count)]
            jobs[key] = dict(results=dict(owners=dict(coaptic="unit"),units=dict(
                unit=dict(passed=cases,failed=[],skipped=[]))),run=dict(sha256="run"),list=dict(sha256="list"))
        self.assertEqual(len(ev.select(dict(jobs=jobs))),159)
        for mutation in ("omitted","duplicated","failed","skipped"):
            changed = deepcopy(jobs)
            unit = changed["core-minimal"]["results"]["units"]["unit"]
            previous = unit["passed"].pop()
            if mutation=="duplicated":
                unit["passed"].append(unit["passed"][0])
            elif mutation in ("failed","skipped"):
                unit[mutation].append(previous)
            with self.assertRaises(ValueError):
                ev.select(dict(jobs=changed))
