"""Historical outcomes stay tied to the correct job, test occurrence, role and source."""
from collections import Counter
from copy import deepcopy
import unittest
from unittest.mock import patch

import current_ledger
import current_report as report
import earlier_host as old
import host_labels
import storage_view


class EarlierHost(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # The candidate archive is portable. Private later inputs are checked in the release replay.
        with patch.object(host_labels,"compare",return_value=([],[])):
            cls.record=old.collect(report.BASE,report.PIN,[])
        cls.prior=cls.record["earlier_host"]
        cls.record["plug"]=dict(rows=cls.prior["rows"],plan=dict(suite="stub",core="stub"))

    def test_job_exception_and_repeat(self):
        trials=list(old.trials(self.record,current_ledger.entry))
        self.assertEqual(len(trials),278)
        self.assertEqual(len({e["pointer"] for e in trials}),278)
        jobs=[e for e in trials if e["campaign"]==old.JOBS]
        self.assertEqual(Counter(e["verdict"] for e in jobs),{"PASS":22,"PARTIAL":8,"FAIL":1})
        self.assertEqual(jobs[27]["case"],"python-esphome")
        self.assertEqual(jobs[27]["verdict"],"FAIL")
        self.assertEqual(jobs[30]["case"],"esphome-recheck")
        self.assertEqual(jobs[30]["verdict"],"PASS")
        self.assertIn(old.RETRY,jobs[30]["evidence"])
        rows=list(old.names(self.prior))
        self.assertEqual(Counter(r["outcome"] for r in rows),{"passed":9423,"skipped":30,"failed":1})
        self.assertEqual(len(set(r["pointer"] for r in rows)),9454)
        repeated=[r for r in rows if r["occurrence"]>1]
        self.assertEqual([r["profile"] for r in repeated],["peers"]*3)
        for r in rows:
            job=self.prior["jobs"][r["job"]]
            self.assertEqual(r["test"],job[r["outcome"]][r["index"]])

    def test_schedule_and_smoke_boundaries(self):
        slots=list(old.slots(self.prior,self.record["plug"]))
        self.assertEqual(len(slots),265)
        self.assertEqual(Counter(x["original"] for x in slots),
                         {"NOT TESTED":68,"NOT APPLICABLE":7,"PASS":190})
        self.assertEqual(len(set(r["earlier"] for r in slots)),265)
        self.assertEqual(len(set(r["later"] for r in slots)),265)
        trials=list(old.trials(self.record,current_ledger.entry))
        self.assertEqual(sum(t["campaign"]==old.SMOKE for t in trials),3)
        self.assertFalse(any(t["role"]=="link" for t in trials))
        for r in slots:
            if r["column"]:
                pair=self.prior["app"][int(r["source"].rsplit("/",1)[1])]
                self.assertNotEqual(pair[0],"CORE_01")
                self.assertEqual(pair[1:3],[r["case"],r["role"]])
            elif r["original"]=="PASS":
                self.assertEqual(self.prior["engine"][int(r["source"].rsplit("/",1)[1])],r["case"])
        for i in (0,58,87):
            bad=deepcopy(self.record["plug"])
            bad["rows"][i]["id"]="different"
            with self.assertRaises(ValueError):
                list(old.slots(self.prior,bad))
        bad=deepcopy(self.record["plug"])
        bad["rows"][87]["cells"][1]=["PASS","invented link"]
        with self.assertRaises(ValueError):
            list(old.slots(self.prior,bad))

    def test_exact_filename_refs(self):
        files=dict(files=self.prior["files"])
        mock=[dict(pointer=str(i),evidence="extended/"+file+"#/rows/1 · "+file)
              for i,file in enumerate(files["files"])]
        links=list(old.backlinks(files,mock))
        self.assertEqual(len(links),51)
        self.assertTrue(all(r["citing_rows"]==1 for r in links))
        for prefix,extra in [("other-",""),("",".copy")]:
            bad=deepcopy(mock)
            bad[0]["evidence"]=prefix+next(iter(files["files"]))+extra
            with self.assertRaises(ValueError):
                list(old.backlinks(files,bad))

    def test_storage_totals_and_reuse(self):
        data=self.record["storage"]
        rows=list(storage_view.rows(data))
        self.assertEqual(len(rows),8)
        self.assertEqual(len(list(storage_view.totals(data))),4)
        for r in rows:
            repeat=rows[r["repeat_index"]]
            self.assertEqual(repeat["repeat_index"],r["index"])
            self.assertEqual(repeat["image"],r["image"])
            self.assertEqual(r["scoped_total"],r["server_app"]+r["client_app"]+2000+2001)
            self.assertEqual(r["client_app"],r["client_remainder"]+r["client_bound_transport_in_app"])
            self.assertEqual(r["scratch_in_each_transport"],1153)
            self.assertIs(r["unchanged"],True)
            self.assertEqual((r["available"],r["required"]),(1999,2000))
        self.assertEqual(rows[0]["scoped_total"]-rows[2]["scoped_total"],64)
        self.assertEqual(rows[0]["server_app"]-rows[2]["server_app"],32)
        for field,value in [("scoped_total",55433),("scoped_total",56529)]:
            bad=deepcopy(data)
            bad["record"]["rows"][0]["observation"]["bytes"][field]=value
            with self.assertRaises(ValueError):
                list(storage_view.rows(bad))

    def test_altered_projection(self):
        for field in ("skipped","passed","failed"):
            doc=deepcopy(self.record)
            doc["local_jobs"]=[]
            doc["earlier_host"]["jobs"][0][field].append("invented")
            with patch.object(old,"collect",return_value=self.record),self.assertRaises(ValueError):
                old.check(doc,report.BASE,report.PIN)
        for source in ("pin","summary","record"):
            doc=deepcopy(self.record)
            doc["local_jobs"]=[]
            doc["storage"][source]=None
            with patch.object(old,"collect",return_value=self.record),self.assertRaises(ValueError):
                old.check(doc,report.BASE,report.PIN)

    def test_label_multiplicity(self):
        def unit(name):
            return dict(owner=name,passed=["same"],failed=[],listed_as={})
        local=[dict(profile=str(i),source="Features",units=[unit("x"),unit("y")],suite="s",core="c")
               for i in range(16)]
        data=dict(earlier_host=dict(suite="initial",core="initial"),local_jobs=local)
        records=[dict(test="same",profile=str(i)) for i in range(16) for _ in range(2)]
        summary,changed=host_labels.compare(data,records)
        self.assertEqual([r["shared"] for r in summary],[2]*16)
        self.assertEqual([r["difference"] for r in changed],["repeated"]*16)
        with self.assertRaises(ValueError):
            host_labels.compare(data,records[2:])
        local[0]["units"][0]["passed"]=["another"]
        summary,changed=host_labels.compare(data,records)
        self.assertEqual(summary[0]["shared"],1)
        self.assertEqual(summary[0]["earlier_only"],1)
        self.assertEqual(summary[0]["later_only"],1)
