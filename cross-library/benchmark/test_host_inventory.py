"""Challenge roster joins and prevent a missing target or blocked job from earning credit."""
from copy import deepcopy
import unittest

import current_report
import host_inventory as inv
import host_inventory_view as view


def fixture():
    def unit(owner,names,failures=()):
        return dict(owner=owner,passed=names,failed=list(failures),listed_as={},executable_label="launch")
    def job(profile,units,blocked=False):
        return dict(profile=profile,source="Features",core="c",suite="s",units=units,blocked=blocked,
                    prepared=None,commands={"list":["list"],"run":["run"]},features=[],
                    listing=dict(exit=0,sha256="list"),run=dict(exit=0,sha256="run"),
                    original_error=None,receipt="seal")
    jobs=[job("core-all",[unit("a",["x","z"]),unit("b",["x"])]),
          job("core-std",[unit("a",["z"],["y"]),unit("b",[])]),
          job("fixed",[unit("c",["x"])]),job("admission",[],True)]
    return dict(local_jobs=jobs,related=[dict(target="a",case="C",tests=[dict(name="x")])],
                methods=dict(local=[dict(profile="core-all",owner="a",name="x")]),
                contracts=dict(local=[]),response=dict(local=[]))


class Reconcile(unittest.TestCase):
    def test_coverage_is_by_owner_and_targeted_profile(self):
        doc=fixture()
        rows=list(inv.roster(doc))
        self.assertEqual(len(rows),9)
        self.assertEqual(sum(bool(r["execution"]) for r in rows),6)
        self.assertEqual(sum(r["empty_target"] for r in rows),1)
        self.assertEqual([r["test"] for r in rows if r["status"]=="FAIL"],["y"])
        self.assertEqual([(r["job"],r["owner"],r["trial"],r["related_cases"]) for r in rows if r["trial"]],
                         [(0,"a","#/methods/local/0","C")])
        self.assertEqual([r["owner"] for r in rows if r["related_cases"]],["a"])
        self.assertFalse(any(r["job"]==3 for r in rows))
        for r in rows:
            if r["status"]==inv.NO_LIST:
                self.assertFalse(r["trial"] or r["execution"] or r["listed_as"])
        self.assertEqual([r["status"] for r in inv.receipts(doc["local_jobs"])],
                         ["PASS","PASS","FAIL","EMPTY","PASS","BLOCKED"])
        self.assertEqual(list(view.totals(doc["local_jobs"],rows))[-1][-5:],["BLOCKED","—","—","—","—"])
        self.assertIn('data-status="NOT LISTED"',view.listing(doc["local_jobs"],rows,current_report.table))

    def test_not_a_match_in_another_profile_or_attempt(self):
        doc=fixture()
        doc["local_jobs"][1]["source"]="Host adapters"
        rows=list(inv.roster(doc))
        self.assertFalse(any(r["status"]==inv.NO_LIST for r in rows))
        doc["contracts"]=deepcopy(doc["methods"])
        with self.assertRaisesRegex(ValueError,"duplicated"):
            inv.linked(doc)
        with self.assertRaisesRegex(ValueError,"modified"):
            inv.check(doc)

    def test_reject_copied_and_missing_executions(self):
        unit=dict(passed=["abc"],failed=[],skipped=[])
        r=dict(owners={"target":"launch"},units={"launch":unit},passed=1,failed=0)
        listing={"launch":["abc: test"]}
        self.assertEqual(len(inv.units(r,listing,{"target":True})),1)
        for mutation in [dict(passed=[]),dict(passed=["abc","abc"]),dict(skipped=["missing"]),
                         dict(failed=["abc"]),dict(passed=["substitute"])]:
            changed=dict(r,units={"launch":dict(unit,**mutation)})
            with self.assertRaises(ValueError):
                inv.units(changed,listing,{"target":True})
        with self.assertRaises(ValueError):
            inv.units(r,listing,{"target":False})
        with self.assertRaises(ValueError):
            inv.units(dict(r,owners={"target":"launch","other":"launch"}),listing,{"target":True,"other":True})
        with self.assertRaises(ValueError):
            inv.units(dict(r,passed=2),listing,{"target":True})
        with self.assertRaises(ValueError):
            inv.units(r,{"launch":["abc: test","abc: test"]},{"target":True})

    def test_keep_original_listing_when_libtest_decorates_name(self):
        unit=dict(passed=["example - compile fail"],failed=[],skipped=[])
        r=dict(owners={"doc":"exe"},units={"exe":unit},passed=1,failed=0)
        observed=inv.units(r,{"exe":["example: test"]},{"doc":True})[0]
        self.assertEqual(observed["listed_as"],{"example - compile fail":"example"})
        with self.assertRaises(ValueError):
            inv.units(r,{"exe":["unrelated: test"]},{"doc":True})

    def test_failed_attempt_cannot_fill_a_missing_listing(self):
        doc=fixture()
        doc["local_jobs"][0]["units"][0]["failed"]=["x"]
        with self.assertRaises(ValueError):
            inv.occurrences(doc["local_jobs"])
        doc=fixture()
        doc["local_jobs"][1]["blocked"]=True
        with self.assertRaisesRegex(ValueError,"invented"):
            list(view.totals(doc["local_jobs"],list(inv.roster(doc))))


if __name__=="__main__":
    unittest.main()
