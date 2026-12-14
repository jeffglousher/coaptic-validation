"""Regression checks on archived job inventories, negative results and cross-checks."""
from copy import deepcopy
import unittest

import candidate_host as host
import release_progress as release


class Host(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        raw = (release.ROOT/(host.KEY+".json")).read_bytes()
        cls.doc = release.pinned(host.KEY,raw)
        cls.base = release.load_release()

    def test_rosters_and_trials(self):
        c = host.view(self.doc,self.base)
        self.assertEqual((len(c["jobs"]),len(c["rows"]),len(c["trials"])),(30,88,42))
        self.assertEqual(c["counts"],dict(enginePassed=52,appPass=138,appSkip=39,appFail=0,matched=True))
        self.assertEqual(sum(r["n"] for p in self.doc["receipt"]["jobs"]["dogfood-oscore"]["timings"]["pairs"]
                             for r in p["series"] if r["label"].startswith("OSCORE ")),16)
        self.assertEqual(sum(c["admission"]["protected_completions_per_owner"]),70)
        self.assertEqual([x["name"] for x in c["jobs"]][:3],["engine","app","admission"])
        for j in c["jobs"]:
            self.assertEqual(len(j["log"]),64)

    def test_omissions_and_substitutions(self):
        for edit in (
            lambda j: j.pop("idle"),
            lambda j: j["peers"]["passed"].pop(),
            lambda j: j["app"]["pairs"].pop(),
            lambda j: j["embassy"]["passed"].__setitem__(0,j["embassy"]["passed"][1]),
            lambda j: j["core-all"].update(passed=list(host.ACK)),
            lambda j: j["fixed"]["passed"].clear(),
            lambda j: j["admission"].update(failed=["other"],exit=101),
            lambda j: j["durable"].update(blocked="missing"),
            lambda j: j["dogfood"]["timings"].update(observe_collected=0),
            lambda j: j["dogfood-oscore"]["timings"].update(timeout_ms=1),
            lambda j: j["engine"]["units"].reverse(),
            lambda j: j["engine"].update(stderr="unexpected"),
            lambda j: j["idle"].update(log_sha256="0"*64),
        ):
            with self.subTest(line=edit.__code__.co_firstlineno):
                doc = deepcopy(self.doc)
                edit(doc["receipt"]["jobs"])
                with self.assertRaises(ValueError):
                    host.verify(doc,self.base)

    def test_source_and_work(self):
        for edit in (
            lambda d: d.update(suite="1"*40),
            lambda d: d["summary"].__setitem__(-1,71),
            lambda d: d["admission"].update(budget_refusals=0),
            lambda d: d["rebuilt"]["engine"].pop(),
            lambda d: d["receipt"]["packages"].pop(),
            lambda d: d["receipt"]["durable"]["core"].update(inputs=[]),
            lambda d: d["receipt"].update(rustc=d["receipt"]["rustc"]+"\nhost: other"),
            lambda d: d["receipt"].update(finished=d["receipt"]["started"]),
            lambda d: d["receipt"]["source"]["suite"]["prepared_checkpoint"]["verification"].update(native_active=True),
            lambda d: d["receipt"]["source"]["suite"]["prepared_checkpoint"]["locks"].pop("fuzz/Cargo.lock"),
        ):
            with self.subTest(line=edit.__code__.co_firstlineno):
                doc = deepcopy(self.doc)
                edit(doc)
                with self.assertRaises(ValueError):
                    host.verify(doc,self.base)

    def test_recheck(self):
        key = "esphome-recheck-1"
        raw = (release.ROOT/(key+".json")).read_bytes()
        doc = release.pinned(key,raw)
        self.assertEqual(host.verify_retry(doc,self.doc)["passed"],42)
        for edit in (lambda r:r["passed"].pop(),lambda r:r.update(versions="3.13.15 2026.9.1"),
                     lambda r:r.update(exit=1),lambda r:r.update(log_sha256="0"*64)):
            changed = deepcopy(doc)
            edit(changed["result"])
            with self.assertRaises(ValueError):
                host.verify_retry(changed,self.doc)

    def test_per_binary_checks(self):
        one = "running 1 test\ntest repeated ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n"
        self.assertEqual(len(host.rust_units(one+one)),2)
        for text in (one.replace("1 test","0 tests")+one.replace("1 test","2 tests"),
                     one.replace("1 passed","0 passed")+one.replace("1 passed","2 passed"),
                     one.replace("ok.","FAILED."),one.replace("... ok","... ignored")):
            with self.assertRaises(ValueError):
                host.rust_units(text)


if __name__=="__main__":
    unittest.main()
