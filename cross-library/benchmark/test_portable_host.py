"""Reject loss of named tests even if a suite still reports OK."""
import unittest

import portable_host as host


class PortableHost(unittest.TestCase):
    def test_roster(self):
        expected={"python-interop":(24,276),"python-benchmark":(21,402),"python-esphome":(1,7),
                  "python-qualification":(12,46),"python-security-profile":(1,1)}
        for name,_,modules,tests in host.batches():
            n,t=expected.pop(name)
            self.assertGreaterEqual(len(modules),n)
            if name == "python-interop":
                self.assertIn("test_qblock_verified",modules)
            self.assertEqual(len(tests),t)
        self.assertEqual(expected,{})

    def test_new_interop_methods_cannot_be_swapped_at_constant_count(self):
        _,_,modules,wanted=next(batch for batch in host.batches() if batch[0]=="python-interop")
        self.assertEqual(len(host.QBLOCK_METHODS),11)
        self.assertLessEqual(host.QBLOCK_METHODS,wanted)
        def report(names):
            return ("".join(f"{x.rsplit('.',1)[1]} ({x}) ... ok\n" for x in sorted(names))
                    +f"-----------------------------\nRan {len(names)} tests in 0.1s\n\nOK\n")
        self.assertEqual(host.verify(modules,wanted,report(wanted)),
                         "b5821ce2157acb68d24417ad3861127e2258b47f189991cf808e6d1430a41271")
        for omitted in host.QBLOCK_METHODS:
            with self.assertRaises(ValueError):
                host.verify(modules,wanted,report(wanted-{omitted}|{"test_qblock_verified.NeverRan.placeholder"}))

    def test_no_empty_missing_or_substituted_module(self):
        old=["test_a.C.test_a","test_z.C.test_z"]
        for names in [("test_a",),("test_z",),("test_a","test_z","test_z")]:
            with self.assertRaises(ValueError):
                host.selection(names,old,{"test_z"})
        self.assertEqual(host.selection(["test_a","test_z","peer_tests"],old,{"test_z"}),
                         (("peer_tests","test_a"),{"test_a.C.test_a"}))

    def test_every_result_must_be_named(self):
        header="test_a (test_a.C.test_a) ... ok\n"
        end="-----------------------------\nRan 1 test in 0.1s\n\nOK\n"
        wanted={"test_a.C.test_a"}
        self.assertEqual(len(host.verify(["test_a"],wanted,header+end)),64)
        for modules,report in (
            (["test_a","test_empty"],header+end),
            (["test_a"],header+end.replace("Ran ","\t"+header+"Ran ")),
            (["test_a"],header+end.replace("OK"," ERROR\nOK")),
            (["test_a"],header+end.replace("OK","OK (skipped=1)\nOK")),
            (["test_a"],header.replace("C.","D.")+end),
            (["test_a"],header.replace("ok"," ERROR\nok")+end),
            (["test_a"],header.replace("ok","ok\nok")+end),
            (["test_a"],header.replace("ok","test_b (test_a.C.test_b) ... ok\nok")+end),
            (["test_a"],header.replace("test_a (","test_b (")+end),
            (["test_a"],header.replace("ok","FAIL\nok")+end),
            (["test_a"],header.replace("ok","skipped 'host'\nok")+end),
            (["test_a"],header.replace("ok","warning\nERROR\nok")+end),
            (["test_a"],header*2+end.replace("1 test","2 tests")),
            (["test_a"],header.replace("ok","skipped 'host'")+end.replace("OK","OK (skipped=1)")),
        ):
            with self.assertRaises(ValueError):
                host.verify(modules,wanted,report)
