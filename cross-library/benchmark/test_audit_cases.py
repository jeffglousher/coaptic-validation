"""A passing count cannot replace an omitted, skipped or duplicated method."""
from io import StringIO
from pathlib import Path
import tempfile
import unittest

import audit_cases as audit


class ExecutionRoster(unittest.TestCase):
    def test_module_coverage(self):
        names=audit.baseline()
        modules={p.stem for p in audit.HERE.glob("test_*.py")}
        self.assertEqual({n.split(".")[0] for n in names},modules)
        self.assertEqual(list(names),sorted(names))
        self.assertEqual(audit.header(audit.BENCH,names),audit.header(audit.BENCH,names[::-1]))
        self.assertIn(self.id(),names)

    def test_family_receipt_is_required_even_after_a_clean_exit(self):
        from contextlib import redirect_stderr
        from subprocess import CompletedProcess
        from unittest.mock import patch

        names = ["test_a.Demo.test_kept"]
        receipt = audit.header(audit.BENCH, names)
        other = audit.header(audit.BENCH, ["test_a.Demo.test_swapped"])
        with patch("audit_process.checked_output") as child, redirect_stderr(StringIO()):
            for code, output in ((0, ""), (0, other), (1, receipt)):
                child.return_value = CompletedProcess([], code, output, "")
                with self.assertRaisesRegex(RuntimeError, "test receipt"):
                    audit.verified_family(audit.BENCH, names)
            child.return_value = CompletedProcess([], 0, receipt + "\n", "")
            self.assertEqual(audit.verified_family(audit.BENCH, names), receipt)

    def test_constant_count_substitution(self):
        original=["test_a.A.test_x","test_a.A.test_y"]
        swapped=["test_a.A.test_x","test_a.A.test_z"]
        for strict in (True,False):
            with self.assertRaisesRegex(ValueError,"test_y"):
                audit.reconcile(swapped,original,strict)
        audit.reconcile(original+swapped[-1:],original,False)
        with self.assertRaisesRegex(ValueError,"test_z"):
            audit.reconcile(original+swapped[-1:],original,True)
        self.assertNotEqual(audit.header(audit.BENCH,original),audit.header(audit.BENCH,swapped))

    def test_no_duplicate_or_empty_module(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder)
            for modules,methods in [
                ("test_a test_a","test_a.A.test_x"),
                ("test_a test_b","test_a.A.test_x"),
                ("test_a","test_a.A.test_x\ntest_a.A.test_x"),
                ("test_a","test_a.A.x"),
                ("test_a","test_a.A.test_x\nother.A.test_y"),
                ("test_a",""),
            ]:
                (root/"audit_modules.txt").write_text(modules,encoding="ascii")
                (root/"audit_methods.txt").write_text(methods,encoding="ascii")
                with self.assertRaises(ValueError):
                    audit.baseline(root)

    def trial(self,outcome):
        class Demo(unittest.TestCase):
            def runTest(self):
                if outcome=="skip":
                    self.skipTest("missing dependency")
                if outcome=="fail":
                    self.fail("failure")
                with self.subTest(value=1):
                    self.assertTrue(outcome!="failed subtest")
        case=Demo()
        runner=unittest.TextTestRunner(stream=StringIO(),resultclass=audit.Observed)
        return runner.run(case),[case.id()]

    def test_started_passed_stopped(self):
        result,names=self.trial("ok")
        self.assertEqual(audit.completed(result,names),names)
        class Demo(unittest.TestCase):
            def test_kept(self):
                pass
            test_dropped=test_kept

        case=Demo("test_kept")
        self.assertEqual(audit.identity(case),case.id())
        case.id=lambda:"test_a.Demo.test_missing"
        with self.assertRaisesRegex(ValueError,"misleading identity"):
            audit.identity(case)
        with self.assertRaisesRegex(ValueError,"aliased"):
            audit.identity(Demo("test_dropped"))

        class Unrelated(unittest.TestCase):
            test_kept=Demo.test_kept

        with self.assertRaisesRegex(ValueError,"aliased"):
            audit.identity(Unrelated("test_kept"))

        class Misleading(Demo):
            def __str__(self):
                return "test_missing (test_a.Demo.test_missing)"

        claim=Misleading("test_kept")
        self.assertIn(claim.id(),result.getDescription(claim))
        self.assertNotIn("test_missing",result.getDescription(claim))
        good=result.events
        for events in (good[:-1],good[1:],good*2,good[::-1],good[:1]+[("pass","another")]+good[2:]):
            result.events=events
            with self.assertRaises(ValueError):
                audit.completed(result,names)

    def test_skipped_failed_and_subtest(self):
        for verdict in ("skip","fail","failed subtest"):
            result,names=self.trial(verdict)
            with self.assertRaises(ValueError):
                audit.completed(result,names)
