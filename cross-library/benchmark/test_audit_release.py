import tempfile
from pathlib import Path
import unittest

import audit_release


class ReleaseSelection(unittest.TestCase):
    def test_new_modules_are_included_and_missing_modules_fail(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder)
            (root/"audit_modules.txt").write_text("test_original\n",encoding="ascii")
            for file in ("test_original","test_recent","another_tests","helper"):
                (root/(file+".py")).touch()
            self.assertEqual(audit_release.benchmark_modules(root),
                             ("another_tests","test_original","test_recent"))
            (root/"test_original.py").unlink()
            with self.assertRaisesRegex(ValueError,"test_original"):
                audit_release.benchmark_modules(root)

    def test_no_credit_for_skips_or_empty_runs(self):
        sample="......\n------\nRan 6 tests in 0.5s\n\nOK\n"
        self.assertEqual(6,audit_release.verify_summary(sample))
        for value in ("",sample.replace("6","0"),sample+sample,
                      sample.replace("OK","OK (skipped=1)"),sample.replace("OK","FAILED")):
            with self.assertRaises(ValueError):
                audit_release.verify_summary(value)
