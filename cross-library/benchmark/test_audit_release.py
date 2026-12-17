import tempfile
from pathlib import Path
import unittest

import audit_release
import archive_rehearsal as export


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
        for value in ("",sample.replace("6","0"),sample+sample,"  ERROR\n"+sample,"OK (skipped=1)\n"+sample,
                      sample.replace("OK","OK (skipped=1)"),sample.replace("OK","FAILED")):
            with self.assertRaises(ValueError):
                audit_release.verify_summary(value)

    def test_exact_private_export_roster(self):
        files=export.PRIVATE_VIEWS
        self.assertEqual(len(files),111)
        self.assertIn("early-comparisons.csv",files)
        self.assertTrue({"early-windows.csv","early-samples.csv","early-storage.csv","early-preflights.csv"}<=files)
        self.assertIn("driver-inputs.csv",files)
        self.assertTrue({"wait-windows.csv","wait-reads.csv","wait-frames.csv","wait-order.csv"}<=files)
        self.assertIn("combined-example.csv",files)
        self.assertIn("source-blocks.csv",files)
        self.assertTrue({"group-windows.csv","group-reads.csv","group-order.csv","group-storage.csv"}<=files)
        self.assertTrue({"boundary-trials.csv","boundary-steps.csv","boundary-packets.csv"}<=files)
        self.assertTrue({"rotation-windows.csv","rotation-samples.csv","rotation-controls.csv",
                         "rotation-storage.csv","rotation-preflights.csv"}<=files)
        self.assertTrue({"offset-cells.csv","offset-ops.csv","offset-rounds.csv","offset-deltas.csv"}<=files)
        self.assertTrue({"client-periods.csv","client-slots.csv","client-samples.csv"}<=files)
        self.assertTrue({"lifetime.csv","lifetime-periods.csv","lifetime-slots.csv"}<=files)
        self.assertTrue({"obligations.csv","related-slots.csv","host-packets.csv"}<=files)
        self.assertTrue({"lan-reads.csv","lan-groups.csv","lan-monitor.csv","lan-reboots.csv",
                         "loopback-faults.csv","loopback-packets.csv","earlier-uploads.csv"}<=files)
        good=dict.fromkeys(files,"f"*64)
        export.check_views(good,"f"*64)
        for name in files:
            altered=good.copy()
            del altered[name]
            with self.subTest(missing=name),self.assertRaises(ValueError):
                export.check_views(altered,"f"*64)
        for patch in ({"other.csv":"f"*64},{"matrix.json":"1"*64},{"matrix.md":False},{"lan-reads.csv":"f"*63}):
            with self.assertRaises(ValueError):
                export.check_views(good|patch,"f"*64)
        with self.assertRaises(ValueError):
            export.receipt_pairs([("index.html","a"*64),("index.html","b"*64)])

    def test_reopen_each_view_against_the_replay_receipt(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder)
            hashes={}
            for name in export.PRIVATE_VIEWS:
                data=name.encode()
                (root/name).write_bytes(data)
                hashes[name]=export.sha256(data).hexdigest()
            digest=hashes["matrix.json"]
            export.check_directory(root,hashes,digest)
            wrong=hashes|{"host-packets.csv":hashes["index.html"]}
            with self.assertRaisesRegex(ValueError,"digest mismatch"):
                export.check_directory(root,wrong,digest)
            (root/"unreviewed.csv").write_bytes(b"not in the replay")
            with self.assertRaisesRegex(ValueError,"directory roster"):
                export.check_directory(root,hashes,digest)

    def test_export_binds_launcher_and_strict_result(self):
        with tempfile.TemporaryDirectory() as temp:
            base=Path(temp)
            script=Path(export.__file__)
            (base/script.name).write_bytes(script.read_bytes())
            for name in ("audit_cases.py","audit_modules.txt","audit_methods.txt","audit_release.py","portable_host.py"):
                (base/name).write_bytes((script.parent/name).read_bytes())
            self.assertEqual(len(export.bound_launcher(base)),64)
            (base/"audit_methods.txt").write_bytes(b"other.method")
            with self.assertRaisesRegex(ValueError,"roster"):
                export.bound_launcher(base)
            (base/script.name).write_bytes(b"different launcher")
            with self.assertRaises(ValueError):
                export.bound_launcher(base)
        doc=dict(readiness="PARTIAL",qualification="NOT TESTED")
        good=[]
        jobs=export.audit_cases.schedule()
        for name,methods in jobs.items():
            good.extend([export.audit_cases.header(name,methods),f"Ran {len(methods)} tests in 0.033s"])
        good.append("Replay succeeded. Suite PARTIAL. Coaptic qualification NOT TESTED.")
        count=len(jobs[export.audit_cases.BENCH])
        for i in range(0,len(good)-1,2):
            def swap(new):
                return good[:i]+[new]+good[i+1:]
            for header in (good[i][:-64]+"0"*64, good[i].replace(" modules","0 modules"),good[(i+2)%(len(good)-1)]):
                self.assertFalse(export.strict_result(swap(header),3,doc))
        self.assertTrue(export.strict_result(good,3,doc))
        self.assertFalse(export.strict_result(good,0,doc))
        for conflict in (" FAILED","test_x (test_a.X.test_x) ... ERROR","OK (skipped=1)"):
            self.assertFalse(export.strict_result(good[:1]+[conflict]+good[1:],3,doc))
        for bad in ([],good[-2:],good[:-3]+good[-2:],good[:2]+good,good[2:4]+good[2:],
                    good[:-2]+[f"Ran {count-1} tests in 3.123s",good[-1]],
                    [good[0],"Ran 1 test in 0.004s"]+good[2:],good+good[-1:],
                    ["Portable python-interop 23 modules abc"]+good[1:],
                    good[:-1]+[good[-1].replace("PARTIAL","PASS")]):
            self.assertFalse(export.strict_result(bad,3,doc))
        good[-1]=good[-1].replace("PARTIAL","PASS")
        doc["readiness"]="PASS"
        self.assertTrue(export.strict_result(good,0,doc))
        self.assertFalse(export.strict_result(good,3,doc))
