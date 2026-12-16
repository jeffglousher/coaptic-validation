"""Independent substitution tests for the current upload profile."""
from copy import deepcopy
import tempfile
import unittest

import current_upload as x


class CurrentUpload(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = x.original()
        x.verify_wire(cls.base)

    def test_digest_precedes_grading(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = x.Path(tmp)
            (folder/"record.json").write_bytes(b"{}")
            with self.assertRaisesRegex(ValueError, "different upload"):
                x.verify(folder, None, "0"*64)

    def test_reject_residue_and_unconfirmed_diagnostic(self):
        row = deepcopy(self.base["uploads"][0])
        self.assertEqual(row["result"]["status"], "PASS")
        row["blocks"][0]["rejected"] = True
        with self.assertRaisesRegex(ValueError, "rejected"):
            x.shape(row)
        del row["blocks"][0]["rejected"]
        row["receipt"]["diagnostic"] = "other diagnostic"
        with self.assertRaisesRegex(ValueError, "diagnostic"):
            x.shape(row)

    def test_reject_premature_empty_ack_timeout(self):
        record = deepcopy(self.base)
        trial = record["isolation"]["libcoap"]["stable"]
        trial["events"][16]["ns"] = 1
        with self.assertRaisesRegex(ValueError, "timeout"):
            x.verify_wire(record)

    def test_wrong_peer_or_missing_compiler(self):
        record = deepcopy(self.base)
        record["hashes"]["go-coap"] = record["hashes"]["libcoap"]
        with self.assertRaisesRegex(ValueError, "changed peer"):
            x.check_peers(record)
        with self.assertRaisesRegex(ValueError, "missing compiler"):
            x.build_proof(b'{"reason":"build-finished","success":true}\n', "C:/src", "D:/tmp")

    def test_reviewed_capture_keeps_its_driver_and_external_seal(self):
        suite, core = x.REVIEWED_SOURCE
        data = dict(suite=suite, core=core)
        self.assertEqual(x.acquisition_driver(data, x.REVIEWED_RECEIPT), x.REVIEWED_DRIVER)
        with self.assertRaisesRegex(ValueError, "replaced reviewed"):
            x.acquisition_driver(data, "0"*64)

    def test_interval_copy_boundary_for_all_peers(self):
        for size in (16, 37):
            base = [{"ns": i*100} for i in range(size)]
            for matching in range(0, size+1):
                other = [dict(ns=e["ns"] + (i >= matching)) for i, e in enumerate(base)]
                record = {"uploads": [{"blocks": base}], "isolation": {"actor": {"mode": {"events": other}}}}
                if matching * 4 >= 3 * size:
                    with self.assertRaisesRegex(ValueError, "copied intervals"):
                        x.independent_intervals(record)
                else:
                    x.independent_intervals(record)

    def test_single_interval_edit_does_not_make_a_new_trial(self):
        for src, dst in ((1, 7), (10, 12)):
            record = deepcopy(self.base)
            a, b = (record["uploads"][i] for i in (src, dst))
            replacement = deepcopy(a)
            replacement.update({k: b[k] for k in ("server", "client", "binaries")})
            replacement["blocks"][0]["ns"] += 1
            record["uploads"][dst] = replacement
            with self.assertRaisesRegex(ValueError, "copied intervals"):
                x.verify_wire(record)
