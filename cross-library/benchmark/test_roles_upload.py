"""Roster and receipt checks without socket traffic."""
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import roles_upload as capture


class RoleUploads(unittest.TestCase):
    def test_all_directed_pairs_and_controls(self):
        pairs = list(capture.u.plan())
        self.assertEqual(list(map(list,pairs)), capture.POLICY["pairs"])
        self.assertEqual(len(set(pairs)),30)
        active = [p for p in pairs if capture.u.ORIGIN not in p]
        self.assertEqual(len(active),20)
        self.assertEqual(sum("coaptic" not in p for p in active),12)
        self.assertTrue(all(a!=b for a,b in active))
        for i in range(2):
            self.assertEqual(Counter(p[i] for p in active),Counter({k:4 for k in capture.u.STACKS}))
        self.assertEqual(len(set(map(tuple,capture.POLICY["tags"]))),10)
        self.assertEqual(set(capture.MODES),{"stable","rotating"})

    def test_nested_durations_and_wall_clock(self):
        sample=dict(started="2026-12-16T09:46:42+00:00",finished="2026-12-16T09:46:44+00:00",
                    elapsed_ns=2_000_000_000,
                    uploads=[dict(elapsed_ns=1_000_000_000,blocks=[dict(ns=100_000)])],
                    isolation={"test":{"stable":dict(events=[dict(ns=1_000_000_000)])}})
        capture.check_time(sample)
        for changes in [dict(elapsed_ns=1),dict(elapsed_ns=1_999_999_999),dict(elapsed_ns=True),
                        dict(finished=sample["started"]),dict(finished="2026-12-16T09:46:45+00:00"),
                        dict(finished="2026-12-16T09:46:44")]:
            with self.assertRaises(ValueError):
                capture.check_time(dict(sample,**changes))

    def test_unique_files(self):
        data = dict(uploads=[{} for _ in range(30)],isolation={k:{m:{} for m in capture.MODES}
                                                              for k in capture.u.STACKS})
        self.assertEqual(len(dict(capture.files_for(data))),40)
        data["isolation"]["coaptic"].pop("rotating")
        with self.assertRaises(KeyError):
            list(capture.files_for(data))

    def test_forged_receipt_and_plan(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            capture.save(root/"record.json",dict())
            capture.save(root/"plan.json",dict())
            for meta, seal in [({},"0"*64),({"new":1},capture.digest(root/"record.json"))]:
                with self.assertRaisesRegex(ValueError,"different receipt or campaign"):
                    capture.verify(root,meta,seal)
