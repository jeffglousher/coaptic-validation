"""The provider's parent package success alone must never award a case."""
from copy import deepcopy
import unittest

import provider_vectors as subject


def fixture():
    job = dict(args=subject.command("oscore"),events=[["start","",None]],exit=0)
    for name,subcases in subject.EXPECTED["oscore"].items():
        job["events"].append(["run",name,None])
        for suffix in subcases:
            key=name+"/"+suffix
            job["events"].extend([["run",key,None],["pass",key,0]])
        job["events"].append(["pass",name,0])
    job["events"].append(["pass","",0])
    job["events_sha256"]=subject.commitment(job["events"])
    return job


class Providers(unittest.TestCase):
    def test_every_result_is_required(self):
        original=fixture()
        self.assertEqual(len(subject.replay("oscore",original)),11)
        for index in range(len(original["events"])):
            trial=deepcopy(original)
            del trial["events"][index]
            trial["events_sha256"]=subject.commitment(trial["events"])
            with self.assertRaises(ValueError):
                subject.replay("oscore",trial)

    def test_skip_duplicate_cache_and_false_parent(self):
        for replacement in ("skip","run","fail"):
            job=fixture()
            job["events"][3][0]=replacement
            job["events_sha256"]=subject.commitment(job["events"])
            with self.assertRaises(ValueError):
                subject.replay("oscore",job)
        job=fixture()
        job["args"].remove("-count=1")
        with self.assertRaises(ValueError):
            subject.replay("oscore",job)

    def test_serial_bounds_and_commitment(self):
        trial=fixture()
        trial["events_sha256"]="0"*64
        with self.assertRaises(ValueError):
            subject.replay("oscore",trial)
        trial=fixture()
        trial["events"][3][2]=119
        trial["events_sha256"]=subject.commitment(trial["events"])
        with self.assertRaisesRegex(ValueError,"child time"):
            subject.replay("oscore",trial)
        events=[["start","",None],["run","TestTrace2",None],["run","TestTrace1",None],
                ["pass","TestTrace1",0],["pass","TestTrace2",0],["pass","",0]]
        with self.assertRaisesRegex(ValueError,"parallel"):
            subject.replay("edhoc",dict(args=subject.command("edhoc"),events=events,
                                          exit=0,events_sha256=subject.commitment(events)))

    def test_actual_failure(self):
        job=fixture()
        for event in job["events"]:
            if event[1] in ("TestKeyDerivationVectors/C.1.1","TestKeyDerivationVectors","") and event[0]=="pass":
                event[0]="fail"
        job["exit"]=1
        job["events_sha256"]=subject.commitment(job["events"])
        rows=subject.replay("oscore",job)
        self.assertEqual([r["rfc"] for r in rows if r["status"]=="FAIL"],["8613#appendix-C.1.1"])
