"""Offline synthetic Go event streams. The collector subprocess is always mocked."""
from copy import deepcopy
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import plgd_vectors as v


def job():
    events = [["start", v.PACKAGE, "", None]]
    for index in (1, 0, 2, 3, 4, 5, 6, 7):
        name = v.NAMES[index]
        events.extend([["run", v.PACKAGE, name, None], ["pass", v.PACKAGE, name, 0]])
    events.append(["pass", v.PACKAGE, "", 0.031])
    return dict(args=v.command(), exit=0, wall_ns=100_000_000, events=events,
                events_sha256=v.commitment(events))


def replay(data):
    data["events_sha256"] = v.commitment(data["events"])
    return v.verify(data)


def collect(data, output=(), stderr=b""):
    rows = []
    for action, pkg, test, elapsed in data["events"]:
        row = dict(Action=action, Package=pkg)
        if test:
            row["Test"] = test
        if elapsed is not None:
            row["Elapsed"] = elapsed
        rows.append(row)
    rows[-1:-1] = output
    stdout = b"".join(json.dumps(row).encode()+b"\n" for row in rows)
    proc = SimpleNamespace(stdout=stdout, stderr=stderr, returncode=data["exit"])
    with patch.object(v.subprocess, "run", return_value=proc) as run, \
         patch.object(v, "perf_counter_ns", side_effect=[10, 100_000_010]):
        result = v.collect(Path("go"), Path("module"), {})
        run.assert_called_once_with(["go", *v.command()], cwd=Path("module"), env={},
                                    capture_output=True, timeout=v.TIMEOUT)
        return result


class Vectors(unittest.TestCase):
    def test_scoped_and_redacted(self):
        data = job()
        record = collect(data, [dict(Action="output", Package=v.PACKAGE, Output="private test text")])
        self.assertEqual(record, data)
        rows = v.verify(record)
        self.assertEqual([r["rfc"] for r in rows],
                         ["8613#appendix-C."+str(i)+(".1" if i < 4 else "") for i in range(1, 9)])
        self.assertEqual(len(set(r["id"] for r in rows)), 8)
        self.assertTrue(all(r["status"] == "PASS" and r["scope"] for r in rows))
        self.assertIn("Client", rows[0]["scope"])
        self.assertNotIn("private test text", json.dumps(record))

    def test_missing_duplicate_interleaved_or_skipped(self):
        for i in range(len(job()["events"])):
            data = job()
            del data["events"][i]
            with self.assertRaises(ValueError):
                replay(data)
        for index, field, value in ((2,0,"skip"), (0,0,"run"), (1,1,"other"),
                                    (2,2,"unknown"), (4,0,"fail"), (2,3,True),
                                    (2,3,1), (-1,3,0.6), (-1,0,"fail")):
            data = job()
            data["events"][index][field] = value
            with self.assertRaises(ValueError):
                replay(data)
        data = job()
        data["events"][3:5] = deepcopy(data["events"][1:3])
        with self.assertRaises(ValueError):
            replay(data)
        data = job()
        events = data["events"]
        events[2],events[3] = events[3],events[2]
        with self.assertRaises(ValueError):
            replay(data)

    def test_command_exit_and_commitment(self):
        for key,value in (("exit",False), ("exit",1), ("wall_ns",0), ("events_sha256","0"*64)):
            with self.assertRaises(ValueError):
                v.verify(dict(job(), **{key:value}))
        for flag in ("-count=1", "-mod=readonly", "-p=1", "-json", "-run"):
            data = job()
            data["args"].remove(flag)
            with self.assertRaises(ValueError):
                v.verify(data)

    def test_collect_rejects_unusable_stream(self):
        base = dict(Action="output", Package=v.PACKAGE, Output="diagnostic")
        for records in ([dict(base, Package="other")], [dict(base, Test="unknown")],
                        [dict(base, Output="ok\t(cached)\n")],
                        [dict(base, Output="(cach"), dict(base, Output="ed)")],
                        [dict(base, Output="--- SKIP: test")], [dict(base, Action="skip")]):
            with self.assertRaises(ValueError):
                collect(job(), records)
        with self.assertRaises(ValueError):
            collect(job(), stderr=b"error")

    def test_actual_case_failure(self):
        data = job()
        data["events"][2][0] = data["events"][-1][0] = "fail"
        data["exit"] = 1
        rows = v.verify(collect(data))
        self.assertEqual([r["rfc"] for r in rows if r["status"] == "FAIL"], ["8613#appendix-C.2.1"])
