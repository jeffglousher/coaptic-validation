"""Negative controls for existing live tests added to the private report."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import tempfile
import unittest

import current_extra as x
import current_report as report


class ExistingControls(unittest.TestCase):
    def test_workload(self):
        jobs = {k: v["command"] for k, v in x.commands(Path("sample"))}
        self.assertCountEqual(jobs, x.NAMES)
        self.assertIn("--include-ignored", jobs["durable"])
        self.assertIn("record_policy", jobs["record-policy"])
        self.assertIn("final_flight", jobs["final-flight"])
        for key in ("dogfood", "dogfood-oscore"):
            command = jobs[key]
            self.assertEqual(command[command.index("--iterations")+1], "2")
            self.assertEqual("--oscore" in command, key == "dogfood-oscore")

    def test_no_driver_substitution(self):
        plan = dict(source=x.ORIGINAL_SOURCES, driver="current")
        with self.assertRaisesRegex(ValueError, "prior receipt"):
            x.check_origin(plan, "forged", "current", None)

    def test_rust_population(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            log = path/"durable.log"
            def check(name="case", filtered=0, digest=None, status=0):
                raw = (f"running 1 test\ntest {name} ... ok\n"
                       f"test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; {filtered} filtered out; "
                       "finished in 0.01s\n").encode()
                log.write_bytes(raw)
                item = dict(exit=status, elapsed_ns=1, sha256=digest or sha256(raw).hexdigest())
                return x.parse(path, "durable", item, {"durable": {"passed": ["case"]}})
            self.assertEqual(check()["passed"], ["case"])
            for change in (dict(name="other"), dict(filtered=1), dict(digest="altered"), dict(status=101)):
                with self.subTest(change=change), self.assertRaises(ValueError):
                    check(**change)

    def test_counter_transcript_and_floors(self):
        name = "dogfood-oscore"
        original = json.loads((x.existing.SUITE/x.run.HARNESS/"baselines"/(name+".json")).read_bytes())
        def lines(doc):
            return "\n".join(
                k if old is None else
                f"{k}  {json.dumps(old)} → {json.dumps(value)}" + ("  (informational)" if k in x.INFO else "")
                for (k, old), (_, value) in zip(x.counters(original), x.counters(doc), strict=True))
        raw = lines(original)
        x.check_counters(name, original, raw, True)
        for field in ("protected_on_wire", "observe_collected", "block1_assemble", "give_up", "inject_dropped"):
            doc = deepcopy(original)
            target = doc["pairs"][-1]["oscore"]
            if field == "observe_collected":
                target = doc
            elif field == "block1_assemble":
                target = doc["pairs"][0]["metrics"]
            elif field == "give_up":
                target = target["server_metrics"]
            target[field] = {"give_up": 1, "inject_dropped": False}.get(field, 0)
            with self.subTest(field=field):
                with self.assertRaisesRegex(ValueError, "transcript"):
                    x.check_counters(name, doc, raw, True)
                changed = lines(doc)
                with self.assertRaisesRegex(ValueError, "contradicts"):
                    x.check_counters(name, doc, changed, True)
                x.check_counters(name, doc, changed+"\n  REGRESSION  "+field, False)

    def test_endpoint_counters_before_comparison(self):
        mixed = dict(observe_register=2, observe_cancel=2, block1_assemble=4, block2_assemble=4)
        pair = dict(name="a → b", metrics=mixed)
        control = dict(protected_on_wire=38, observe_collected=2, client_sender_seq=20, server_sender_seq=2,
                       inject_dropped=True, server_metrics=dict(observe_notify=2))
        doc = dict(observe_collected=2, observe_notify=2, oscore=True,
                   pairs=[pair, pair, dict(metrics=dict(rx_error=0)),
                          dict(oscore=control, metrics=dict(rx_error=0))])
        text = ("  app.metrics() observe_register=2 observe_cancel=2 block1_assemble=4 block2_assemble=4\n"*2 +
                "  app.metrics() rx_error=0\n  client app.metrics() rx_error=0\n"
                "  app.metrics() observe_notify=2\n  client app.metrics() rx_error=0\n"
                "  oscore client sender_seq=20 server sender_seq=2 protected_on_wire=38 observe_collected=2 "
                "server observe_notify=2 plain GET=4.01 inject=dropped\n"
                "  observe collected=2 server observe_notify=2\n"
                "  mixed a→b observe_register=2 observe_cancel=2 block1_assemble=4 (server)\n"
                "  mixed a→b observe_register=2 observe_cancel=2 block2_assemble=4 (client)\n"
                "  oscore protected_on_wire=38 client sender_seq=20 observe_collected=2 "
                "fail-closed plain GET=4.01 inject dropped\n")
        x.check_runtime(doc, text)
        for key in ("protected_on_wire=38", "observe_collected=2", "rx_error=0", "block1_assemble=4"):
            with self.subTest(field=key), self.assertRaises(ValueError):
                x.check_runtime(doc, text.replace(key, key+"1", 1))

    def test_display_failure(self):
        job = dict(exit=101, result=dict(passed=[], failed=["lost"]))
        view = report.existing_table(dict(plan=dict(source=x.ORIGINAL_SOURCES), jobs={"durable": job}))
        self.assertIn('data-grade="FAIL"', view)
        self.assertIn("lost", view)
        self.assertIn("NOT TESTED", report.existing_table(None))
