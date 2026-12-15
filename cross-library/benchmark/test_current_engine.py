"""Offline synthetic Engine transcripts and adversarial edits. No subprocesses."""
import json
import unittest

import current_engine as engine
import existing


def engine_log(failed=()):
    """Reproduce the current Engine's native inventory and libtest framing."""
    path = existing.HERE/"evidence/windows-20261211/extended/plug-1e43e51.json"
    ref = json.loads(path.read_bytes())["run"]["jobs"]["engine"]
    lines = []
    for names in (ref["passed"][:13], ref["passed"][13:]):
        lines.append(f"running {len(names)} tests")
        rejected = set(names) & set(failed)
        for name in names:
            lines.append(f"test {name} ... " + ("FAILED" if name in rejected else "ok"))
        if "inventory" in names:
            lines.extend(["successes:", "---- inventory stdout ----",
                          "plugtest inventory: 52 run, 36 skip"])
            lines.extend(f"RUN   {td.split('_')[2]} {td}" for td in ref["inventory"])
            lines.extend(f"SKIP  DTLS TD_COAP_DTLS_{n:02}  (in-memory: no DTLS "
                         "(see coaptic-validation plugtest harness --features dtls))"
                         for n in range(1, 8))
            lines.append("SKIP  6LOWPAN 29 TDs (future/backlog: 6LoWPAN)")
        if rejected:
            lines.append("failures:")
            for name in sorted(rejected):
                lines.extend([f"---- {name} stdout ----", "assertion failed"])
        status = "FAILED" if rejected else "ok"
        lines.append(f"test result: {status}. {len(names)-len(rejected)} passed; {len(rejected)} failed; "
                     "0 ignored; 0 measured; 0 filtered out; finished in 0.01s")
    return "\n".join(lines).encode()


class EngineTests(unittest.TestCase):
    def test_complete_roster_and_owned_output(self):
        raw = engine_log().replace(b"\n", b"\r\n")
        job = engine.parse_current_engine(raw, 0)
        self.assertEqual([u["passed"] for u in job["units"]], [13, 8])
        self.assertEqual(len(job["inventory"]), 52)
        self.assertEqual(len(set(job["inventory"])), 52)
        existing.check_engine(job, existing.fixtures())

    def test_cross_binary_swap_with_identical_counts(self):
        raw = engine_log()
        a, b = b"sweep_axes_are_dynamic", b"td_coap_link_all"
        swapped = raw.replace(a, b"PLACEHOLDER").replace(b, a).replace(b"PLACEHOLDER", b)
        with self.assertRaisesRegex(ValueError, "misplaced"):
            engine.parse_current_engine(swapped, 0)

    def test_inventory_owner_and_conflicting_observations(self):
        raw = engine_log()
        for before, after in [
            (b"---- inventory stdout ----", b"---- td_coap_core_all stdout ----"),
            (b"TD_COAP_DTLS_07", b"TD_COAP_DTLS_01"),
            (b"RUN   CORE TD_COAP_CORE_01", b"RUN   OBS TD_COAP_CORE_01"),
            (b"RUN   OBS TD_COAP_OBS_01", b"RUN   OBS TD_COAP_OBS_01\nSKIP  OBS TD_COAP_OBS_01"),
            (b"RUN   CORE TD_COAP_CORE_31", b"RUN   CORE TD_COAP_CORE_32"),
            (b"SKIP  6LOWPAN 29 TDs", b"SKIP  6LOWPAN 28 TDs"),
            (b"SKIP  6LOWPAN", b"SKIP  6LOWPAN 29 TDs (future/backlog: 6LoWPAN)\nSKIP  6LOWPAN"),
            (b"52 run, 36 skip", b"51 run, 37 skip"),
            (b"0 filtered out", b"1 filtered out"),
        ]:
            self.assertIn(before, raw)
            with self.subTest(change=after), self.assertRaises(ValueError):
                engine.parse_current_engine(raw.replace(before, after, 1), 0)
        with self.assertRaises(ValueError):
            engine.parse_current_engine(raw+b"\nSKIP  CORE TD_COAP_CORE_01", 0)

    def test_real_failures_keep_their_binary_and_exit(self):
        failed = ["sweep_axes_are_dynamic", "td_coap_core_all"]
        raw = engine_log(failed)
        job = engine.parse_current_engine(raw, 101)
        self.assertEqual(job["failed"], failed)
        self.assertEqual([u["failed"] for u in job["units"]], [1, 1])
        existing.check_engine(job, existing.fixtures())
        for wrong in (0, True, 1):
            with self.subTest(exit=wrong), self.assertRaises(ValueError):
                engine.parse_current_engine(raw, wrong)


if __name__ == "__main__":
    unittest.main()
