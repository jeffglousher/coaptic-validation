"""Offline checks. No live Cargo, Git clone, sockets, or generated test captures."""
from hashlib import sha256
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import current_plug as p
from test_current_app import log as app_log


ROOT = p.existing.HERE/"evidence/windows-20261211/extended"


def engine_log():
    engine = json.loads((ROOT/"plug-1e43e51.json").read_bytes())["run"]["jobs"]["engine"]
    lines = []
    for names in (engine["passed"][:13], engine["passed"][13:]):
        lines.append(f"running {len(names)} tests")
        lines.extend(f"test {t} ... ok" for t in names)
        if "inventory" in names:
            lines += ["successes:", "---- inventory stdout ----", "SKIP  6LOWPAN 29 TDs"]
            lines.extend(f"SKIP  DTLS TD_COAP_DTLS_{i:02}" for i in range(1, 8))
            lines.extend(f"RUN  {t.split('_')[2]} {t}" for t in engine["inventory"])
        lines.append(f"test result: ok. {len(names)} passed; 0 failed; 0 ignored; "
                     "0 measured; 0 filtered out; finished in 0.01s")
    return "\n".join(lines).encode()


def job(name, data, code=0):
    _, folder, command = next(t for t in p.commands("1.99.0") if t[0] == name)
    return p.parse_job(name, data, dict(elapsed_ns=1, exit=code), folder, command)


class CurrentCapture(unittest.TestCase):
    def test_locked_commands_and_preparation(self):
        engine, app = p.commands("1.99.0")
        self.assertEqual([engine[:2], app[:2]], [("engine", "coaptic"), ("app", ".")])
        self.assertIn("dtls,oscore", app[2])
        for _, _, args in (engine, app):
            for flag in ("--offline", "--locked", "--test-threads=1", "--no-fail-fast", "--show-output"):
                self.assertIn(flag, args)
        raw = (p.SUITE/"Cargo.syn3.lock").read_bytes().replace(b"\r\n", b"\n")
        self.assertEqual(sha256(p.prepare_current.selected_lock(raw)).hexdigest(), p.prepare_current.SELECTED)
        with self.assertRaises(ValueError):
            p.prepare_current.selected_lock(raw+b"\n")
        with self.assertRaises(ValueError):
            list(p.commands("--config"))

    def test_private_outputs_do_not_overwrite_sources_or_evidence(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work)
            p.save(path/"plan.json", {"old": True})
            with self.assertRaises(FileExistsError):
                p.save(path/"plan.json", {"old": False})
            with self.assertRaises(ValueError):
                p.capture(p.SUITE, path, "1.99.0")
            with self.assertRaises(ValueError):
                p.capture(p.SUITE, p.SUITE/"new-output", "1.99.0")
            self.assertEqual(json.loads((path/"plan.json").read_bytes()), {"old": True})

    def test_engine_rejects_partial_or_mismatched_runs(self):
        raw = engine_log()
        self.assertEqual(len(job("engine", raw)["passed"]), 21)
        for left, right in ((b"0 filtered", b"1 filtered"), (b"td_coap_core_all", b"different"),
                            (b"TD_COAP_CORE_01", b"TD_COAP_CORE_02")):
            with self.subTest(left=left), self.assertRaises(ValueError):
                job("engine", raw.replace(left, right))

    def test_readable_matrix_preserves_mixed_failure_and_literal_skip(self):
        app = job("app", app_log(failure=("OBS", "TD_COAP_OBS_12", p.existing.PAIRS[0])).encode(), 101)
        jobs = dict(engine=job("engine", engine_log()), app=app)
        record = dict(jobs=jobs, plan=dict(core="a"*40, suite="b"*40, profile=p.current_app.CURRENT_APP),
                      system="test", target="test", controls=[])
        rows = p.current_app.td_matrix(record)
        text = p.render(record, rows)
        self.assertEqual(len(rows), 88)
        self.assertIn("145 PASS", text)
        self.assertIn("FAIL timeout", text)
        self.assertIn("FAILED td_coap_obs", text)
        self.assertIn("31 NOT TESTED", text)
        self.assertIn("TD_COAP_DTLS_02", text)
        self.assertIn("coap-rs 0.28.1", text)
        self.assertIn("Self-pairs are controls", text)

    def test_policy_receipt_rejects_foreign_source(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            folder = root/"captures"/"dtls-record-policy"
            folder.mkdir(parents=True)
            p.save(folder/"report.json", dict(provenance=dict(suite={"revision": "b"*40})))
            with self.assertRaisesRegex(ValueError, "control source"):
                p.policies(root, {"inputs": {"proof": {"suite": {"revision": "a"*40}}}})

    def test_helper_path_and_ambient_flags(self):
        with patch.dict(p.os.environ, COAPTIC_PREPARED_CAPTURE_SUITE="bad",
                        RUSTFLAGS="bad", RUST_TEST_THREADS="4", CARGO_PROFILE_TEST_DEBUG="1"):
            env = p.environment("1.99.0")
        self.assertEqual(env["CARGO_NET_OFFLINE"], "true")
        self.assertEqual(env["CARGO_PROFILE_TEST_DEBUG"], "0")
        self.assertEqual(env["PATH"].split(p.os.pathsep)[0], str(Path(p.sys.executable).parent))
        for key in ("COAPTIC_PREPARED_CAPTURE_SUITE", "RUSTFLAGS", "RUST_TEST_THREADS"):
            self.assertNotIn(key, env)


if __name__ == "__main__":
    unittest.main()
