"""Feature campaign regression tests, including coherent changes to both logs."""
from copy import deepcopy
import json
import unittest

import current_features as f


def cargo():
    base = "/tmp/coaptic"
    package = "path+file:///tmp/coaptic#0.0.10"
    exe = "/target/debug/deps/std_fixed_storage-1"
    def item(name, rel, kind, test):
        return dict(reason="compiler-artifact", package_id=package,
                    target=dict(name=name, kind=[kind], src_path=base+"/"+rel),
                    features=["default", "oscore", "std"], manifest_path=base+"/Cargo.toml",
                    profile=dict(test=test), executable=exe if test else None,
                    filenames=[exe] if test else [])
    return [item("coaptic", "src/lib.rs", "lib", False),
            item("std_fixed_storage", "tests/std_fixed_storage.rs", "test", True),
            dict(reason="build-finished", success=True)]


def split(events, group="Running tests/std_fixed_storage.rs (/target/debug/deps/std_fixed_storage-1)"):
    raw = "\n".join([*map(json.dumps, events), group, "running 0 tests"]).encode()
    return f.split(raw, "fixed")


def unit(name, ok=True):
    return ["running 1 test", f"test {name} ... "+("ok" if ok else "FAILED"),
            f"test result: {'ok' if ok else 'FAILED'}. {int(ok)} passed; {int(not ok)} failed; "
            "0 ignored; 0 measured; 0 filtered out; finished in 0.00s"]


class Features(unittest.TestCase):
    def test_child_stderr_cannot_hide_a_missing_or_failed_verdict(self):
        line = ("test cancellation_requires_content ... fixture.routes=14 calls=4 deferred=0 "
                "body_capacity=4096 response_copy=4096 worker_stack=8388608 q_max_payloads=10")
        for status in ("ok", "FAILED"):
            self.assertEqual(f.peer_output([line, status]), ["test cancellation_requires_content ... "+status])
        for bad in ([], ["ignored"], ["ok extra"], ["", "ok"]):
            with self.assertRaises(ValueError):
                f.peer_output([line, *bad])
        changed = line.replace("routes=14", "routes=1")
        self.assertEqual(f.peer_output([changed, "ok"]), [changed, "ok"])

    def test_admission_inputs_are_part_of_the_export(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            before = f.stage_digest(root)
            (root/"base.yml").write_text("sample")
            with_catalog = f.stage_digest(root)
            self.assertNotEqual(before, with_catalog)
            (root/"base.yml").write_text("different")
            self.assertNotEqual(f.stage_digest(root), with_catalog)

    def test_existing_admission_proof_requires_matching_stdout_and_owners(self):
        import candidate_host as host
        import release_progress as release
        proof = release.pinned(host.KEY, (release.ROOT/(host.KEY+".json")).read_bytes())["admission"]
        line = (f'finite admission qualification: 32 hostile packets, {proof["budget_refusals"]} budget refusals, '
                '70 complete protected responses; original expiry and released-route refusal passed')
        line += "; caller round-robin, no sustained-availability claim"
        prefix, case, summary = unit(host.CASE)
        log = "\n".join((prefix, case, "successes:", "---- "+host.CASE+" stdout ----", line, summary))
        f.check_progress(proof, log)
        for bad in ("", line, line+"\n"+log, log.replace("70 complete", "69 complete"),
                    log.replace("refusal passed", "refusal FAILED"), log.replace(line, line+"\n"+line)):
            with self.assertRaises(ValueError):
                f.check_progress(proof, bad)
        changed = dict(proof, protected_completions_per_owner=[34, 33, 2, 1])
        with self.assertRaises(ValueError):
            f.check_progress(changed, log)

    def test_retained_adapter_inventories_and_local_packages(self):
        for name in f.EXTRA:
            for target, required in f.expected(name).items():
                if required:
                    self.assertTrue(f.adapter_rosters()[target])
        self.assertEqual(len(f.adapter_rosters()["peer-coap-rs"]), 18)
        self.assertEqual(len(f.adapter_rosters()["observe_cancel"]), 4)
        events = cargo()
        for event in events[:2]:
            event["package_id"] = "path+file:///tmp/other#0.0.10"
        with self.assertRaises(ValueError):
            split(events)

    def test_peer_package_and_feature_ownership(self):
        root = f.portable("/tmp/stage/coaptic")
        for unit, (package, path) in f.PEER_TARGETS.items():
            name = "admission" if unit == "cloud_admission_progress" else "peers"
            folder = "/tmp/stage/crates/"+package
            kind = "test" if path.startswith("tests/") else "bin"
            label = path if kind == "test" else "unittests "+path
            event = dict(target=dict(name=unit, kind=[kind], src_path=folder+"/"+path),
                         features=["default", "edhoc", "oscore"] if name == "admission" else [],
                         package_id="path+file://"+folder+"#0.1.0", manifest_path=folder+"/Cargo.toml")
            self.assertEqual(f.check_launch(event, label, name, root), unit)
            for changed in (dict(event, features=["std"]), dict(event, manifest_path="/tmp/Cargo.toml"),
                            dict(event, package_id="path+file:///tmp/other#0.1.0")):
                with self.assertRaises(ValueError):
                    f.check_launch(changed, label, name, root)
            self.assertIn("--include-ignored", f.commands(name)["run"])

    def test_separate_tool_workspaces_bind_target_and_core_features(self):
        self.assertEqual(f.TOOLS, ("async-host", "tokio", "embassy", "receipts"))
        for name in f.TOOLS:
            built = cargo()
            built[0]["features"] = f.FEATURES[name]
            group = "Running unittests src/lib.rs ("+built[1]["executable"]+")"
            unit = "coaptic_"+name.replace("-", "_")
            crate = "/tmp/coaptic/tools/coaptic-"+name
            built[1].update(manifest_path=crate+"/Cargo.toml", features=[],
                            package_id="path+file://"+crate+"#0.0.0")
            built[1]["target"].update(name=unit, kind=["lib"], src_path=crate+"/src/lib.rs")

            def parse():
                raw = "\n".join([*map(json.dumps, built), group, "Doc-tests "+unit])
                return f.split(raw.encode(), name)[2]

            self.assertIn(unit, parse())
            self.assertIn("--include-ignored", f.commands(name)["run"])
            changed = built[1]["manifest_path"]
            built[1]["manifest_path"] = "/tmp/other/Cargo.toml"
            with self.assertRaises(ValueError):
                parse()
            built[1]["manifest_path"] = changed
            built[0]["features"] = ["alloc"]
            with self.assertRaises(ValueError):
                parse()

    def test_declared_targets_and_feature_gates(self):
        for name in f.PROFILES:
            cmds = f.commands(name)
            self.assertIn("--include-ignored", cmds["run"])
            self.assertEqual(cmds["list"][:-1], cmds["run"][:-2])
            self.assertNotIn("--ignored", cmds["run"])
        self.assertEqual(len(f.expected("core-all")), 54)
        self.assertEqual(len(f.expected("core-minimal")), 51)
        self.assertEqual(len(f.expected("examples")), 11)
        self.assertFalse(f.expected("core-all")["std_fixed_storage"])
        self.assertTrue(f.expected("core-std")["std_fixed_storage"])
        self.assertTrue(f.expected("core-minimal")["idle_poll_bench"])

    def test_missing_target_same_logs_or_mismatched_build(self):
        events = cargo()
        split(events)
        for key, value in (("features", ["default"]), ("manifest_path", "/else/Cargo.toml"),
                           ("package_id", "path+file:///tmp/coaptic#0.0.9"),
                           ("executable", "/target/wrong")):
            alt = deepcopy(events)
            alt[1][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                split(alt)
        for bad, group in ((events[1:], "Doc-tests coaptic"),
                           (events[:1]+events[2:], "Doc-tests coaptic"),
                           (events[:-1], ""), (events, "Running tests/other.rs (/target/x)")):
            with self.assertRaises(ValueError):
                split(bad, group)

    def test_failures_preserved_and_suffixes_scoped_to_roster(self):
        roster = {"Running a": ["fails: test", "1 test, 0 benchmarks"]}
        self.assertEqual(f.reconcile(roster, {"Running a": unit("fails", False)}, 101)
                         ["Running a"]["failed"], ["fails"])
        for suffix in (" - should panic", " - compile", " - compile fail"):
            self.assertEqual(f.reconcile(roster, {"Running a": unit("fails"+suffix)}, 0)
                             ["Running a"]["passed"], ["fails"+suffix])
        with self.assertRaises(ValueError):
            f.reconcile(roster, {"Running a": unit("fails", False)}, 0)

    def test_reject_ignore_filter_substitution_and_swaps(self):
        roster = {n: [n+": test", "1 test, 0 benchmarks"] for n in ("left", "right")}
        raw = {n: unit(n) for n in roster}
        f.reconcile(roster, raw, 0)
        for left in (unit("other"), unit("right"), unit("left")+unit("left"),
                     ["running 1 test", "test left ... ignored",
                      "test result: ok. 0 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.00s"],
                     [l.replace("0 filtered", "1 filtered") for l in unit("left")]):
            with self.assertRaises(ValueError):
                f.reconcile(roster, dict(raw, left=left), 0)
        with self.assertRaises(ValueError):
            f.reconcile(roster, {"right": unit("right"), "left": unit("left")}, 0)
        with self.assertRaises(ValueError):
            f.reconcile(dict(roster, left=roster["left"]+["0 tests, 0 benchmarks"]), raw, 0)


if __name__ == "__main__":
    unittest.main()
