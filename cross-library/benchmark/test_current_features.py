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
