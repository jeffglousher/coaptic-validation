"""Independent, in-memory Cargo receipts. No filesystem or compiler required."""
from copy import deepcopy
import json
import unittest

from plug_integrity import REGISTRY, peer_libraries, verify_build


def sample():
    events, launches, units = [], [], []
    root = "/private/src-trial/v/coaptic"
    for i, name in enumerate(("coaptic", "block_sweep", "plugtest")):
        test = i > 0
        src = "tests/"+name+".rs" if test else "src/lib.rs"
        kind = ["test" if test else "lib"]
        exe = f"/lane/debug/deps/{name}-0123456789abcdef" if test else None
        profile = dict(test=test, debuginfo=0, opt_level="0", debug_assertions=True, overflow_checks=True)
        features = ["default", "oscore"]
        events.append(dict(reason="compiler-artifact", manifest_path=root+"/Cargo.toml",
                           package_id="path+file://"+root+"#0.0.10", fresh=False,
                           profile=profile, features=features, filenames=[exe], executable=exe,
                           target=dict(name=name, kind=kind, src_path=root+"/"+src)))
        units.append(dict(package="coaptic", fresh=False, target=name, kind=kind,
                          executable=str(i)*64 if test else None, profile=profile, features=features))
        if test:
            launches.extend([f"     Running {src} ({exe})", "running 0 tests",
                             "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; "
                             "0 filtered out; finished in 0.00s"])
    events.append(dict(reason="build-finished", success=True))
    return events, launches, deepcopy(units)


def log(events, lines):
    return "\n".join([*map(json.dumps, events), *lines]).encode()


class ReplayBuild(unittest.TestCase):
    def test_current_engine_and_relocated_receipts(self):
        events, lines, units = sample()
        tree, deps = verify_build("engine", log(events, lines), units)
        self.assertEqual((str(tree), str(deps)), ("/private/src-trial/v", "/lane/debug/deps"))
        raw = log(events, lines).replace(b"/private", b"/another%20disk")
        with self.assertRaises(ValueError):
            verify_build("engine", raw, units)

    def test_reject_log_even_with_recomputed_outer_digest(self):
        events, lines, units = sample()
        for field, value in (("fresh", True), ("fresh", 0), ("features", ["std"]),
                             ("package_id", "path+file:///different#0.0.10"),
                             ("manifest_path", "/private/src-a/v/coaptic/Cargo.toml"),
                             ("profile", dict(events[1]["profile"], test=False)),
                             ("filenames", []), ("executable", "/alternate/debug/deps/a"),
                             ("target", dict(events[1]["target"], name="another")),
                             ("target", dict(events[1]["target"], src_path="/tmp/other.rs"))):
            alt = deepcopy(events)
            alt[1][field] = value
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                verify_build("engine", log(alt, lines), units)

    def test_require_complete_build_before_each_execution(self):
        events, lines, units = sample()
        for altered in ([], events[:-1], events[1:], events[1:2]+events,
                        events+events[-1:], events[:-1]+[dict(events[-1], success=False)]):
            with self.assertRaises(ValueError):
                verify_build("engine", log(altered, lines), units)
        for alt in ([], lines[1:], lines[3:]+lines[:3], lines+lines, lines[:-1],
                    [lines[0].replace("/lane", "/other")]+lines[1:],
                    [lines[0].replace("tests/", "other/")]+lines[1:]):
            with self.assertRaises(ValueError):
                verify_build("engine", log(events, alt), units)

    def test_actual_registry_peer_and_feature_selection(self):
        profile = sample()[0][0]["profile"]
        events = [dict(target=dict(name=name, kind=["lib"]), features=features, profile=profile,
                       fresh=True, executable=None, package_id=REGISTRY+package)
                  for name, package, features in (
                      ("coap", "coap@0.28.1", []),
                      ("coap_lite", "coap-lite@0.13.3", ["default", "lru_time_cache", "std"]))]
        peer_libraries(events)
        for wrong in (events[:1], events[1:], events+events,
                      [dict(events[0], features=["default"]), events[1]],
                      [dict(events[0], package_id=REGISTRY+"coap@0.29.0"), events[1]],
                      [events[0], dict(events[1], package_id="path+file:///fake#coap-lite@0.13.3")]):
            with self.assertRaises(ValueError):
                peer_libraries(wrong)


if __name__ == "__main__":
    unittest.main()
