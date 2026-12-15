"""Reconcile the portable receipts with Cargo's merged JSON and test output.

Executable bytes are hashed at collection time. Replay can check how each
executable was built and which tests ran, but cannot rehash a released lane.
"""
import json
from pathlib import PurePosixPath, PureWindowsPath
import re
from urllib.parse import quote

import existing
from existing import need
import plug_current
import rust_results

RUNS = {
    "engine": ("block_sweep", "plugtest"),
    "app": ("coaptic_plugtest", "dogfood", "cloud_admission_progress", "interop",
            "observe_reset", "doc"),
}
PACKAGES = {"coaptic": ("coaptic", "0.0.10"),
            "coaptic-plugtest": ("crates/coaptic-plugtest", "0.1.0")}


def portable(value):
    """Handle a Windows verbatim absolute path while replaying on another OS."""
    path = PureWindowsPath(value.removeprefix("\\\\?\\")) if "\\" in value else PurePosixPath(value)
    need(path.is_absolute() and ".." not in path.parts, "ambiguous artifact path")
    return path


def match_artifact(item, unit):
    manifest = portable(item["manifest_path"])
    root = manifest.parent
    package, version = PACKAGES[root.name]
    tree = root.parents[len(package.split("/"))-1]
    uri = "file://" + ("/" if isinstance(root, PureWindowsPath) else "") + quote(root.as_posix(), safe="/:")
    need(manifest == tree/package/"Cargo.toml" and tree.name == "v"
         and tree.parent.name.startswith("src-")
         and item["package_id"] == f"path+{uri}#{version}", "foreign source package")
    target = item["target"]
    name = target["name"]
    attrs = dict(package=package, target=name, kind=target["kind"], features=item["features"],
                 profile=item["profile"], fresh=item["fresh"])
    # JSON equality distinguishes a Boolean from a numeric zero or one.
    expected = {k: v for k, v in unit.items() if k != "executable"}
    need(json.dumps(attrs, sort_keys=True) == json.dumps(expected, sort_keys=True),
         "Cargo artifact contradicts rebuild receipt")
    kind = target["kind"][0]
    rel = {"lib": "src/lib.rs", "bin": "src/bin/"+name+".rs", "test": "tests/"+name+".rs"}[kind]
    need(portable(target["src_path"]) == root/rel, "wrong artifact source")
    if not unit["profile"]["test"]:
        need(item["executable"] is None, "unexpected library executable")
        return tree, None
    exe = portable(item["executable"])
    need(item["executable"] in item["filenames"] and exe.parent.parts[-2:] == ("debug", "deps")
         and re.fullmatch(re.escape(name)+r"-[0-9a-f]{16}(?:\.exe)?", exe.name),
         "wrong test artifact")
    label = ("unittests " if kind != "test" else "") + rel
    return tree, (label, exe)



REGISTRY = "registry+https://github.com/rust-lang/crates.io-index#"
PEER_LIBS = {
    "coap": ("coap@0.28.1", []),
    "coap_lite": ("coap-lite@0.13.3", ["default", "lru_time_cache", "std"]),
}


def peer_libraries(events):
    """The lock alone does not show which SDK and features were linked."""
    seen = set()
    for item in events:
        target = item["target"]
        name = target["name"]
        if name not in PEER_LIBS:
            continue
        package, features = PEER_LIBS[name]
        need(name not in seen and item["package_id"] == REGISTRY+package and target["kind"] == ["lib"]
             and item["features"] == features and item["executable"] is None
             and plug_current.expected_profile(item["profile"], False)
             and type(item["fresh"]) is bool, "unexpected stock peer library")
        seen.add(name)
    need(seen == PEER_LIBS.keys(), "missing stock peer library")


def verify_build(name, raw, units):
    """Bind each ordered test summary to an actual, freshly built executable."""
    plug_current.verify_units(name, units)
    roots, dirs, executables = set(), set(), {}
    peers = []
    built = active = False
    runs = RUNS[name]
    count = finished = 0
    for line in raw.decode("utf8").splitlines():
        if line.startswith('{"reason":'):
            need(not built, "Cargo event after build completion")
            item = json.loads(line)
            if item["reason"] == "build-finished":
                need(item["success"] is True and count == len(units), "incomplete build")
                built = True
            if item["reason"] != "compiler-artifact":
                continue
            if item["target"]["name"] in PEER_LIBS:
                peers.append(item)
            manifest = portable(item["manifest_path"])
            if manifest.parent.name not in PACKAGES:
                continue
            if item["target"]["kind"] == ["bin"] and not item["profile"]["test"]:
                continue  # Non-test dogfood is a build side effect, never a test runner.
            need(count < len(units), "extra artifact")
            tree, test = match_artifact(item, units[count])
            roots.add(tree)
            if test:
                executables[units[count]["target"]] = test
                dirs.add(test[1].parent)
            count += 1
        elif line.strip().startswith(("Running ", "Doc-tests ")):
            need(built and not active and finished < len(runs), "misplaced test executable")
            key = runs[finished]
            if key == "doc":
                need(line.strip() == "Doc-tests coaptic_plugtest", "unexpected documentation tests")
            else:
                label, exe = executables[key]
                launch = re.fullmatch(r"Running (.+?) \((.+)\)", line.strip())
                need(launch and launch[1].replace("\\", "/") == label
                     and portable(launch[2]) == exe, "wrong test executable")
            active = True
        elif rust_results.END.fullmatch(line):
            need(active, "unowned test result")
            finished += 1
            active = False
        elif rust_results.CASE.fullmatch(line) or re.fullmatch(r"running \d+ tests?", line):
            need(active, "test outside executable")
    need(built and len(roots) == len(dirs) == 1 and finished == len(runs) and not active,
         "incomplete or mixed build evidence")
    if name == "app":
        peer_libraries(peers)
    return roots.pop(), dirs.pop()


def verify_inputs(out, record, driver):
    plan = record["plan"]
    saved = json.loads((out/"inputs.json").read_bytes())
    initial = {k: v for k, v in record.items() if k not in ("finished", "controls", "captures", "observe")}
    need(saved == dict(initial, jobs={}, rebuild={}), "initial receipt mismatch")
    original = ("1e79ed3a72345d101ba9c4fe778412e927ff5270",
                "d8cdf77e11256ccf68b8ea391817771c1dd9a4f5cbe8c2ebdfc8ed2d59565322")
    need((plan["suite"], plan["driver"]) == original or
         (plan["suite"] != original[0] and plan["driver"] == driver), "different capture driver")
    raw = (out/"prepared.json").read_bytes()
    data = json.loads(raw)
    point = record["inputs"]["proof"]["suite"]["prepared_checkpoint"]
    selection = data["macro_lock_selection"]
    need(data["library_revision"] == data["source"] == selection["core_revision"]
         == point["verification"]["core"] == plan["core"] and data["dirty"] is False
         and data["suite_source"] == selection["suite_revision"] == point["verification"]["suite"]
         == plan["suite"] and data["library_version"] == plan["peers"]["coaptic"]
         and set(point["locks"]) == set(data["suite_locks"]) | {"fuzz/Cargo.lock"}
         and re.fullmatch(r"[0-9a-f]{64}", point["locks"]["fuzz/Cargo.lock"])
         and "fuzz/Cargo.lock" not in data["suite_locks"]
         and data["suite_locks"].items() <= point["locks"].items()
         and point["report_bytes"] == len(raw)
         and existing.prepared_fixtures(data["fixtures"]) == record["inputs"]["fixtures"],
         "mismatched preparation receipt")
