"""List then execute every test in each Coaptic host feature configuration.

Run capture once inside the registered lane, with clean repositories. Retain the
directory privately. Verification uses the saved Cargo and libtest output only.
"""
import argparse
from collections import Counter
from functools import cache
from hashlib import sha256
import json
import os
from pathlib import Path, PureWindowsPath
from urllib.parse import quote
import platform
import re
import subprocess
import sys
import time

import current_plug as plug
from existing import need
import run_existing
import rust_results
from plug_integrity import portable

PROFILES = ("core-all", "core-minimal", "core-alloc", "core-oscore",
            "core-alloc,oscore", "core-std", "fixed",
            "example-service", "example-pair", "example-alloc", "examples")
FEATURES = {
    "core-all": ["alloc", "default", "diagnostics", "edhoc", "oscore", "std"],
    "core-minimal": [], "core-alloc": ["alloc"], "core-oscore": ["oscore"],
    "core-alloc,oscore": ["alloc", "oscore"], "core-std": ["std"],
    "fixed": ["default", "oscore", "std"],
}
FEATURES.update({
    "example-service": ["default", "oscore"],
    "example-pair": FEATURES["fixed"],
    "example-alloc": ["alloc", "default", "oscore", "std"],
    "examples": FEATURES["core-all"],
})
TOOLS = ("async-host", "tokio", "embassy", "receipts")
FEATURES.update({"async-host": ["oscore", "std"], "tokio": ["oscore", "std"],
                 "embassy": [], "receipts": ["edhoc", "oscore", "std"]})
PEERS = ("peers", "admission")
EXTRA = TOOLS + PEERS
FEATURES.update({"peers": ["default", "oscore", "std"], "admission": FEATURES["receipts"]})
TOOL_SCHEMA = "coaptic-host-adapters/3"
PEER_TARGETS = {
    "peer-coap-rs": ("peer-coap-rs", "src/main.rs"),
    "peer-coaptic": ("peer-coaptic", "src/main.rs"),
    "addressing": ("peer-coaptic", "src/bin/addressing.rs"),
    "observe_cancel": ("peer-coaptic", "tests/observe_cancel.rs"),
    "cloud_admission_progress": ("coaptic-plugtest", "tests/cloud_admission_progress.rs"),
}
IDLE = "bench_idle_progress_and_poll"
SCHEMA = "coaptic-host-tests/1"


# This is the minimum executable inventory of this host profile. A changed
# target set needs review even when it appears identically in both logs.
TARGETS = """allocated_udp allocation_budget app_capacity app_diagnostics block_sweep
dedup_capacity deferred_fetch_validator deferred_observe deferred_observe_block2
deferred_qblock2 extended_oscore extended_token_app extended_token_storage
extended_tokens fetch_etag_upload fetch_observe_refusal footprint idle_poll_bench
if_match_upload if_none_match_upload link_format multi_association no_response_upload
non_q_pacing observe_capacity observe_selection_refusal observe_supersession
oscore_install overload_backoff pending_replacement persistent_replay plugtest
q_con_no_response_upload q_fetch_etag_upload q_if_none_match_upload q_no_response_upload
q1_empty_recovery resources retransmit_fairness retransmit_span rx_fairness
scratch_admission security_capacity seeded_qualification stateful_entropy
std_fixed_storage std_udp_transport token_probe uri""".split()
GATES = {
    "allocated_udp": {"std", "alloc"}, "allocation_budget": {"alloc"},
    "multi_association": {"std", "oscore"}, "overload_backoff": {"std"},
    "std_udp_transport": {"std"}, "std_fixed_storage": {"std"},
    **{t: {"oscore"} for t in ("extended_oscore", "oscore_install", "security_capacity", "persistent_replay")},
}


def expected(name):
    if name in PEERS:
        return {unit: True for unit in PEER_TARGETS
                if (name == "admission") == (unit == "cloud_admission_progress")}
    if name in TOOLS:
        target = "coaptic_"+name.replace("-", "_")
        return {target: True, "Doc-tests "+target: False}
    if name == "examples":
        return {"application_options": False, "authenticated_enrollment": True,
                "client": True, "coap_server": False, "edhoc_peer": False,
                "edhoc_recovery_peer": True, "edhoc_udp_peer": True,
                "fixed_service": True, "memory_layout": False, "oscore_pair": True, "server": True}
    if name.startswith("example-"):
        return {"fixed_service" if name == "example-service" else "oscore_pair": True}
    if name == "fixed":
        return {"std_fixed_storage": True}
    enabled = set(FEATURES[name])
    want = {t: GATES.get(t, set()) <= enabled for t in TARGETS}
    want["std_fixed_storage"] &= "alloc" not in enabled
    want.update({"coaptic": True, "Doc-tests coaptic": True})
    if name == "core-all":
        want.update({"coaptic_io": False, "shared": True, "Doc-tests coaptic_io": False})
    return want


def local_package(event, folder, package, version):
    origin, _, suffix = event["package_id"].partition("#")
    uri = "file://" + ("/" if isinstance(folder, PureWindowsPath) else "") + quote(folder.as_posix(), safe="/:")
    return (origin == "path+"+uri and suffix in (version, package+"@"+version)
            and portable(event["manifest_path"]) == folder/"Cargo.toml")


@cache
def adapter_rosters():
    """Use the named tests of the reference binary plus the new cancellation tests."""
    import candidate_host
    import release_progress as release

    key = candidate_host.KEY
    jobs = release.pinned(key, (release.ROOT/(key+".json")).read_bytes())["receipt"]["jobs"]
    expected = {"coaptic_"+name.replace("-", "_"): frozenset(jobs[name]["passed"]) for name in TOOLS}
    peer = jobs["peers"]
    need([u["passed"] for u in peer["units"]] == [18, 3, 12], "different reference peer executables")
    expected.update({
        "peer-coap-rs": frozenset(peer["passed"][:18]),
        "addressing": frozenset(peer["passed"][18:21]),
        "peer-coaptic": frozenset(peer["passed"][21:]),
        "observe_cancel": frozenset(("unprotected_ipv4_cancel_and_reregister",
                                     "unprotected_ipv6_cancel_and_reregister",
                                     "cancellation_requires_content", "incompatible_modes_cannot_replace_cancellation")),
        "cloud_admission_progress": frozenset((candidate_host.CASE,)),
    })
    return expected


def check_launch(event, label, name, root):
    target = event["target"]
    unit = target["name"]
    if name in PEERS:
        need(unit in expected(name), "unplanned peer binary")
        package, path = PEER_TARGETS[unit]
        folder = root.parent/"crates"/package
        kind = "test" if path.startswith("tests/") else "bin"
        features = ["default", "edhoc", "oscore"] if name == "admission" else []
        need(root.name == "coaptic" and target["kind"] == [kind]
             and portable(target["src_path"]) == folder/path
             and label.replace("\\", "/") == ("unittests " if kind == "bin" else "")+path
             and event["features"] == features
             and local_package(event, folder, package, "0.1.0"),
             "wrong process-peer launch")
        return unit
    if name in TOOLS:
        package = "coaptic-"+name
        folder = root/"tools"/package
        need(unit == package.replace("-", "_") and target["kind"] == ["lib"]
             and portable(target["src_path"]) == folder/"src/lib.rs"
             and label.replace("\\", "/") == "unittests src/lib.rs"
             and event["features"] == []
             and local_package(event, folder, package, "0.0.0"),
             "wrong host adapter source, configuration or target")
        return unit
    companion = unit in ("coaptic_io", "shared")
    package = "coaptic-io" if companion else "coaptic"
    folder = root/"crates/coaptic-io" if companion else root
    lib = unit in ("coaptic", "coaptic_io")
    example = name.startswith("example")
    rel = "src/lib.rs" if lib else ("examples/" if example else "tests/")+unit+".rs"
    kind = ("proc-macro" if companion else "lib") if lib else ("example" if example else "test")
    need(portable(target["src_path"]) == folder/rel
         and target["kind"] == [kind]
         and label.replace("\\", "/") == ("unittests " if lib or example else "")+rel
         and event["features"] == ([] if companion else FEATURES[name])
         and local_package(event, folder, package, "0.0.10"),
         "wrong package, test owner or configuration")
    return unit


def listed_name(name, roster):
    if name not in roster:
        # libtest decorates executed tests but omits these suffixes in --list.
        for suffix in (" - should panic", " - compile fail", " - compile"):
            if name.endswith(suffix):
                return name.removesuffix(suffix)
    return name


def commands(name):
    args = ["--examples", "--all-features"] if name == "examples" else run_existing.JOBS[name][1].split()
    cargo = ["cargo", "+stable", "test", "--locked", "--offline", "--no-fail-fast",
             "--message-format=json-render-diagnostics", *args, "--"]
    if name in PEERS:
        return {"list": [*cargo, "--list"], "run": [*cargo, "--include-ignored", "--test-threads=1", "--show-output"]}
    return {"list": [*cargo, "--list"], "run": [*cargo, "--include-ignored", "--test-threads=2"]}


def split(raw, name):
    """Bind every result to its Cargo launch and validate the actual library features."""
    groups = {}
    artifacts = {}
    group = None
    built = False
    library = root = None
    owners = {}
    for line in raw.decode("utf8").splitlines():
        if line.startswith('{"reason":'):
            event = json.loads(line)
            need(not built, "out of order compiler event")
            if event["reason"] == "build-finished":
                need(event["success"] is True, "build failed")
                built = True
            if event["reason"] != "compiler-artifact":
                continue
            target = event["target"]
            if target["name"] == "coaptic" and target["kind"] == ["lib"]:
                need(event["features"] == FEATURES[name] and event["package_id"].startswith("path+file:")
                     and event["package_id"].endswith(("#0.0.10", "#coaptic@0.0.10")), "mismatched Coaptic build")
                folder = portable(event["manifest_path"]).parent
                need(local_package(event, folder, "coaptic", "0.0.10")
                     and portable(target["src_path"]) == folder/"src/lib.rs", "wrong library package origin")
                need(library in (None, event["package_id"]), "multiple library sources")
                library = event["package_id"]
                root = portable(event["manifest_path"]).parent
            if event["profile"]["test"] and event["executable"]:
                exe = event["executable"]
                need(exe not in artifacts and exe in event["filenames"], "ambiguous executable")
                artifacts[exe] = event
        elif line.strip().startswith(("Running ", "Doc-tests ")):
            need(built, "execution before build completion")
            group = line.strip()
            if group.startswith("Running "):
                m = re.fullmatch(r"Running (.+?) \((.+)\)", group)
                need(m and m[2] in artifacts, "unbuilt or repeated execution")
                unit = check_launch(artifacts.pop(m[2]), m[1], name, root)
            else:
                unit = group
            need(unit not in owners, "duplicate target")
            owners[unit] = group
            need(group not in groups, "duplicate execution")
            groups[group] = []
        elif group is not None:
            groups[group].append(line)
        else:
            need(not (rust_results.START.fullmatch(line) or rust_results.CASE.fullmatch(line)
                      or rust_results.END.fullmatch(line) or line.endswith(": test")), "unowned tests")
    need(library and built and groups and not artifacts, "incomplete Cargo output")
    need(owners.keys() == expected(name).keys(), "wrong profile target roster")
    return library, groups, owners


def reconcile(listed, executed, code):
    """Empty feature-gated binaries still need a complete, matching empty output."""
    need(list(listed) == list(executed) and listed, "missing, reordered or different executable")
    results = {}
    for group, lines in listed.items():
        roster = [s[:-6] for s in lines if s.endswith(": test")]
        counts = [int(m[1]) for s in lines if (m := re.fullmatch(r"(\d+) tests?, 0 benchmarks?", s))]
        need(counts and sum(counts) == len(roster) and len(set(roster)) == len(roster),
             "incomplete or repeated list entries in "+group)
        text = "\n".join(executed[group])
        tests, summaries = rust_results.parse(text)
        if not group.startswith("Doc-tests "):
            need(len(summaries) == len(counts) == 1, "split ordinary executable")
        need(not tests["skipped"] and not re.search(r" [1-9]\d* filtered out;", text)
             and Counter(roster) == Counter(listed_name(t, roster) for t in tests["passed"] + tests["failed"]),
             "omitted, substituted, filtered or ignored tests in "+group)
        results[group] = tests
    failed = any(v["failed"] for v in results.values())
    need(type(code) is int and code == (101 if failed else 0), "unexpected test process status")
    return results


def peer_output(lines):
    """The three tests that start a real server inherit its uncaptured stderr."""
    startup = ("fixture.routes=14 calls=4 deferred=0 body_capacity=4096 response_copy=4096 "
               "worker_stack=8388608 q_max_payloads=10")
    starts = {"test "+name+" ... "+startup: "test "+name+" ... "
              for name in adapter_rosters()["observe_cancel"] if name != "incompatible_modes_cannot_replace_cancellation"}
    output = []
    iterator = iter(lines)
    for line in iterator:
        if line in starts:
            tail = next(iterator, None)
            need(tail in ("ok", "FAILED"), "ambiguous child process output")
            line = starts[line]+tail
        output.append(line)
    return output


def check_job(directory, name, receipt):
    need(receipt["commands"] == commands(name) and receipt["list"]["exit"] == 0, "different test plan")
    records = []
    for key in ("list", "run"):
        raw = (directory/(name+"-"+key+".log")).read_bytes()
        need(sha256(raw).hexdigest() == receipt[key]["sha256"], "changed log")
        records.append(split(raw, name))
    (source, listed, owners), (compiled, executed, launched) = records
    need(source == compiled and owners == launched, "different Cargo library sources")
    if name == "peers":
        key = owners["observe_cancel"]
        executed[key] = peer_output(executed[key])
    units = reconcile(listed, executed, receipt["run"]["exit"])
    for unit, required in expected(name).items():
        tests = units[owners[unit]]
        if name in EXTRA and required:
            need(set(tests["passed"]+tests["failed"]) == adapter_rosters()[unit],
                 "different dated adapter test roster for "+unit)
        need(bool(tests["passed"] or tests["failed"]) == required, "unexpected test gate for "+unit)
    tests = [t for u in units.values() for t in u["passed"]+u["failed"]]
    if name == "fixed":
        need(len(tests) >= 2 and all(t.startswith("std_only_") for t in tests), "empty fixed-storage job")
    elif name == "admission":
        from candidate_host import CASE
        need(tests == [CASE], "missing admission case")
        if not receipt["run"]["exit"]:
            proof = json.loads((directory/"progress.json").read_bytes())
            check_progress(proof, raw.decode("utf8"))
    elif name not in EXTRA and not name.startswith("example"):
        need({"compact_service_refuses_long_tokens_and_recovers_at_eight_bytes",
              "wide_service_accepts_the_same_six_requests_through_thirty_two_bytes"} <= set(tests),
             "missing token capacity and recovery tests")
        need(tests.count(IDLE) == 1 and "td_coap_obs_all" in tests and "td_coap_block_all" in tests,
             "missing manual or protocol control")
    return dict(source=source, owners=owners, units=units, passed=sum(len(u["passed"]) for u in units.values()),
                failed=sum(len(u["failed"]) for u in units.values()))


def check_progress(proof, log):
    # The deterministic sidecar and stdout are independent outputs of the existing fixture.
    need(sha256(json.dumps(proof, indent=2, sort_keys=True).encode()).hexdigest() ==
         "224b5d3d607d9c37df4f694748b63a220e94b91898df6bc554d0bd64c73eeafe",
         "changed admission proof")
    from candidate_host import CASE
    lines = []

    def collect(owner, line):
        if "finite admission qualification" in line:
            need(owner == CASE, "wrong admission output owner")
            lines.append(line)

    rust_results.parse(log, on_output=collect)
    need(lines == [
        f'finite admission qualification: {proof["hostile_datagrams"]} hostile packets, '
        f'{proof["budget_refusals"]} budget refusals, '
        f'{sum(proof["protected_completions_per_owner"])} complete protected responses; '
        'original expiry and released-route refusal passed; caller round-robin, no sustained-availability claim'
    ], "admission disagreement")


def report(record):
    plan = record["plan"]
    lines = ["# Coaptic host tests", "", f"Coaptic {plan['core']} with validation {plan['suite']}.",
             "Each Cargo listing is compared with the named results of the same executable. "
             "The runs include ignored tests. A failure is preserved. An incomplete or inconsistent "
             "log leaves that profile unverified. Feature configurations overlap. The idle control "
             "is a smoke test. These counts do not measure interoperability or performance.", "",
             "[Record](record.json) · [Inputs](plan.json)", "",
             "| Profile | Passed | Failed | Ignored | Filtered | Status |",
             "|---|---:|---:|---:|---:|---|"]
    if plan["schema"] == TOOL_SCHEMA:
        lines[4:4] = ["Peer and in-memory admission fixtures use validation "+
                      plan["prepared"]["suite"]["commit"]+". Their source export matches the same core. "
                      "The admission result does not establish sustained operation.", ""]
    for name, job in record["jobs"].items():
        row = f"| [{name}]({name}-run.log) ([list]({name}-list.log))"
        if "error" in job:
            lines.append(row+" | – | – | – | – | BLOCKED |")
        else:
            data = job["results"]
            status = "FAIL" if data["failed"] else "PASS"
            lines.append(row+f" | {data['passed']} | {data['failed']} | 0 | 0 | {status} |")
    return "\n".join(lines)+"\n"


def stage_digest(root):
    """Only regular prepared inputs may be consumed. Build output belongs in the shared lane."""
    tree = sha256()
    for path in sorted(root.rglob("*")):
        need(not path.is_symlink(), "unexpected link in staged peers")
        if path.is_file():
            name = path.relative_to(root).as_posix().encode("utf8")
            tree.update(len(name).to_bytes(4, "big")+name+sha256(path.read_bytes()).digest())
    return tree.hexdigest()


def verify(directory, *, adapters=False):
    record = json.loads((directory/"record.json").read_bytes())
    plan = json.loads((directory/"plan.json").read_bytes())
    roster = EXTRA if adapters else PROFILES
    driver = plug.digest(Path(__file__))
    if not adapters and plan["suite"] == "bde3b824e4faeab671ff26e1ab7fc747d550d690":
        driver = "f4dbf7e9d5d5b9e7946ef3c7cdc1fca61c03af7503f2e3ff75d5b6a9e10a9b7e"
    need(record["plan"] == plan and plan["schema"] == (TOOL_SCHEMA if adapters else SCHEMA) and
         plan["commands"] == {name: commands(name) for name in roster} and
         list(record["jobs"]) == list(roster) and record["after"] == [plan["suite"], plan["core"]]
         and plan["driver"] == driver, "wrong source or missing feature job")
    if adapters:
        need(plan["stage"] == stage_digest(directory/"source")
             and plan["prepared"]["suite"]["commit"] == plan["suite"]
             and plan["catalog"]["commit"] == plan["suite"]
             and plan["catalog"]["inputs"] == ["tests/plugtest/td-coap4"], "changed peer test inputs")
        need(plan["directories"] == {name: run_existing.JOBS[name][0].removeprefix("coaptic/") for name in TOOLS}
             and set(plan["tool_locks"]) == set(TOOLS) and plan["prepared"]["core"]["commit"] == plan["core"]
             and all(re.fullmatch("[a-f0-9]{64}", h) for h in plan["tool_locks"].values()),
             "wrong tool lock or workspace")
    failed = False
    sources = set()
    peer_sources = set()
    for name, receipt in record["jobs"].items():
        need("error" not in receipt and receipt == json.loads((directory/(name+".json")).read_bytes()),
             name+" unverified or altered receipt")
        result = check_job(directory, name, receipt)
        need(result == receipt["results"], "changed feature verdict")
        (peer_sources if name in PEERS else sources).add(result["source"])
        failed |= bool(result["failed"])
    need(len(peer_sources) == int(adapters), "different prepared sources")
    need(len(sources) == 1 and (directory/"matrix.md").read_bytes() == report(record).encode(), "report drift")
    print("Verified", directory/"matrix.md", flush=True)
    return int(failed)


def capture(directory, core, *, adapters=False):
    roster = EXTRA if adapters else PROFILES
    core = core.resolve(strict=True)
    lane = Path(os.environ.get("CARGO_TARGET_DIR", ""))
    directory = directory.parent.resolve(strict=True)/directory.name
    need(lane.is_absolute() and not directory.exists() and
         all(not directory.is_relative_to(base) for base in (core, plug.SUITE, lane)), "private output required")
    env = plug.environment("stable")

    def heads():
        return [plug.prepare_current.head(p, None) for p in (plug.SUITE, core)]

    suite, revision = heads()
    plan = dict(schema=TOOL_SCHEMA if adapters else SCHEMA, suite=suite, core=revision, driver=plug.digest(Path(__file__)),
                lock=plug.digest(core/"Cargo.lock"), system=platform.platform(), machine=platform.machine(),
                commands={name: commands(name) for name in roster}, settings=run_existing.SETTINGS,
                **{t: subprocess.check_output([t, "+stable", "-Vv"], cwd=core, env=env,
                                              text=True).strip() for t in ("cargo", "rustc")})
    directory.mkdir()
    if adapters:
        import current_cli_observe
        prepared = directory/"source"
        prepare = plug.prepare_current
        plan["prepared"] = prepare.prepare(plug.SUITE, core, prepared, suite, revision)
        need(plan["prepared"] == current_cli_observe.check_export(prepared, core), "wrong peer archive")
        # The process-peer export lacks the five YAML inputs compiled into the admission crate.
        plan["catalog"] = prepare.export(plug.SUITE, suite, prepared, ("tests/plugtest/td-coap4",))
        plan["stage"] = stage_digest(prepared)
        need(plan["prepared"]["core"]["commit"] == revision, "wrong prepared core")
        plan["directories"] = {name: run_existing.JOBS[name][0].removeprefix("coaptic/") for name in TOOLS}
        plan["tool_locks"] = {name: plug.digest(core/path/"Cargo.lock")
                              for name, path in plan["directories"].items()}
    plug.save(directory/"plan.json", plan)
    jobs = {}
    for name in roster:
        work = core
        if name in TOOLS:
            work = core/plan["directories"][name]
        elif name in PEERS:
            work = prepared
        print(plug.plug_current.now(), name, flush=True)
        job = jobs[name] = dict(commands=commands(name))
        for key, argv in commands(name).items():
            path = directory/(name+"-"+key+".log")
            start = time.monotonic_ns()
            with path.open("xb") as stream:
                local = env.copy()
                if name == "admission" and key == "run":
                    local["COAPTIC_CLOUD_PROGRESS_REPORT"] = str(directory/"progress.json")
                proc = subprocess.run(argv, cwd=work, env=local, stdout=stream, stderr=subprocess.STDOUT)
            job[key] = dict(exit=proc.returncode, elapsed_ns=time.monotonic_ns()-start, sha256=plug.digest(path))
        try:
            job["results"] = check_job(directory, name, job)
            print(name, job["results"]["passed"], job["results"]["failed"], flush=True)
        except (ValueError, KeyError, OSError, RuntimeError, AssertionError) as error:
            job["error"] = str(error)
            print(name, "unverified", job["error"], flush=True)
        plug.save(directory/(name+".json"), job)
    if adapters:
        need(plan["stage"] == stage_digest(prepared), "changed prepared peers")
    record = dict(plan=plan, jobs=jobs, after=heads())
    plug.save(directory/"record.json", record)
    with (directory/"matrix.md").open("x", encoding="utf8", newline="\n") as stream:
        stream.write(report(record))
    return verify(directory, adapters=adapters)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("action", choices=("capture", "verify"))
    cli.add_argument("directory", type=Path)
    cli.add_argument("--core", type=Path)
    cli.add_argument("--adapters", action="store_true", help="Run the four Coaptic tools and the prepared peer and admission tests")
    args = cli.parse_args()
    if args.action == "capture":
        if not args.core:
            cli.error("--core is required to capture")
        sys.exit(capture(args.directory, args.core, adapters=args.adapters))
    sys.exit(verify(args.directory, adapters=args.adapters))
