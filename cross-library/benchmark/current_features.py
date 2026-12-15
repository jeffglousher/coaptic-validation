"""List then execute every test in each Coaptic host feature configuration.

Run capture once inside the registered lane, with clean repositories. Retain the
directory privately. Verification uses the saved Cargo and libtest output only.
"""
import argparse
from collections import Counter
from hashlib import sha256
import json
import os
from pathlib import Path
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
TOOL_SCHEMA = "coaptic-host-adapters/1"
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


def check_launch(event, label, name, root):
    target = event["target"]
    unit = target["name"]
    if name in TOOLS:
        package = "coaptic-"+name
        folder = root/"tools"/package
        need(unit == package.replace("-", "_") and target["kind"] == ["lib"]
             and portable(event["manifest_path"]) == folder/"Cargo.toml"
             and portable(target["src_path"]) == folder/"src/lib.rs"
             and label.replace(chr(92), "/") == "unittests src/lib.rs"
             and event["features"] == []
             and re.fullmatch(r"path\+file:.+#(?:"+package+r"@)?0\.0\.0", event["package_id"]),
             "wrong host adapter source, configuration or target")
        return unit
    companion = unit in ("coaptic_io", "shared")
    package = "coaptic-io" if companion else "coaptic"
    folder = root/"crates/coaptic-io" if companion else root
    lib = unit in ("coaptic", "coaptic_io")
    example = name.startswith("example")
    rel = "src/lib.rs" if lib else ("examples/" if example else "tests/")+unit+".rs"
    kind = ("proc-macro" if companion else "lib") if lib else ("example" if example else "test")
    need(portable(event["manifest_path"]) == folder/"Cargo.toml"
         and portable(target["src_path"]) == folder/rel
         and target["kind"] == [kind]
         and label.replace("\\", "/") == ("unittests " if lib or example else "")+rel
         and event["features"] == ([] if companion else FEATURES[name])
         and re.fullmatch(r"path\+file:.+#(?:"+package+r"@)?0\.0\.10", event["package_id"]),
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


def check_job(directory, name, receipt):
    need(receipt["commands"] == commands(name) and receipt["list"]["exit"] == 0, "different test plan")
    records = []
    for key in ("list", "run"):
        raw = (directory/(name+"-"+key+".log")).read_bytes()
        need(sha256(raw).hexdigest() == receipt[key]["sha256"], "changed log")
        records.append(split(raw, name))
    (source, listed, owners), (compiled, executed, launched) = records
    need(source == compiled and owners == launched, "different Cargo library sources")
    units = reconcile(listed, executed, receipt["run"]["exit"])
    for unit, required in expected(name).items():
        tests = units[owners[unit]]
        need(bool(tests["passed"] or tests["failed"]) == required, "unexpected test gate for "+unit)
    tests = [t for u in units.values() for t in u["passed"]+u["failed"]]
    if name == "fixed":
        need(len(tests) >= 2 and all(t.startswith("std_only_") for t in tests), "empty fixed-storage job")
    elif name not in TOOLS and not name.startswith("example"):
        need({"compact_service_refuses_long_tokens_and_recovers_at_eight_bytes",
              "wide_service_accepts_the_same_six_requests_through_thirty_two_bytes"} <= set(tests),
             "missing token capacity and recovery tests")
        need(tests.count(IDLE) == 1 and "td_coap_obs_all" in tests and "td_coap_block_all" in tests,
             "missing manual or protocol control")
    return dict(source=source, owners=owners, units=units, passed=sum(len(u["passed"]) for u in units.values()),
                failed=sum(len(u["failed"]) for u in units.values()))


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
    for name, job in record["jobs"].items():
        row = f"| [{name}]({name}-run.log) ([list]({name}-list.log))"
        if "error" in job:
            lines.append(row+" | – | – | – | – | BLOCKED |")
        else:
            data = job["results"]
            status = "FAIL" if data["failed"] else "PASS"
            lines.append(row+f" | {data['passed']} | {data['failed']} | 0 | 0 | {status} |")
    return "\n".join(lines)+"\n"


def verify(directory, *, adapters=False):
    record = json.loads((directory/"record.json").read_bytes())
    plan = json.loads((directory/"plan.json").read_bytes())
    roster = TOOLS if adapters else PROFILES
    driver = plug.digest(Path(__file__))
    if not adapters and plan["suite"] == "bde3b824e4faeab671ff26e1ab7fc747d550d690":
        driver = "f4dbf7e9d5d5b9e7946ef3c7cdc1fca61c03af7503f2e3ff75d5b6a9e10a9b7e"
    need(record["plan"] == plan and plan["schema"] == (TOOL_SCHEMA if adapters else SCHEMA) and
         plan["commands"] == {name: commands(name) for name in roster} and
         list(record["jobs"]) == list(roster) and record["after"] == [plan["suite"], plan["core"]]
         and plan["driver"] == driver, "wrong source or missing feature job")
    if adapters:
        need(plan["directories"] == {name: run_existing.JOBS[name][0].removeprefix("coaptic/") for name in roster}
             and set(plan["tool_locks"]) == set(roster)
             and all(re.fullmatch("[a-f0-9]{64}", h) for h in plan["tool_locks"].values()),
             "wrong tool lock or workspace")
    failed = False
    sources = set()
    for name, receipt in record["jobs"].items():
        need("error" not in receipt and receipt == json.loads((directory/(name+".json")).read_bytes()),
             name+" unverified or altered receipt")
        result = check_job(directory, name, receipt)
        need(result == receipt["results"], "changed feature verdict")
        sources.add(result["source"])
        failed |= bool(result["failed"])
    need(len(sources) == 1 and (directory/"matrix.md").read_bytes() == report(record).encode(), "report drift")
    print("Verified", directory/"matrix.md", flush=True)
    return int(failed)


def capture(directory, core, *, adapters=False):
    roster = TOOLS if adapters else PROFILES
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
    if adapters:
        plan["directories"] = {name: run_existing.JOBS[name][0].removeprefix("coaptic/") for name in roster}
        plan["tool_locks"] = {name: plug.digest(core/path/"Cargo.lock")
                              for name, path in plan["directories"].items()}
    directory.mkdir()
    plug.save(directory/"plan.json", plan)
    jobs = {}
    for name in roster:
        work = core/plan["directories"][name] if adapters else core
        print(plug.plug_current.now(), name, flush=True)
        job = jobs[name] = dict(commands=commands(name))
        for key, argv in commands(name).items():
            path = directory/(name+"-"+key+".log")
            start = time.monotonic_ns()
            with path.open("xb") as stream:
                proc = subprocess.run(argv, cwd=work, env=env, stdout=stream, stderr=subprocess.STDOUT)
            job[key] = dict(exit=proc.returncode, elapsed_ns=time.monotonic_ns()-start, sha256=plug.digest(path))
        try:
            job["results"] = check_job(directory, name, job)
            print(name, job["results"]["passed"], job["results"]["failed"], flush=True)
        except (ValueError, KeyError, RuntimeError, AssertionError) as error:
            job["error"] = str(error)
            print(name, "unverified", job["error"], flush=True)
        plug.save(directory/(name+".json"), job)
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
    cli.add_argument("--adapters", action="store_true", help="Run the four independent Coaptic tool workspaces")
    args = cli.parse_args()
    if args.action == "capture":
        if not args.core:
            cli.error("--core is required to capture")
        sys.exit(capture(args.directory, args.core, adapters=args.adapters))
    sys.exit(verify(args.directory, adapters=args.adapters))
