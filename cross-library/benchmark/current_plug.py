"""Capture or replay a private, fresh CoAP#4 run. Launch inside the registered Cargo lane.

From the validation root with Python 3.11+ and a working python3 on PATH:
  python -B cross-library/benchmark/current_plug.py capture --core ../coaptic --output ../private/new
  python -B cross-library/benchmark/current_plug.py verify ../private/new

Use clean local commits and a new directory outside both repositories. The
working copies never receive lockfile edits. Retain the entire output privately.
"""
import argparse
from collections import Counter
from hashlib import sha256
from itertools import islice
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib

import current_app
import current_engine
import current_obs_trace
import plug_integrity
import existing
from existing import SUITE, need
import plug_current
import plug_q_check
from plug_recovery import clone, git
import plug_report
import run_existing

sys.path.insert(0, str(SUITE/"tools"))
from interop import prepare_current
sys.path.pop(0)

SCHEMA = "current-coap4/1"
FLAGS = [arg.replace("units=23", "units=43") for arg in plug_current.FLAGS]
PEERS = {"coaptic": "0.0.10", "coap": "0.28.1", "webrtc-dtls": "0.12.0"}
BUDGET = 1024**3


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def save(path, value):
    with path.open("x", encoding="utf8", newline="\n") as stream:
        json.dump(value, stream, indent=2, allow_nan=False)
        stream.write("\n")


def commands(toolchain, profile=current_app.CURRENT_APP):
    need(re.fullmatch(r"(?:stable|1\.\d+\.\d+)", toolchain), "unexpected Rust toolchain")
    flags = FLAGS if profile == current_app.ORIGINAL_APP else [
        value.replace("units=43", "units=47" if profile == current_app.PREVIOUS_APP else "units=53")
        for value in FLAGS]
    for name, cwd, args in islice(run_existing.plan(SUITE), 2):
        yield name, cwd, ["cargo", "+"+toolchain, "test", *flags, *args[2:]]


def environment(toolchain):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("COAPTIC_", "RUST_TEST_", "CARGO_PROFILE_"))
           and k not in ("PYTHONPATH", "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_BUILD_TARGET")}
    env.update(run_existing.SETTINGS, RUSTUP_TOOLCHAIN=toolchain, CARGO_NET_OFFLINE="true")
    # On Windows the Store alias otherwise masks the prepared venv helper.
    env["PATH"] = str(Path(sys.executable).parent) + os.pathsep + env.get("PATH", "")
    return env


def identity(tree, report, env):
    # CreateProcess may resolve bare executable names on the parent PATH.
    helper = shutil.which("python3", path=env["PATH"])
    need(helper and "windowsapps" not in helper.lower(), "missing prepared Python 3 helper")
    args = [helper, "-B", "tools/verify_prepared_capture.py",
            "--expected-core", env["COAPTIC_PREPARED_CAPTURE_CORE"],
            "--expected-suite", env["COAPTIC_PREPARED_CAPTURE_SUITE"],
            "--prepared-report", str(report)]
    proof = json.loads(subprocess.check_output(args, cwd=tree, env=env, timeout=240))
    selected = prepare_current.selected_lock((tree/"Cargo.syn3.lock").read_bytes())
    need((tree/"Cargo.lock").read_bytes() == selected, "unexpected prepared lock")
    packages = tomllib.loads(selected.decode())["package"]
    for name, version in PEERS.items():
        need([p["version"] for p in packages if p["name"] == name] == [version], "wrong peer "+name)
    return dict(proof=proof, core_lock=digest(tree/"coaptic/Cargo.lock"),
                fixtures=existing.prepared_fixtures(json.loads(report.read_bytes())["fixtures"]),
                backend=git(tree, "rev-parse", "HEAD:vendor/webrtc-dtls"))


def parse_job(name, raw, job, cwd, args, profile=current_app.CURRENT_APP):
    if name == "app":
        parsed = current_app.parse_current_app(raw, job["exit"], profile)
    else:
        parsed = current_engine.parse_current_engine(raw, job["exit"])
    parsed.update(exit=job["exit"], elapsed_ns=job["elapsed_ns"], command=args,
                  cwd=cwd, log_sha256=sha256(raw).hexdigest())
    if name == "app":
        existing.validate_job(name, parsed, cwd, args)
    else:
        plug_q_check.validate(name, parsed, cwd, args)
        existing.check_engine(parsed, existing.fixtures())
    return parsed


def policies(out, record):
    proof = record["inputs"]["proof"]
    controls = {}
    for suffix in ("", "-gcm"):
        name = "dtls-record-policy"+suffix
        folder = out/"captures"/name
        path = folder/"report.json"
        data = json.loads(path.read_bytes())
        source = data["provenance"]
        need(all(source[k] == proof[k] for k in ("suite", "core")) and
             source["compiler"] == record["rustc"] and
             source["backend_git_tree"] == record["inputs"]["backend"], "different control source")
        controls[name] = dict(complete=data["complete"], mutations=data["mutation_refusals"],
                              cipher=source["cipher_suite"], backend=source["backend_git_tree"],
                              literal=source["literal_dtls02"], cases=data["cases"], report=digest(path),
                              captures=[digest(folder/f"case-{i}.pcap") for i in range(3)])
    return plug_report.policies(controls)


def artifacts(out):
    return {p.relative_to(out).as_posix(): digest(p)
            for p in sorted((out/"captures").rglob("*")) if p.is_file()}


def check_traces(out, record):
    start, end = plug_report.span(record, sum(job["elapsed_ns"] for job in record["jobs"].values()))
    app_start = int(start.timestamp()*1e6) + record["jobs"]["engine"]["elapsed_ns"]//1000
    args = (out, record["jobs"]["app"], app_start, int(end.timestamp()*1e6))
    result = current_obs_trace.verify(*args)
    result["rows"].extend(current_obs_trace.verify_reverse(*args))
    result["limits"] += (" OBS_01 uses the Coaptic client tap with the stock coap-rs server. "
                         "Its Plugtest requires an ACK registration with Content-Format. "
                         "A two-packet fault capture cannot establish notification delivery.")
    if record["plan"]["profile"] == current_app.CURRENT_APP:
        result["rows"].extend(current_obs_trace.verify_reverse(*args, number="10"))
        result["limits"] += (" OBS_10 uses the same stock listener. A distinct GET on the same client socket "
                             "must return the latest value and preserve the original observation through "
                             "two more updates. Continued delivery alone cannot qualify registration.")
    return result


def review(out):
    record = json.loads((out/"record.json").read_bytes())
    plan = json.loads((out/"plan.json").read_bytes())
    need(plan == record["plan"] and plan["schema"] == SCHEMA and
         plan["profile"] in current_app.PROFILES and plan["peers"] == PEERS and
         (plan["profile"] == current_app.ORIGINAL_APP) ==
         (plan["suite"] == "1e79ed3a72345d101ba9c4fe778412e927ff5270") and
         plan["settings"] == run_existing.SETTINGS, "changed campaign plan")
    driver = digest(Path(__file__))
    if plan["profile"] == current_app.PREVIOUS_APP:
        need(plan["suite"] == "1a0cc0d9669fc129d8ccb2853709c27438b9a17b", "unknown prior driver")
        driver = "2b6b3da0bc93f4fccbe5b31d70215e43154eb82fd29b38b8d5c9a1e3ed37eff9"
    plug_integrity.verify_inputs(out, record, driver)
    data = record["inputs"]
    proof = data["proof"]
    point = proof["suite"]["prepared_checkpoint"]
    need(proof["suite"]["revision"] == plan["suite"] and
         proof["core"] == dict(revision=plan["core"], dirty=False) and
         point["report_sha256"] == digest(out/"prepared.json") and
         point["locks"]["Cargo.lock"] == prepare_current.SELECTED and
         data["fixtures"] == existing.fixture_hashes(), "source identity mismatch")
    need(set(record["jobs"]) == set(record["rebuild"]) == {"engine", "app"}, "job population")
    locations = set()
    for name, cwd, args in commands(plan["toolchain"], plan["profile"]):
        job = record["jobs"][name]
        raw = (out/(name+".log")).read_bytes()
        need(job == parse_job(name, raw, job, cwd, args, plan["profile"]), "changed "+name+" result")
        need(job == json.loads((out/(name+".json")).read_bytes()), "mismatched job receipt")
        locations.add(plug_integrity.verify_build(name, raw, record["rebuild"][name]))
    need(len(locations) == 1, "mixed source trees or build lanes")
    if plan["profile"] != current_app.ORIGINAL_APP:
        need(record["observe"] == check_traces(out, record), "changed Observe results")
    else:
        need("observe" not in record, "unsupported Observe claims")
        plug_report.span(record, sum(job["elapsed_ns"] for job in record["jobs"].values()))
    need(artifacts(out) == record["captures"], "changed capture evidence")
    app = record["jobs"]["app"]
    controls = [] if any("dtls::record_policy::" in name for name in app["failed"]) else policies(out, record)
    need(controls == record["controls"], "changed control summaries")
    return record, current_app.td_matrix(record)


def outcome(record, rows):
    if any(job["exit"] for job in record["jobs"].values()):
        return 1
    verdicts = {s for row in rows for s, _ in row["cells"]}
    return 1 if "FAIL" in verdicts else 2 if verdicts & {"PARTIAL", "BLOCKED"} else 0


def render(record, rows):
    plan = record["plan"]
    lines = ["# Private CoAP#4 matrix", "",
             f"Coaptic {PEERS['coaptic']} at {plan['core']}, validation at {plan['suite']}.",
             f"Profile {plan['profile']} on {record['system']} {record['target']}.",
             "Engine results are grouped in-memory assertions. App results use UDP loopback and "
             "coap-rs 0.28.1. Self-pairs are controls. CORE_01 includes a second exchange.",
             "The shared webrtc-dtls 0.12.0 bridge supplies DTLS. DTLS_03 uses /secure. "
             "The separate record-policy controls cannot satisfy the literal DTLS_02 alert. "
             "No independent DTLS, device, performance or certification claim.", "",
             "[Record](record.json) · [Engine log](engine.log) · [App log](app.log) · "
             "[Prepared sources](prepared.json)", ""]
    for name, job in record["jobs"].items():
        lines.append(f"- {name} had {len(job['passed'])} passed and {len(job['failed'])} failed tests, "
                     f"exit {job['exit']}.")
        lines.extend(f"  - FAILED {failure}" for failure in job["failed"])
    counts = Counter(s for row in rows if row["group"] != "6LoWPAN" for s, _ in row["cells"][1:])
    lines.extend(["", "App directions excluding 6LoWPAN — " +
                  ", ".join(f"{n} {s}" for s, n in sorted(counts.items()))+".", ""])
    if "observe" in record:
        lines.extend([record["observe"]["limits"], ""])
        for item in record["observe"]["rows"]:
            label = item["case"]+" "+item["arm"]
            details = item["status"]+", wire "+item["wire"]
            if "deliveries" in item:
                details += f", {item['deliveries']} deliveries"
            if "limitation" in item:
                details += ". "+item["limitation"]
            lines.append(f"- [{label}]({item['path']}) {details}")
        lines.append("")
    for control in record["controls"]:
        lines.append(f"- {control['cipher']} record policy {control['status']}, "
                     f"{control['mutations']} evidence mutations rejected.")
    lines += ["", "| ID | Fixture | Engine | " + " | ".join(existing.PAIRS) + " |",
              "|---|---|---|---|---|---|"]
    for row in rows:
        cells = [s + (" "+why if s in ("FAIL", "NOT TESTED", "BLOCKED", "PARTIAL") else "")
                 for s, why in row["cells"]]
        fields = [row["id"], row["objective"], *cells]
        lines.append("| " + " | ".join(t.replace("|", r"\|") for t in fields) + " |")
    return "\n".join(lines)+"\n"


def capture(core, out, toolchain):
    core = core.resolve(strict=True)
    out = out.parent.resolve(strict=True) / out.name
    need(not out.exists() and not any(out.is_relative_to(path) for path in (SUITE, core)),
         "use a new private output outside both repositories")
    env = environment(toolchain)
    lane = Path(env.get("CARGO_TARGET_DIR", ""))
    need(lane.is_absolute() and not out.is_relative_to(lane) and not lane.is_relative_to(out),
         "set the registered absolute Cargo target directory outside the evidence")
    suite_sha = prepare_current.head(SUITE, None)
    core_sha = prepare_current.head(core, None)
    size = sum(int(line.split()[3]) for root, sha in ((SUITE, suite_sha), (core, core_sha))
               for line in git(root, "ls-tree", "-rl", sha).splitlines() if " blob " in line)
    need(size < BUDGET and shutil.disk_usage(out.parent).free > 2*BUDGET,
         "temporary source copy exceeds its budget")
    helper = shutil.which("python3", path=env["PATH"])
    need(helper and "windowsapps" not in helper.lower(), "python3 must resolve to a working interpreter")
    plan = dict(schema=SCHEMA, suite=suite_sha, core=core_sha, profile=current_app.CURRENT_APP,
                peers=PEERS, settings=run_existing.SETTINGS, toolchain=toolchain,
                helper=digest(Path(helper)), checkout_bytes=size, driver=digest(Path(__file__)))
    out.mkdir(mode=0o700)
    save(out/"plan.json", plan)
    report = out/"prepared.json"
    with tempfile.TemporaryDirectory(dir=out, prefix="src-") as temp:
        tree = Path(temp)/"v"
        clone(SUITE, suite_sha, tree)
        clone(core, core_sha, tree/"coaptic")
        subprocess.run([sys.executable, "-B", "tools/prepare.py", "--select-macro-locks",
                        "--expected-revision", core_sha, "--output", str(report)],
                       cwd=tree, env=env, stdout=subprocess.DEVNULL, timeout=240, check=True)
        env.update(COAPTIC_PREPARED_CAPTURE_REPORT=str(report), COAPTIC_PREPARED_CAPTURE_CORE=core_sha,
                   COAPTIC_PREPARED_CAPTURE_SUITE=suite_sha, COAPTIC_OBSERVE_CAPTURE_DIR=str(out/"captures"))
        inputs = identity(tree, report, env)
        need(inputs["fixtures"] == existing.fixture_hashes(), "different Plugtest catalog")
        versions = {tool: subprocess.check_output([tool, "+"+toolchain, "-Vv"], cwd=tree, env=env,
                                                  text=True, timeout=60).strip() for tool in ("rustc", "cargo")}
        rec = dict(plan=plan, inputs=inputs, jobs={}, rebuild={}, started=plug_current.now(),
                   python=sys.version, system=platform.platform(), target=platform.machine(), **versions)
        save(out/"inputs.json", rec)
        errors = {}
        for name, cwd, args in commands(toolchain):
            print(plug_current.now(), name, flush=True)
            path = out/(name+".log")
            with path.open("xb") as stream:
                start = time.monotonic_ns()
                proc = subprocess.run(args, cwd=tree/cwd, env=env, stdout=stream, stderr=subprocess.STDOUT)
                elapsed = time.monotonic_ns()-start
            raw = path.read_bytes()
            job = dict(exit=proc.returncode, elapsed_ns=elapsed, cwd=cwd, command=args, log_sha256=digest(path))
            try:
                rec["rebuild"][name] = plug_current.built(raw, tree, name)
                job = parse_job(name, raw, job, cwd, args)
            except (ValueError, KeyError, OSError, RuntimeError, AssertionError) as error:
                errors[name] = str(error)
                print(name, "unverified", error, flush=True)
            rec["jobs"][name] = job
            save(out/(name+".json"), job)
            print(name, job["exit"], job.get("failed"), flush=True)
        rec.update(finished=plug_current.now(), captures=artifacts(out))
        need(inputs == identity(tree, report, env) and digest(Path(helper)) == plan["helper"],
             "source or helper changed during capture")
        if errors:
            save(out/"unverified.json", dict(record=rec, errors=errors))
            return 2
        app = rec["jobs"]["app"]
        rec["controls"] = ([] if any("dtls::record_policy::" in name for name in app["failed"])
                           else policies(out, rec))
        try:
            rec["observe"] = check_traces(out, rec)
        except (ValueError, KeyError, OSError, RuntimeError, AssertionError) as error:
            save(out/"unverified.json", dict(record=rec, errors={"observe": str(error)}))
            raise
        save(out/"record.json", rec)
    record, rows = review(out)
    with (out/"matrix.md").open("x", encoding="utf8", newline="\n") as stream:
        stream.write(render(record, rows))
    print(out/"matrix.md")
    return outcome(record, rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest="action", required=True)
    run = subs.add_parser("capture")
    run.add_argument("--core", type=Path, required=True)
    run.add_argument("--output", type=Path, required=True)
    run.add_argument("--toolchain", default="1.99.0")
    check = subs.add_parser("verify")
    check.add_argument("output", type=Path)
    args = parser.parse_args()
    if args.action == "capture":
        return capture(args.core, args.output, args.toolchain)
    record, rows = review(args.output)
    need((args.output/"matrix.md").read_bytes() == render(record, rows).encode(), "matrix drift")
    print("Verified private CoAP#4 record", args.output)
    return outcome(record, rows)


if __name__ == "__main__":
    sys.exit(main())
