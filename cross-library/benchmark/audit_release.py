"""Rehearse the December evidence replay and test suite without any device access."""
import argparse
import audit_cases
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
TOOLS = HERE.parents[1] / "tools"
CAPTURE = HERE / "evidence/windows-20261211"
ARCHIVE_SHA256 = "4698d57c5bd7f279c8b7199c3bbac718890a77284e99cc92dc0da787f6e5e671"
CHECKS = ("existing", "check_scale", "check_udp_replay", "check_replay_plug", "common_gate", "audit_five", 'check_long', 'check_reverse', 'check_deadline', "check_link", "check_performance", "check_current", "check_candidate", "check_soak", "check_selected", "check_tokens", "check_lan_client", "check_ethernet", "process_audit", "check_aiocoap_state", "check_aiocoap_client_state", "check_dispatch", "check_c_mode", "check_inventory",
          "check_paired_host", "check_observe", "check_upload", "check_group",
          "check_discovery", "check_recovery", "check_wait", "check_bundle",
          "check_process", "check_stability")


def run(cwd, *args):
    env = dict(os.environ, PYTHONNOUSERSITE="1", PYTHONPATH=str(TOOLS / "interop"),
               PYTHONUTF8="1", PYTHONDONTWRITEBYTECODE="1")
    proc = subprocess.run([sys.executable, "-B", *args], cwd=cwd, env=env,
                          capture_output=True, encoding="utf8", timeout=180)
    if proc.returncode:
        sys.stderr.write(proc.stdout + proc.stderr)
        raise RuntimeError(f"failed {args[0]} in {cwd.name}")
    return proc



def benchmark_modules(directory):
    """Run new modules automatically and refuse loss of a baseline module."""
    baseline = set((directory/"audit_modules.txt").read_text(encoding="ascii").split())
    present = {p.stem for pattern in ("test_*.py","*_tests.py") for p in directory.glob(pattern)}
    if not baseline or baseline-present:
        raise ValueError("missing benchmark modules "+str(sorted(baseline-present)))
    return tuple(sorted(present))


def verify_summary(summary):
    import re
    counts = re.findall(r"^Ran ([1-9]\d*) tests? in [^\n]+$",summary,re.M)
    lines=summary.strip().splitlines()
    if (len(counts)!=1 or lines[-1]!="OK" or lines.count("OK")!=1
            or any(audit_cases.contradictory(line) for line in lines)):
        raise ValueError("missing, skipped or incomplete release tests")
    return int(counts[0])


def load_archive():
    source = CAPTURE / "results.json"
    raw = source.read_bytes().replace(b"\r\n", b"\n")
    if sha256(raw).hexdigest() != ARCHIVE_SHA256:
        raise ValueError("unexpected archived record for this release rehearsal")
    return json.loads(raw)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--require-ready", action="store_true",
                        help="also fail when the validation suite is incomplete")
    parser.add_argument("--live-existing", nargs=2, type=Path, metavar=("PREPARED_REPORT", "NEW_OUTPUT"),
                        help="after offline verification, run the prepared host suites and write fresh views")
    parser.add_argument("--esphome-python", type=Path, default=Path(sys.executable))
    args = parser.parse_args()
    source = CAPTURE / "results.json"
    evidence = load_archive()
    for check in CHECKS:
        proc = run(HERE, check + ".py", source)
        print(check, proc.stdout.splitlines()[0], flush=True)
    run(HERE, "review_lan.py", source)
    missing = subprocess.run([sys.executable, "-I", "-S", "-B", "review_lan.py", source],
                             cwd=HERE, text=True, capture_output=True, timeout=30)
    if (missing.returncode != 1 or missing.stdout
            or missing.stderr.strip() != "Local review rejected. Inspect the input privately."):
        raise ValueError("review failed to suppress dependency diagnostics")
    print("Local-only aggregate and private rejection verified.")
    run(HERE, CAPTURE / "classic/check_trial.py")
    print(run(HERE, "check_receiver.py").stdout.strip())
    print(run(HERE, "readiness.py").stdout.strip())
    print(run(HERE, "release_progress.py").stdout.strip())
    run(HERE, "comparisons.py", source, "--check")
    print("Reproduced the interactive matrix and its evidence pointers.")
    rendered = run(HERE, "report.py", source).stdout
    if rendered != (CAPTURE / "matrix.md").read_text(encoding="utf8"):
        raise ValueError("rendered matrix differs from the archive")
    print("Classic trial verified. Matrix reproduced with normalized line endings.")
    checks = [(HERE, benchmark_modules(HERE))]
    if args.require_ready:
        import portable_host
        portable_host.execute(run,verify_summary)
    else:
        checks.extend([
            (TOOLS / "esphome", ("test_read_ack_wire",)),
            (TOOLS / "interop", ("test_prepare_current", "test_runner", "test_observe_profiles")),
            (TOOLS / "benchmark", ("test_native_diagnostic", "test_udp_readiness", "test_development_suite", "test_paired_timing", "test_host_control")),
        ])
    for cwd, modules in checks:
        if cwd == HERE:
            proc = run(cwd, "audit_cases.py", *(["--strict"] if args.require_ready else []))
            headers = [line for line in proc.stdout.splitlines() if line.startswith("Benchmark ")]
            count = verify_summary(proc.stderr)
            if len(headers)!=1:
                raise ValueError("missing benchmark method census")
            if args.require_ready:
                approved = audit_cases.baseline()
                if count!=len(approved) or headers[0]!=audit_cases.header(audit_cases.BENCH,approved):
                    raise ValueError("changed benchmark inventory")
            print(headers[0],flush=True)
        else:
            proc = run(cwd, "-m", "unittest", *modules)
        print(proc.stderr.strip(), flush=True)
        verify_summary(proc.stderr)
    import scope_gate
    index = json.loads((CAPTURE/"extended/progress.json").read_bytes())
    gate = scope_gate.evaluate(index)
    if index["gate"] != gate or index["readiness"] != gate["status"]:
        raise ValueError("stale release status")
    print(f"Replay succeeded. Suite {gate['status']}. "
          f"Coaptic qualification {index['qualification']}.")
    if args.live_existing:
        import existing
        status = existing.live(evidence, *args.live_existing, args.esphome_python)
        if status:
            return status
    return 3 if args.require_ready and gate["status"] != "PASS" else 0


if __name__ == "__main__":
    sys.exit(main())
