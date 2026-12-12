"""Same-binary grouped CON diagnostic, never a cross-library performance verdict."""
import argparse
import json
from pathlib import Path
import statistics
import subprocess
import sys

from development_suite import verify_prepared, identity, SUITE, fingerprint
from native_diagnostic import (measure, validate_report, validate_profile_resources, cpu_cost,
                               process_cycle_cost, digest)

OPS, RATE, WARMUP = 800, 400, 32
SERVER = "coaptic-async"
CASES = (("device-fixed", 64, 2), ("device-fixed", 4096, 2),
         ("service-fixed", 64, 4), ("service-fixed", 16384, 4))


def plan():
    return [dict(profile=profile, size=size, security=security, width=width if arm == "B" else 1,
                 order=order, slot=slot)
            for order in ("ABBA", "BAAB")
            for profile, size, width in CASES
            for security in ("unprotected", "oscore")
            for slot, arm in enumerate(order)]


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def completion_bounds(report, period):
    """Conservative counts at or beyond the next scheduled dispatch.

    Start delays and service samples are unpaired. Max delay bounds each
    candidate. Total delay bounds how many candidates can coexist.
    """
    times = report["latencies_ns"]
    late = report["pacing_late_operations"]
    missed = report["pacing_missed_period_operations"]
    total = report["pacing_total_lateness_ns"]
    peak = report["pacing_max_lateness_ns"]
    require(0 <= missed <= late <= len(times) and period > 0
            and (peak > 0) == (late > 0) and (peak >= period) == (missed > 0)
            and peak <= report["elapsed_ns"], "impossible dispatch delay")
    minimum = peak + max(0, missed - 1) * period + max(0, late - max(1, missed))
    maximum = missed * peak + (late - missed) * min(peak, period - 1)
    require(minimum <= total <= maximum, "impossible total dispatch delay")
    already = sum(t >= period for t in times)
    lower = max(missed, already, int(peak + min(times) >= period))
    ordered = sorted(times, reverse=True)
    # Missing starts require at least a full period. For an upper bound,
    # pair them with the shortest services, leaving the cheapest other misses.
    budget = total - (peak + (missed - 1) * period if missed else 0)
    upper = missed
    for t in ordered[:len(times) - missed]:
        cost = max(0, period - t)
        if cost > min(peak, period - 1) or cost > budget:
            break
        if cost and upper >= late + already:
            break
        budget -= cost
        upper += 1
    require(lower <= upper, "inconsistent scheduled completions")
    return lower, upper


def summary(raw, spec, build):
    n, size, security = spec["width"], spec["size"], spec["security"]
    report = raw["report"]
    validate_report(report, size, OPS, "spin", security, RATE, n,
                    independent_endpoints=n > 1, group_starts=n > 1)
    ledger = raw["server_resources"]
    validate_profile_resources(ledger, SERVER, spec["profile"], size, security, 1472)
    expected = OPS * ((size + 1023) // 1024)
    require(raw["observed_sources"] == build["sources"]
            and raw["server_kind"] == ledger["server_kind"] == SERVER
            and all(raw[k + "_sha256"] == build["binaries"][k]["sha256"] for k in ("server", "client"))
            and raw["concurrency"] == n and raw["independent_endpoints"] is (n > 1)
            and report["warmup"] == WARMUP and report["operation_deadline_ms"] == 1000
            and report["sent_datagrams"] == report["received_datagrams"] == expected,
            "changed load, build, deadline or packet budget")
    before, after, idle = raw["before"], raw["after"], raw["idle"]
    costs = cpu_cost(before, after, OPS)
    require(costs == raw["cpu_cost"] and idle["after"] == before and idle["elapsed_ns"] >= 10**9,
            "CPU boundary mismatch")
    idle_cost = cpu_cost(idle["before"], before, 1)
    cycles = process_cycle_cost(before, after, OPS)
    require(cycles == raw["windows_process_cycles"]["cost"], "cycle counters disagree")
    completion_bounds(report, n * 10**9 // RATE)
    times = sorted(report["latencies_ns"])
    require(times[0] > 0, "zero service time")
    require(times[-1] < 1_000_000_000, "completion at or past deadline")
    require(raw["cpu_boundary"] == "post-warmup ready/run to measured/report; excludes JSON formatting"
            and raw["phase_durations_seconds"]["resource_window"] == raw["resource_window_ns"] / 1e9
            and raw["resource_window_ns"] >= report["elapsed_ns"]
            and raw["requested_operations_per_second"] == RATE, "wrong measurement gate")
    median, tail = statistics.median(times), times[OPS * 99 // 100 - 1]
    return dict(p50_ns=median, p99_ns=tail, maximum_ns=times[-1], jitter_ns=tail - median,
                service_over_group_period=sum(v > n * 10**9 // RATE for v in times),
                missed_starts=report["pacing_missed_period_operations"],
                useful_per_second=OPS * 1e9 / report["elapsed_ns"],
                **{k + "_idle_fraction": idle_cost[k]["total_seconds"] * 1e9 / idle["elapsed_ns"]
                   for k in ("client", "server")},
                **{k + "_cpu_ns": costs[k]["ns_per_verified_operation"] for k in ("client", "server")},
                **{k + "_cycles": cycles[k]["cycles_per_verified_operation"] for k in ("client", "server")})


def verify(result):
    require(result["plan"] == plan() and result["operations"] == OPS and result["rate"] == RATE
            and result["warmup"] == WARMUP and result["build"]["passed"] is True, "wrong plan")
    if "seal" in result:
        require(result["seal"] == fingerprint({k: v for k, v in result.items() if k != "seal"}),
                "changed capture")
    legacy = result.get("seal") == "0988ae9edc1c6015a503980c35735a568f5c039b903e19166ab1c9e5144d75b8"
    seen = set()
    for spec, row in zip(plan(), result["rows"], strict=True):
        require(row["spec"] == spec, "wrong order")
        if row["status"] == "PASS":
            report = row["raw"]["report"]
            if not legacy:
                require("dispatch_indices" in report and "start_delays_ns" in report,
                        "missing scheduled samples")
                if result["build"]["host"]["machine"].lower() in ("amd64", "x86_64", "arm64", "aarch64"):
                    require(report["timing_heap_bytes"] >= 24 * OPS, "understated timing storage")
            key = fingerprint(report["latencies_ns"])
            require(key not in seen, "repeated window")
            seen.add(key)
            require(row["summary"] == summary(row["raw"], spec, result["build"]), "wrong summary")
        else:
            require(row["status"] == "FAIL" and row["reason"] and "summary" not in row, "invalid failure")


def run(prepared, output):
    build, paths = verify_prepared(prepared)
    require(identity(SUITE / "coaptic") == build["sources"]["core"], "core changed")
    runner = identity(SUITE)
    changed = subprocess.check_output(["git", "-C", str(SUITE), "diff", "--name-only",
                                       build["sources"]["suite"]["commit"], runner["commit"]], text=True)
    require(set(changed.splitlines()) <= {"tools/benchmark/group_control.py"},
            "suite changed outside this driver since preparation")
    output.mkdir(exist_ok=False)
    result = dict(plan=plan(), operations=OPS, rate=RATE, warmup=WARMUP,
                  runner=runner, script_sha256=digest(Path(__file__)), build=build, rows=[])
    (output / "plan.json").write_text(json.dumps(result))
    for i, spec in enumerate(plan()):
        n = spec["width"]
        row = dict(spec=spec, status="FAIL")
        result["rows"].append(row)
        try:
            raw = measure(Path(paths["server"]), Path(paths["client"]), spec["size"], OPS, WARMUP,
                          1000, "spin", spec["security"], server_kind=SERVER, rate=RATE, cpu_gated=True,
                          phase_timeout_seconds=30, concurrency=n, independent_endpoints=n > 1,
                          resource_profile=spec["profile"], windows_process_cycles=True, group_starts=n > 1,
                          build_sources=build["sources"], sample_idle=True)
            row["raw"] = raw
            require("dispatch_indices" in raw["report"] and "start_delays_ns" in raw["report"],
                    "new measurements require paired timing samples")
            row.update(summary=summary(raw, spec, build), status="PASS")
        except Exception as exc:
            row.update(reason=str(exc), diagnostic=getattr(exc, "diagnostic", None))
        print(i, row["status"], row.get("reason", "")[:120], flush=True)
        (output / f"{i}.json").write_text(json.dumps(row, allow_nan=False))
    require(identity(SUITE) == runner and identity(SUITE / "coaptic") == build["sources"]["core"],
            "source changed during capture")
    result["seal"] = fingerprint(result)
    verify(result)
    (output / "results.json").write_text(json.dumps(result, allow_nan=False))
    return int(any(r["status"] != "PASS" for r in result["rows"]))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("prepared", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    sys.exit(run(args.prepared, args.output))
