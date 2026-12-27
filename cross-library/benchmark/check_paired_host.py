"""Audit the repeated Windows C / Coaptic diagnostic with paired pacing."""
from copy import deepcopy
import json
from pathlib import Path
from statistics import median
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools/benchmark"))
from deadline_trace import analyze
from host_control import OPS, PERIOD_NS, RATE, SERVERS, regrade
from replay import require

# The archived Windows collector accounts for user and kernel time in 1/64 s ticks.
CPU_TICK_SECONDS = 1 / 64
MIN_CPU_TICKS = 20


def cpu_ticks(raw, role):
    """Use active process time only, before dividing by useful completions."""
    cost = raw["cpu_cost"][role]
    ticks = 0
    for field in ("user_seconds", "system_seconds"):
        value = cost[field]
        require(type(value) in (int, float) and 0 <= value < 2**64
                and value % CPU_TICK_SECONDS == 0, "invalid Windows CPU tick count")
        ticks += int(value / CPU_TICK_SECONDS)
    return ticks


def verify(run, prior):
    require(run["comparison"] == regrade(run), "wrong comparison")
    require(run["c_build"]["sha256"] == run["server_hashes"]["libcoap"]
            and run["c_build"]["commit"] == "851533c3cf63d16984d370ce39d586ecb3694971",
            "wrong C build")
    require(run["build"]["sources"]["core"]["commit"] == prior["build"]["sources"]["core"]["commit"]
            and all(run["build"]["binaries"][key]["sha256"] == prior["build"]["binaries"][key]["sha256"]
                    for key in ("client", "server")), "benchmark binary or core changed")
    seen = set()
    for row in run["rows"]:
        if row["status"] != "PASS":
            require(row["status"] in ("FAIL", "BLOCKED") and row["reason"], "incomplete diagnostic")
            continue
        raw = row["raw"]
        report = raw["report"]
        require(raw["cpu_boundary"] == "post-warmup ready/run to measured/report; excludes JSON formatting"
                and raw["phase_durations_seconds"]["resource_window"] == raw["resource_window_ns"] / 1e9
                and raw["resource_window_ns"] >= report["elapsed_ns"]
                and raw["requested_operations_per_second"] == run["rate"]
                and raw["concurrency"] == 1 and raw["independent_endpoints"] is False
                and raw["message_type"] == "con" and report["timing_heap_bytes"] >= OPS * 24
                and report.get("dispatch_indices") == list(range(OPS))
                and "start_delays_ns" in report, "wrong timing or resource boundary")
        require(report["operation_deadline_ms"] == 1000 and raw.get("windows_process_cycles", {}).get("cost"),
                "missing deadline or cycle samples")
        key = tuple(report["latencies_ns"])
        require(key not in seen, "copied latency window")
        seen.add(key)
        totals = [d + t for d, t in zip(report["start_delays_ns"], key, strict=True)]
        trace = analyze(raw, rate=RATE, operations=OPS)
        require(row["summary"]["missed_starts"] == trace["late_at_dispatch"]
                and row["summary"]["scheduled_misses"] == trace["late"] == sum(t >= PERIOD_NS for t in totals),
                "wrong scheduled completion count")
    return tables(run)


def band(values, divisor=1):
    return f"{median(values)/divisor:.2f} [{min(values)/divisor:.2f}, {max(values)/divisor:.2f}]"


def margins(a, b):
    if not median(b):
        return "undefined"
    delta = 100 * (median(a) / median(b) - 1)
    overlap = max(min(a), min(b)) <= min(max(a), max(b))
    return f"{delta:+.2f}% " + ("overlap" if overlap else "disjoint")


def tables(run):
    rows, comparison = [], []
    for case in sorted(run["comparison"]):
        costs, cycles = [], []
        resolved = 0
        for server in SERVERS.values():
            trials = [t for t in run["rows"] if t["case"] == case and t["server"] == server
                      and t["status"] == "PASS"]
            ticks = [(cpu_ticks(t["raw"], "client"), cpu_ticks(t["raw"], "server")) for t in trials]
            resolved += sum(min(pair) >= MIN_CPU_TICKS for pair in ticks)
            if len(trials) != 4:
                rows.append((case, server, len(trials), *(["open"] * 10)))
                continue
            values = [t["summary"] for t in trials]
            costs.append([v["server_cpu_ns"] for v in values])
            cycles.append([t["raw"]["windows_process_cycles"]["cost"]["server"]["cycles_per_verified_operation"]
                           for t in trials])
            rows.append((case, server, len(values), sum(v["missed_starts"] for v in values),
                         sum(v["scheduled_misses"] for v in values),
                         *(band([v[k] for v in values], 1000) for k in
                           ("p99_ns", "scheduled_p99_ns", "jitter_p99_minus_p50_ns",
                            "client_cpu_ns", "server_cpu_ns")),
                         band(cycles[-1]), sum(server_ticks == 0 for _, server_ticks in ticks),
                         " / ".join(str(min(series)) for series in zip(*ticks))))
        if len(costs) != 2:
            comparison.append((case, f"{resolved}/8", "Blocked", "Blocked"))
            continue
        cpu = margins(*costs) if resolved == 8 else "Inconclusive"
        comparison.append((case, f"{resolved}/8", cpu, margins(*cycles)))
    return rows, comparison


if __name__ == "__main__":
    record = json.loads(Path(sys.argv[1]).read_bytes())
    run, prior = record["paired_host"], record["paired_control"]
    verify(run, prior)
    for name in ("counter", "deadline", "pacing", "delay", "order", "receipt", "gate", "size", "duration", "drop", "duplicate", "cycles"):
        trial = deepcopy(run)
        row = trial["rows"][0]
        raw = row["raw"]
        report = raw["report"]
        if name == "drop":
            del report["dispatch_indices"], report["start_delays_ns"]
            for k in ("scheduled_p99_ns", "scheduled_max_ns", "scheduled_misses"):
                del row["summary"][k]
        elif name == "duplicate":
            trial["rows"][3].update(raw=raw, summary=row["summary"])
        elif name == "cycles":
            del raw["windows_process_cycles"]
        elif name == "counter":
            raw["after"]["server"]["process_cycles"] += 10000
        elif name == "deadline":
            report["operation_deadline_ms"] = 5000
        elif name == "pacing":
            row["summary"]["scheduled_misses"] += 1
        elif name == "delay":
            report["start_delays_ns"][0] += 1
        elif name == "order":
            report["dispatch_indices"][:2] = [1, 0]
        elif name == "receipt":
            trial["c_build"]["sha256"] = "0" * 64
        elif name == "gate":
            raw["cpu_boundary"] = "includes formatting"
        elif name == "size":
            report["timing_heap_bytes"] = 8 * OPS
        else:
            raw["resource_window_ns"] = 100
        try:
            verify(trial, prior)
        except ValueError:
            continue
        raise AssertionError("accepted " + name)
    print("Rejected 12 host comparison alterations")

