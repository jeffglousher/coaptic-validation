"""Rotated diagnostic using the native socket driver. Never awards qualification."""
import argparse
import json
import math
import platform
import statistics
import subprocess
import sys
from pathlib import Path

from development_suite import verify_prepared, identity
from native_diagnostic import validate_c_handler, measure, digest, cpu_cost, validate_report, matched_packets, process_cycle_cost

ROOT = Path(__file__).resolve().parents[2]
SERVERS = {"A": "coaptic-async", "B": "libcoap"}
ORDERS = ("ABBA", "BAAB")
PROFILES = (("unprotected", "piggyback"), ("oscore", "separate-con"))
SIZES = (64, 4096)
RATE = 400
OPS = 1600
WARMUP = 32
PERIOD_NS = 1_000_000_000 // RATE


def plan():
    return [{"case": f"HOST-CON-{size}-{security}", "bytes": size, "security": security,
             "exchange": exchange, "round": index, "order": order, "slot": slot,
             "server": SERVERS[arm]}
            for index, order in enumerate(ORDERS)
            for size in SIZES for security, exchange in PROFILES
            for slot, arm in enumerate(order)]


LEGACY_C = "159e6a13e387896f32556429dba9beb8a3eb67d373b064d1789d8c7ad67a083f"
LEGACY_RUNNERS = {
    "df28d985b98188efac6ab0bf2f4610c55f1f6cc8",  # Rejected classic encoder trial.
    "e8392ef7154c2c634fa1c39678d598d9ff5f2e5a",
    "330e5f25dd834a05a0808b5e2d32d1c285c9cb76",
    "3c668e7af0b0015a7f45b59df5d6db2f668479b7",
}


def check_handler(raw, spec):
    if spec["server"] not in ("libcoap", "libcoap-handler"):
        return
    runner = raw.get("observed_sources", {}).get("suite", {}).get("revision")
    if raw.get("server_sha256") == LEGACY_C:
        if runner not in LEGACY_RUNNERS or raw.get("server_resources") is not None:
            raise ValueError("historical binary cannot report a C ledger")
        return
    validate_c_handler(raw.get("server_resources"), spec["server"], spec["bytes"],
                       spec["security"], spec["exchange"])


# Only these archived collectors predate per-operation dispatch samples.
UNPAIRED_RUNNERS = {
    "df28d985b98188efac6ab0bf2f4610c55f1f6cc8",
    "e8392ef7154c2c634fa1c39678d598d9ff5f2e5a",
}


def check_measurement(raw):
    """Bind the reported service times to the same gated workload and counters."""
    report = raw["report"]
    duration = raw.get("resource_window_ns")
    phases = raw.get("phase_durations_seconds", {})
    measured = phases.get("measurement_and_report")
    if (raw.get("schema") != "coaptic-native-cost/1" or raw.get("passed", True) is not True
            or type(raw.get("requested_operations_per_second")) is not int
            or raw["requested_operations_per_second"] != RATE
            or type(raw.get("concurrency")) is not int or raw["concurrency"] != 1
            or raw.get("message_type") != "con" or raw.get("independent_endpoints") is not False
            or raw.get("admission_diagnostics") is not False
            or raw.get("cpu_boundary") != "post-warmup ready/run to measured/report; excludes JSON formatting"
            or type(duration) is not int or not report["elapsed_ns"] <= duration < 2**64
            or phases.get("resource_window") != duration / 1e9
            or type(measured) not in (int, float) or not duration / 1e9 <= measured < math.inf
            or type(report.get("operation_deadline_ms")) is not int
            or type(report.get("bootstrap_echo_retries")) is not int):
        raise ValueError("different workload or measurement gate")
    runner = raw["observed_sources"]["suite"]["revision"]
    if runner in UNPAIRED_RUNNERS:
        if "dispatch_indices" in report:
            raise ValueError("paired samples attributed to an unpaired collector")
    elif report.get("dispatch_indices") != list(range(OPS)):
        raise ValueError("missing sequential paired measurements")
    # The pinned Windows traces used 24-byte Timing records. The portable
    # lower bound in validate_report also permits 32-bit usize with 4-byte alignment.
    elif runner in LEGACY_RUNNERS and report["timing_heap_bytes"] < 24 * OPS:
        raise ValueError("short archived timing allocation")


def check_counters(raw):
    idle = raw["idle"]
    cycles = raw.get("windows_process_cycles")
    platform_name = raw.get("platform")
    if (type(idle.get("elapsed_ns")) is not int or not 10**9 <= idle["elapsed_ns"] < 2**64
            or idle.get("scope") != "both endpoints after bootstrap and warmup, before run"
            or idle["after"] != raw["before"]
            or not isinstance(platform_name, str) or not platform_name
            or platform_name.startswith("Windows") != ("windows_process_cycles" in raw)
            or ("windows_process_cycles" in raw and
                (not isinstance(cycles, dict) or cycles.get("counter") != "QueryProcessCycleTime"))):
        raise ValueError("wrong idle or process cycle evidence")
    snapshots = (idle["before"], idle["after"], raw["before"], raw["after"])
    if any(set(s) != {"client", "server"} for s in snapshots):
        raise ValueError("wrong endpoint counters")
    for name in ("client", "server"):
        for counter in ("cpu_user_seconds", "cpu_system_seconds"):
            values = [s[name].get(counter) for s in snapshots]
            # Equal samples can reflect the CPU timer resolution.
            if (any(type(v) not in (int, float) or not 0 <= v < math.inf for v in values)
                    or values != sorted(values)):
                raise ValueError("invalid process CPU counter")
        ticks = [s[name].get("process_cycles") for s in snapshots]
        if cycles is not None:
            if (any(type(v) is not int or not 0 <= v < 2**64 for v in ticks)
                    or ticks != sorted(ticks) or ticks[-1] == ticks[-2]):
                raise ValueError("invalid process cycle counter")
        elif any(v is not None for v in ticks):
            raise ValueError("unattributed cycle samples")
    if cycles is not None and cycles.get("cost") != process_cycle_cost(raw["before"], raw["after"], OPS):
        raise ValueError("process cycle observations disagree")


def record_window(seen, raw):
    """A different rotation label cannot make the same service series independent."""
    key = tuple(raw["report"]["latencies_ns"])
    if key in seen:
        raise ValueError("duplicated window")
    seen.add(key)


def summarize(raw, spec):
    report = raw["report"]
    check_handler(raw, spec)
    validate_report(report, spec["bytes"], OPS, "spin", spec["security"], RATE)
    check_measurement(raw)
    check_counters(raw)
    packets = matched_packets(spec["server"], spec["security"], spec["exchange"], spec["bytes"],
                              OPS, WARMUP, concurrency=1, message_type="con", profile="host-control")
    if (raw["server_kind"] != spec["server"] or raw["expected_exchange"] != spec["exchange"]
            or report["operation_deadline_ms"] != 1000
            or report["bootstrap_echo_retries"] != int(spec["server"] == "libcoap" and spec["security"] == "oscore")
            or report["warmup"] != WARMUP
            or report["sent_datagrams"] != packets or report["received_datagrams"] != packets
            or raw["cpu_cost"] != cpu_cost(raw["before"], raw["after"], OPS)):
        raise ValueError("window disagrees with declared profile or CPU counters")
    idle = raw["idle"]
    idle_cpu = {name + "_idle_fraction": sum(idle["after"][name][key] - idle["before"][name][key]
                for key in ("cpu_user_seconds", "cpu_system_seconds")) * 1e9 / idle["elapsed_ns"]
                for name in ("client", "server")}
    samples = sorted(report["latencies_ns"])
    if (report["completed"] != OPS or len(samples) != OPS or
            any(type(n) is not int or n <= 0 for n in samples)):
        raise ValueError("incomplete or invalid latency series")
    median = statistics.median(samples)
    tail = samples[math.ceil(.99 * OPS) - 1]
    scheduled = {}
    if "start_delays_ns" in report:
        totals = sorted(d + t for d, t in zip(report["start_delays_ns"], report["latencies_ns"], strict=True))
        if samples[-1] >= report["operation_deadline_ms"] * 10**6:
            raise ValueError("service outside the operation deadline")
        scheduled = dict(scheduled_p99_ns=totals[math.ceil(.99 * OPS) - 1],
                         scheduled_max_ns=totals[-1],
                         scheduled_misses=sum(t >= PERIOD_NS for t in totals))
    return dict(**idle_cpu, **scheduled, p50_ns=median, p99_ns=tail, jitter_p99_minus_p50_ns=tail - median,
                service_over_period=sum(n > PERIOD_NS for n in samples),
                missed_starts=report["pacing_missed_period_operations"],
                useful_per_second=OPS * 1e9 / report["elapsed_ns"],
                **{key + "_cpu_ns": raw["cpu_cost"][key]["ns_per_verified_operation"]
                   for key in ("client", "server")})


def matches_plan(rows):
    expected = plan()
    return len(rows) == len(expected) and all(
        type(row.get(k)) is type(v) and row[k] == v
        for row, spec in zip(rows, expected) for k, v in spec.items())


def compare(rows):
    if not matches_plan(rows):
        raise ValueError("incomplete or reordered host control plan")
    seen = set()
    for row in rows:
        if row["status"] == "PASS":
            if row["summary"] != summarize(row["raw"], row):
                raise ValueError("summary differs from observed window")
            record_window(seen, row["raw"])
        elif row["status"] not in ("FAIL", "BLOCKED") or "summary" in row:
            raise ValueError("invalid unsuccessful window")
    results = {}
    for case in sorted({row["case"] for row in plan()}):
        expected = [item for item in plan() if item["case"] == case]
        selected = [item for item in rows if item["case"] == case]
        if (len(selected) != len(expected) or any(
                any(item.get(key) != value for key, value in spec.items())
                or item.get("status") != "PASS" for spec, item in zip(expected, selected))):
            results[case] = {"status": "BLOCKED", "reason": "Missing, reordered or failed window"}
            continue
        bands = {}
        for server in SERVERS.values():
            group = [item for item in selected if item["server"] == server]
            if len({(item["raw"]["server_sha256"], item["raw"]["client_sha256"]) for item in group}) != 1:
                raise ValueError("binary changed between repeats")
            costs = [item["summary"]["server_cpu_ns"] for item in group]
            bands[server] = dict(min_ns=min(costs), median_ns=statistics.median(costs), max_ns=max(costs),
                                 service_over_period=sum(item["summary"]["service_over_period"] for item in group),
                                 missed_starts=sum(item["summary"]["missed_starts"] for item in group))
        if len({item["raw"]["client_sha256"] for item in selected}) != 1:
            raise ValueError("different load generators")
        a, b = (bands[name] for name in SERVERS.values())
        results[case] = dict(status="PARTIAL", server_cpu=bands,
                             median_delta_ns=a["median_ns"] - b["median_ns"])
    return results


def regrade(record):
    expected = dict(rate=RATE, operations=OPS, warmup=WARMUP, period_ns=PERIOD_NS)
    if (record.get("schema") != "coap-host-control/1" or record["planned"] != plan()
            or not matches_plan(record["planned"])
            or any(type(record.get(k)) is not int or record[k] != v for k, v in expected.items())):
        raise ValueError("record does not match the host control plan")
    build = record["build"]
    hashes = record["server_hashes"]
    if (build["passed"] is not True or build["binaries"]["server"]["sha256"] != hashes["coaptic-async"]
            or build["binaries"]["client"]["sha256"] != record["client_hash"]
            or hashes["coaptic-async"] == hashes["libcoap"]):
        raise ValueError("server or client identity mismatch")
    for row in record["rows"]:
        if row["status"] != "PASS":
            continue
        raw = row["raw"]
        if (raw["platform"] != record["platform"]
                or raw["client_sha256"] != record["client_hash"] or raw["server_sha256"] != hashes[row["server"]]
                or (row["server"] == "libcoap" and row["security"] == "oscore"
                    and record["c_capabilities"]["oscore"] is not True)):
            raise ValueError("wrong server, client or capability")
        for name in ("suite", "core"):
            source = raw["observed_sources"][name]
            if source["status"] or source["revision"] != build["sources"][name]["commit"]:
                raise ValueError("window checkout differs from prepared source")
    return compare(record["rows"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prepared", required=True, type=Path)
    parser.add_argument("--libcoap", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    build, paths = verify_prepared(args.prepared)
    for key, path in (("core", ROOT / "coaptic"), ("suite", ROOT)):
        if identity(path) != build["sources"][key]:
            raise ValueError("prepared source differs from checkout")
    servers = {"coaptic-async": Path(paths["server"]), "libcoap": args.libcoap.resolve()}
    client = Path(paths["client"])
    hashes = {name: digest(path) for name, path in servers.items()}
    if (hashes["coaptic-async"] != build["binaries"]["server"]["sha256"]
            or digest(client) != build["binaries"]["client"]["sha256"]):
        raise ValueError("prepared Rust binaries changed")
    if len(set(hashes.values())) != 2:
        raise ValueError("both server arms resolve to the same artifact")
    capabilities = json.loads(subprocess.check_output(
        [str(servers["libcoap"]), "--security-profile"], timeout=5))
    record = dict(c_capabilities=capabilities, schema="coap-host-control/1", planned=plan(), rows=[], server_hashes=hashes,
                  client_hash=digest(client), build=build, platform=platform.platform(),
                  rate=RATE, operations=OPS, warmup=WARMUP, period_ns=PERIOD_NS,
                  limits="Partial diagnostic. Supplied C binary needs separate build evidence. "
                         "The Coaptic client checks results and packet totals, not individual exchange shape. "
                         "Service excludes scheduling delay. Scheduled misses include delay. "
                         "CPU time may be below clock resolution. No ranking or qualification.")
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / "plan.json").write_text(json.dumps(record, allow_nan=False))
    seen = set()
    for index, spec in enumerate(record["planned"]):
        row = dict(spec, status="BLOCKED")
        record["rows"].append(row)
        kind = spec["server"]
        if kind == "libcoap" and spec["security"] == "oscore" and capabilities.get("oscore") is not True:
            row["reason"] = "No matching C OSCORE build"
            continue
        try:
            raw = measure(servers[kind], client, spec["bytes"], OPS, WARMUP, 1000, "spin",
                          spec["security"], server_kind=kind, rate=RATE, cpu_gated=True,
                          phase_timeout_seconds=30, windows_process_cycles=sys.platform == "win32",
                          expect_exchange=spec["exchange"], sample_idle=True)
            row["raw"] = raw
            if raw["server_sha256"] != hashes[kind] or raw["client_sha256"] != record["client_hash"]:
                raise ValueError("artifact changed during measurement")
            summary = summarize(raw, spec)
            if "scheduled_misses" not in summary:
                raise ValueError("new host controls require paired scheduling samples")
            record_window(seen, raw)
            row.update(summary=summary, status="PASS")
        except Exception as error:
            row.update(status="FAIL", reason=str(error), diagnostic=getattr(error, "diagnostic", None))
        print(index, spec["case"], kind, row["status"], row.get("reason", ""), flush=True)
        (args.output / f"window-{index}.json").write_text(json.dumps(row, allow_nan=False))
    record["comparison"] = regrade(record)
    (args.output / "results.json").write_text(json.dumps(record, allow_nan=False))
    return int(any(item["status"] != "PASS" for item in record["rows"]))


if __name__ == "__main__":
    sys.exit(main())
