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


def summarize(raw, spec):
    report = raw["report"]
    check_handler(raw, spec)
    validate_report(report, spec["bytes"], OPS, "spin", spec["security"], RATE)
    packets = matched_packets(spec["server"], spec["security"], spec["exchange"], spec["bytes"],
                              OPS, WARMUP, concurrency=1, message_type="con", profile="host-control")
    if (raw["server_kind"] != spec["server"] or raw["expected_exchange"] != spec["exchange"]
            or report["operation_deadline_ms"] != 1000
            or report["bootstrap_echo_retries"] != int(spec["server"] == "libcoap" and spec["security"] == "oscore")
            or raw["idle"]["after"] != raw["before"]
            or report["warmup"] != WARMUP or raw["idle"]["elapsed_ns"] < 1_000_000_000
            or report["sent_datagrams"] != packets or report["received_datagrams"] != packets
            or raw["cpu_cost"] != cpu_cost(raw["before"], raw["after"], OPS)):
        raise ValueError("window disagrees with declared profile or CPU counters")
    idle = raw["idle"]
    if "windows_process_cycles" in raw:
        if raw["windows_process_cycles"]["cost"] != process_cycle_cost(raw["before"], raw["after"], OPS):
            raise ValueError("process cycle observations disagree")
    for name in ("client", "server"):
        for counter in ("cpu_user_seconds", "cpu_system_seconds"):
            if idle["after"][name][counter] < idle["before"][name][counter]:
                raise ValueError("idle CPU counter regressed")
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


def compare(rows):
    if len(rows) != len(plan()) or any(any(row.get(k) != v for k, v in spec.items())
                                       for row, spec in zip(rows, plan())):
        raise ValueError("incomplete or reordered host control plan")
    for row in rows:
        if row["status"] == "PASS" and row["summary"] != summarize(row["raw"], row):
            raise ValueError("summary differs from observed window")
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
    if (record["planned"] != plan() or record["rate"] != RATE or record["operations"] != OPS
            or record["warmup"] != WARMUP or record["period_ns"] != PERIOD_NS):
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
        if (raw["client_sha256"] != record["client_hash"] or raw["server_sha256"] != hashes[row["server"]]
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
