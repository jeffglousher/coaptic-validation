"""Run a bounded, alternating, one-outstanding-read comparison inside this app."""
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import platform
from statistics import median

from compare_ack import OSCORE, check_peer
from native_diagnostic import measure


ROOT = Path(__file__).resolve().parent
BIN = ROOT / "bin"
RESULTS = Path("/config")
CASES = [(security, size) for security in ("unprotected", "oscore") for size in (64, 4096)]


def save(name, value):
    temporary = RESULTS / (name + ".tmp")
    temporary.write_text(json.dumps(value, allow_nan=False, separators=(",", ":")) + "\n")
    temporary.replace(RESULTS / name)


def bounded(options, field, low, high):
    value = options[field]
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f"{field} must be an integer in {low}..{high}")
    return value


def peers(security):
    c_kind = "libcoap-handler" if security == "unprotected" else "libcoap"
    return [("coaptic-async", BIN / "bench-rust-server"), (c_kind, BIN / "bench-libcoap")]


def metrics(row):
    report = row["report"]
    latency = sorted(report["latencies_ns"])
    return {"reads_s": report["achieved_ops_per_second"],
            "p50_us": median(latency) / 1000,
            "p95_us": latency[math.ceil(len(latency) * .95) - 1] / 1000,
            **{role + "_cpu_us": row["cpu_cost"][role]["ns_per_verified_operation"] / 1000
               for role in ("server", "client")},
            **{role + "_rss_mib": row["after"][role]["memory"]["rss"] / (1024 ** 2)
               for role in ("server", "client")}}


def run():
    options = json.loads(Path("/data/options.json").read_bytes())
    pairs = bounded(options, "pairs", 1, 6)
    reads = bounded(options, "reads", 256, 7168)
    sources = json.loads((ROOT / "sources.json").read_bytes())
    receipt = dict(schema="coaptic-ha-linux/1", started=datetime.now(timezone.utc).isoformat(),
                   platform=platform.platform(), machine=platform.machine(), clock_ticks=os.sysconf("SC_CLK_TCK"),
                   sources=sources, rustc=(BIN / "rustc.txt").read_text(), cc=(BIN / "cc.txt").read_text(),
                   pairs=pairs, reads_per_row=reads, wire=[], rows=[])
    save("attempt.json", {"started": receipt["started"], "status": "running"})
    for security, size in CASES:
        for kind, binary in peers(security):
            row = check_peer(binary, kind, OSCORE if security == "oscore" else security,
                             size, "separate-con", 8)
            receipt["wire"].append(row)
    print("Wire checks passed for both peers, both body sizes and both security modes.")
    for pair in range(pairs):
        for rate in (800, None):
            for security, size in CASES:
                arms = peers(security)
                if pair % 2:
                    arms.reverse()
                for kind, binary in arms:
                    row = measure(binary, BIN / "bench-native-client", size, reads, 32, 1000, "spin",
                                  security, server_kind=kind, rate=rate, cpu_gated=True,
                                  phase_timeout_seconds=90, expect_exchange="separate-con", build_sources=sources)
                    summary = metrics(row)
                    receipt["rows"].append(dict(pair=pair + 1, metrics=summary, observation=row))
                    print(f"Pair {pair + 1}, {rate or 'capacity'}, {security}, {size} B, {kind}: "
                          f"{summary['reads_s']:.0f} reads/s, CPU us/read server {summary['server_cpu_us']:.2f} "
                          f"client {summary['client_cpu_us']:.2f}, latency us p50 {summary['p50_us']:.1f} "
                          f"p95 {summary['p95_us']:.1f}, RSS MiB server {summary['server_rss_mib']:.2f} "
                          f"client {summary['client_rss_mib']:.2f}")
    save("latest.json", receipt)
    save("attempt.json", {"started": receipt["started"], "status": "complete", "verified_reads": len(receipt["rows"]) * reads})
    print(f"Completed {len(receipt['rows']) * reads} verified timed reads. Full receipt in /config/latest.json.")


if __name__ == "__main__":
    try:
        run()
    except Exception as error:
        save("attempt.json", {"ended": datetime.now(timezone.utc).isoformat(), "status": "failed", "reason": str(error)})
        print(f"Run failed: {error}")
        raise
