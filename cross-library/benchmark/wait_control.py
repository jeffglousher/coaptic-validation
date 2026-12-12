"""Paired adapter control. Same executable and protocol, only the wait strategy varies."""
import argparse
import json
import math
from pathlib import Path
import statistics
import sys
import time

import psutil

import benchmark as b
from replay import require
from stability import read, sample
from stability_audit import verify_read, p95

ORDER = "ABBABAAB"
MODES = {"A": "benchmark-serve-sleep", "B": "benchmark-serve"}
POLICY = dict(order=ORDER, modes=MODES, warmup=2, measured=12, idle_ns=1_000_000_000,
              case="WAIT-UDP-BLOCK2", requirement="RFC 7959 2.4, diagnostic",
              workload="1024 bytes, sixteen 64-byte CON fragments per read, unprotected IPv4 loopback C1",
              rule="All reads correct. Worst B window p95 below best A. No increase in median idle CPU fraction. "
                   "Quantized idle time cannot prove savings.")


def grade(data):
    require(data["policy"] == POLICY and len(data["windows"]) == len(ORDER), "wrong wait plan")
    receipt = data["preflight"]
    artifact = receipt["bundled_build"]["artifacts"]["coaptic-udp"]
    require(receipt["bundled_build"]["verified_clean_checkout"] is True
            and receipt["bundled_build"]["exit"] == 0
            and data["suite"] == receipt["suite_checkout"] == {"commit": data["runner"], "dirty": False}
            and data["core"] == receipt["coaptic_checkout"] == {
                "candidate_commit": receipt["implementations"]["coaptic"]["built_checkout_commit"],
                "dirty": False}
            and data["artifact"] == artifact["sha256"] == receipt["implementations"]["coaptic"]["executable_sha256"]
            and data["platform"] == receipt["environment"]["platform"]
            and data["platform"].startswith("Windows"), "changed build or platform")
    tails, idle = ({"A": [], "B": []} for _ in range(2))
    seen = set()
    for arm, window in zip(ORDER, data["windows"]):
        require(window["arm"] == arm and window["mode"] == MODES[arm]
                and window["sha256"] == data["artifact"] and "error" not in window
                and type(window["idle_ns"]) is int and POLICY["idle_ns"] <= window["idle_ns"] <= 1_100_000_000,
                "wrong wait mode, artifact or idle interval")
        require(len(window["reads"]) == POLICY["measured"] + POLICY["warmup"], "read count")
        ports = {verify_read(row, True, 1 + i * 16) for i, row in enumerate(window["reads"])}
        require(len(ports) == 1 and not ports & seen, "duplicate or changed socket pair")
        seen.update(ports)
        values = [row["elapsed_ns"] for row in window["reads"]]
        require(all(type(n) is int and n > 0 for n in values), "invalid latency")
        tails[arm].append(p95(values[POLICY["warmup"]:]))
        for phase in ("before_idle", "after_idle"):
            seconds = window[phase]["cpu_seconds"]
            require(type(seconds) in (int, float) and math.isfinite(seconds) and seconds >= 0, "CPU observation")
        cpu = window["after_idle"]["cpu_seconds"] - window["before_idle"]["cpu_seconds"]
        require(0 <= cpu <= window["idle_ns"] / 1e9 + .05, "idle counter")
        idle[arm].append(cpu * 1e9 / window["idle_ns"])
    return dict(window_p95_ns=tails, idle_cpu_fraction=idle,
                passed=max(tails["B"]) < min(tails["A"]) and
                statistics.median(idle["B"]) <= statistics.median(idle["A"]))


def collect(binary, output, receipt):
    build = b.load(receipt)
    digest = b.digest(binary)
    require(sys.platform == "win32" and build["suite_checkout"]["dirty"] is False
            and build["coaptic_checkout"]["dirty"] is False
            and build["bundled_build"]["verified_clean_checkout"] is True
            and build["bundled_build"]["artifacts"]["coaptic-udp"]["sha256"] == digest,
            "unmatched Windows build")
    runner = b.git(b.SUITE, "rev-parse", "HEAD")
    require(runner == build["suite_checkout"]["commit"] and b.git(b.SUITE, "status", "--porcelain") == "",
            "runner and build must use the same clean source")
    for impl in build["implementations"].values():
        impl.pop("command", None)
    command = build["bundled_build"]["command"]
    command[command.index("--target-dir") + 1] = "<target>"
    record = dict(policy=POLICY, runner=runner, preflight=build, suite=build["suite_checkout"], core=build["coaptic_checkout"],
                  artifact=digest, platform=build["environment"]["platform"], windows=[])
    output.mkdir(parents=True, exist_ok=False)
    (output / "plan.json").write_text(json.dumps(record))
    for arm in ORDER:
        require(digest == b.digest(binary), "changed executable")
        window = dict(arm=arm, mode=MODES[arm], sha256=digest, reads=[])
        record["windows"].append(window)
        try:
            with b.server([str(binary)], {}, include_pid=True, mode=MODES[arm]) as (port, pid), b.datagram_socket() as conn:
                proc = psutil.Process(pid)
                for i in range(POLICY["warmup"] + POLICY["measured"]):
                    if i == POLICY["warmup"]:
                        window["before_idle"] = sample(proc)
                        start = time.monotonic_ns()
                        time.sleep(1)
                        window["idle_ns"] = time.monotonic_ns() - start
                        window["after_idle"] = sample(proc)
                    row = dict(datagrams=[])
                    window["reads"].append(row)
                    start = time.monotonic_ns()
                    read(conn, (b.LOOPBACK, port), 1 + i * 16, True, row)
                    row["elapsed_ns"] = time.monotonic_ns() - start
        except Exception as error:
            window["error"] = str(error)
            (output / "failed.json").write_text(json.dumps(record))
            raise
        (output / "progress.json").write_text(json.dumps(record))
    record["decision"] = grade(record)
    (output / "results.json").write_text(json.dumps(record, separators=(",", ":")))
    print(record["decision"])
    if not record["decision"]["passed"]:
        raise SystemExit(1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("binary", "output", "receipt"):
        parser.add_argument(field, type=Path)
    args = parser.parse_args()
    collect(args.binary.resolve(), args.output, args.receipt)
