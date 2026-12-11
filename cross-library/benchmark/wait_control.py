"""Paired adapter control. Same executable and protocol, only the wait strategy varies."""
import argparse
import json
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
              rule="All reads correct. Worst B window p95 below best A. No increase in median idle CPU time. "
                   "Quantized idle time cannot prove savings.")


def grade(data):
    require(data["policy"] == POLICY and len(data["windows"]) == len(ORDER), "wrong wait plan")
    tails, idle = ({"A": [], "B": []} for _ in range(2))
    seen = set()
    for arm, window in zip(ORDER, data["windows"]):
        require(window["arm"] == arm and window["idle_ns"] >= POLICY["idle_ns"], "short idle")
        require(len(window["reads"]) == POLICY["measured"] + POLICY["warmup"], "read count")
        ports = {verify_read(row, True, 1 + i * 16) for i, row in enumerate(window["reads"])}
        require(len(ports) == 1 and not ports & seen, "duplicate or changed socket pair")
        seen.update(ports)
        values = [row["elapsed_ns"] for row in window["reads"]]
        require(all(type(n) is int and n > 0 for n in values), "invalid latency")
        tails[arm].append(p95(values[POLICY["warmup"]:]))
        cpu = window["after_idle"]["cpu_seconds"] - window["before_idle"]["cpu_seconds"]
        require(0 <= cpu <= window["idle_ns"] / 1e9 + .05, "idle counter")
        idle[arm].append(cpu)
    return dict(window_p95_ns=tails, idle_cpu_seconds=idle,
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
    record = dict(policy=POLICY, suite=build["suite_checkout"], core=build["coaptic_checkout"],
                  artifact=digest, platform=build["environment"]["platform"], windows=[])
    output.mkdir(parents=True, exist_ok=False)
    (output / "plan.json").write_text(json.dumps(record))
    for arm in ORDER:
        require(digest == b.digest(binary), "changed executable")
        window = dict(arm=arm, reads=[])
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
                start = time.monotonic_ns()
                read(conn, (b.LOOPBACK, port), 1 + i * 16, True, row)
                row["elapsed_ns"] = time.monotonic_ns() - start
                window["reads"].append(row)
        record["windows"].append(window)
        (output / "progress.json").write_text(json.dumps(record))
    record["decision"] = grade(record)
    (output / "results.json").write_text(json.dumps(record, separators=(",", ":")))
    print(record["decision"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("binary", "output", "receipt"):
        parser.add_argument(field, type=Path)
    args = parser.parse_args()
    collect(args.binary.resolve(), args.output, args.receipt)
