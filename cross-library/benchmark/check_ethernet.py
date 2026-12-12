"""Replay the December Ethernet capture and its proxy-health controls."""
import copy
import json
from pathlib import Path
from statistics import median
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools/esphome"))
from read_ack_wire import replay


def require(value, reason):
    if not value:
        raise ValueError(reason)


def verify(run):
    events = run["events"]
    require([e[1] for e in events] == ["ADMISSION", "STARTUP", "SERVER_MEMORY", "SERVER_READY",
                                      "CLEANUP", "SERVER_TERMINAL"], "missing device receipts")
    admission, task, memory, ready, cleanup, end = [e[2] for e in events]
    run_id = ready["run_id"]
    stop = events[-1][0]
    require(events[3][0] == 0 and 29_900_000_000 <= stop <= 31_000_000_000
            and all(a[0] <= b[0] for a, b in zip(events, events[1:]))
            and all(e[2]["run_id"] == run_id for e in events), "device identity or window")
    require(ready["role"] == "server" and ready["security"] == "unprotected"
            and ready["service_ms"] == 30000 and ready["listen_port"] == 5683, "wrong service")
    require(admission["internal_b"] >= 49152 and 20480 <= admission["largest_b"] <= admission["internal_b"]
            and task["task_created"] is True and task["stack_reserved_bytes"] ==
            memory["stack_reserved_bytes"] == cleanup["stack_b"] == 16384
            and 0 < cleanup["stack_free_b"] < 16384
            and 0 < cleanup["min_b"] <= memory["heap_ready_bytes"], "device memory")
    require(end["passed"] is True and not end["error"] and end["refused"] == 0
            and end["calls"] == 222 and 0 < end["polls"] <= 100000, "device terminal")
    require(run["closure"] == ["TimeoutError"] * 3, "post-window replies")
    require(len(run["groups"]) == 3, "group count")
    previous = -8_000_000_000
    last = 0
    tokens = set()
    ops = []
    for group in run["groups"]:
        start, finish = group["start"], group["finish"]
        trace = group["trace"]
        require("error" not in group and 0 < start < finish < stop
                and 7_500_000_000 <= start - previous <= 8_500_000_000
                and len(trace) == 148 and trace[0][0] > last, "burst schedule")
        require(abs(finish - start - (trace[-1][0] - trace[0][0])) < 10_000_000,
                "socket clock and wall interval")
        require(abs(start - run["groups"][0]["start"] - trace[0][0]) < 10_000_000,
                "misplaced burst")
        previous, last = start, trace[-1][0]
        tokens.add(trace[0][2][8:16])
        replay(trace, group["result"], run_id, 8)
        ops.extend(group["result"]["operations"])
    require(len(tokens) == 3, "reused capture")
    bounds = {}
    distinct = set()
    for phase, count in (("before", 24), ("idle", 16), ("during", 32), ("after", 40)):
        health = run["health"][phase]
        snapshots = health["scanner"]
        require(len(snapshots) == count // 8 and all(len(s[1]) == 3 for s in snapshots),
                "scanner count")
        require(all(10e9 <= b[0]-a[0] <= 30e9 for a, b in zip(snapshots, snapshots[1:])),
                "scanner cadence")
        bounds[phase] = (snapshots[0][0], max(x[-1][0] for x in health["samples"].values()))
        for i, label in enumerate("ABC"):
            samples = health["samples"][label]
            signature = tuple(x for _, x in samples)
            require(signature not in distinct, "duplicated API samples")
            distinct.add(signature)
            require(all(abs(stamp - samples[j*8][0]) < 2e9 for j, (stamp, _) in enumerate(snapshots)),
                    "scanner and API phase mismatch")
            require(len(samples) == count and all(type(x) is int and 0 < x <= 2e9 for _, x in samples)
                    and all(1.5e9 <= b[0]-a[0] <= 5e9 for a, b in zip(samples, samples[1:])),
                    "API samples")
            scans = [s[1][i] for s in snapshots]
            require(all(on is True and mode in ("active", "passive") and 0 <= age <= 10
                        and delta == 0 and same is True for on, mode, age, delta, same in scans),
                    "scanner health")
            if phase == "during":
                require(sum(0 < t < stop for t, _ in samples) == 12
                        and sum(0 < t < stop for t, _ in snapshots) == 2, "missing in-window probes")
            elif phase == "after":
                require(samples[0][0] > stop and snapshots[0][0] > stop, "premature recovery")
            else:
                require(samples[-1][0] < 0 and snapshots[-1][0] < 0, "late baseline")
    check_transitions(run, bounds)
    return ops


def check_transitions(run, bounds):
    for phase in ("deploy", "restore"):
        windows = run["transitions"][phase]
        require(len(windows) == 3, "transition coverage")
        low, high = (("before", "idle") if phase == "deploy" else ("during", "after"))
        require(len({tuple(x for _, x in w) for w in windows}) == 3, "reused transition samples")
        for index, samples in enumerate(windows):
            require(bounds[low][1] < samples[0][0] < samples[8][0] < bounds[high][0]
                    and 97e9 < samples[-1][0] - samples[0][0] < 98e9
                    and all(0 < b[0]-a[0] < 10e9 for a, b in zip(samples, samples[1:]))
                    and all(abs(t - samples[0][0] - j*2_500_000_000) <
                            (10e9 if index == 2 and 4 <= j <= 12 else 1e9)
                            for j, (t, _) in enumerate(samples)), "misplaced transition")
            require(len(samples) == 40 and all((x == "TimeoutError" if index == 2 and 4 <= j <= 7
                    else type(x) is int and 0 < x <= 2e9) for j, (_, x) in enumerate(samples)),
                    "transition losses")



def metrics(ops):
    for path in ("test", "large"):
        for mode in ("piggyback", "separate-con"):
            values = sorted(o["elapsed_ns"] / 1e6 for o in ops
                            if o["path"] == path and o["exchange"] == mode)
            require(len(values) == 24, "mode count")
            yield (path, mode, len(values), round(median(values), 3), round(values[-2], 3),
                   round(max(values), 3))


if __name__ == "__main__":
    record = json.loads(Path(sys.argv[1]).read_bytes())
    run = record["ethernet_trial"]["capture"]
    list(metrics(verify(run)))
    for mutate in (
        lambda r: r["events"][0][2].update(largest_b=999999),
        lambda r: r["transitions"]["restore"][0][0].__setitem__(0, 0),
        lambda r: r["health"]["during"]["samples"].update(C=r["health"]["during"]["samples"]["A"]),
        lambda r: r["health"]["idle"]["scanner"][0].__setitem__(0, -85000000000),
        lambda r: r["health"]["before"]["samples"]["B"][0].__setitem__(1, 3000000000),
        lambda r: r["events"][-1][2].update(calls=96),
        lambda r: r["events"][2][2].update(run_id=""),
        lambda r: r["events"][0][2].update(largest_b=16384),
        lambda r: r["groups"].pop(),
        lambda r: r["groups"][1]["trace"].pop(),
        lambda r: r["groups"][1]["result"]["operations"][2].update(elapsed_ns=1),
        lambda r: r["groups"][2].update(trace=r["groups"][0]["trace"]),
        lambda r: r["closure"].pop(),
        lambda r: r["health"]["during"]["samples"]["A"].pop(),
        lambda r: r["health"]["during"]["scanner"][1][1][2].__setitem__(0, False),
        lambda r: r["health"]["after"]["scanner"][0][1][0].__setitem__(4, False),
        lambda r: r["transitions"]["deploy"][2][4].__setitem__(1, 100000),
    ):
        changed = copy.deepcopy(run)
        mutate(changed)
        try:
            verify(changed)
        except ValueError:
            continue
        raise AssertionError("altered Ethernet trial accepted")
    print("Verified 96 LAN reads and proxy health, rejected 17 alterations")
