"""Reconcile the Coaptic socket ledger against the physical server and relay."""
import copy
import json
from pathlib import Path
from statistics import median
import sys

from check_ethernet import require, check_transitions


def verify_group(group, identity, digest):
    trace, rows = group["trace"], group["rows"]
    require(group["exit"] == 0 and group["sha256"] == digest and len(rows) == 26
            and len(trace) == 64, "incomplete or wrong executable")
    require(rows[0] == dict(case="preparation", security_recovery_ns=0, app_inline_bytes=30808,
                            output_bytes=4096, trace_heap_bytes=5120), "client storage")
    end = rows[-1]
    require(end["passed"] is True and end["case"] == "timing_campaign" and end["completed"] == 24
            and end["run_id"] == identity and end["security"] == "unprotected"
            and end["io_mode"] == "sync" and end["event_bound"] == 128, "client terminal")
    ids, tokens = set(), set()
    # Offset from relay origin to child clock origin must satisfy every
    # send-before-forward and forward-before-receive pair in one process.
    lower, upper = 0, group["finish"] - group["start"]
    previous = last = index = 0
    for i, op in enumerate(rows[1:-1]):
        path, body = ((b"identity", identity.encode()), (b"test", b"coaptic"), (b"large", b"Z"*2000))[i % 3]
        require(op["case"] == "complete_operation" and op["passed"] is True and
                (op["iteration"], op["path"], op["bytes"]) == (i//3, path.decode(), len(body)),
                "operation identity")
        elapsed, start = op["elapsed_ns"], op["start_ns"]
        require(type(elapsed) is int and type(start) is int and start >= previous
                and 0 < elapsed < 5_000_000_000, "serial timing")
        previous = start + elapsed
        size = 4 if path == b"large" else 2
        require(len(op["events"]) == size, "event count")
        phases = [op[k + "_ns"] for k in ("prepare", "poll", "take", "checkpoint", "verify", "sleep")]
        require(all(type(x) is int and x >= 0 for x in phases)
                and sum(phases) <= elapsed and op["polls"] == op["recv_calls"] > 0
                and op["send_ns"] + op["recv_ns"] <= op["prepare_ns"] + op["poll_ns"]
                and all(op[k] == 0 for k in ("state_reads", "state_commits", "state_read_ns", "state_commit_ns")),
                "inconsistent timing or unexpected state")
        require(op["send_ns"] == sum(x[2] for x in op["events"] if x[0] == 2)
                and op["recv_ns"] >= sum(x[2] for x in op["events"] if x[0] == 1),
                "inconsistent socket time")
        begin = trace[index][0]
        token = None
        for j, event in enumerate(op["events"]):
            stamp, direction, data = trace[index]
            index += 1
            raw = bytes.fromhex(data)
            kind, t, duration, length, mid = event
            require(type(stamp) is int and stamp > last and all(type(x) is int for x in event)
                    and length == len(raw) and mid == int.from_bytes(raw[2:4], "big")
                    and start <= t <= t + duration <= previous, "relay and ledger disagree")
            last, start = stamp, t + duration
            if j % 2 == 0:
                require(direction == "send" and kind == 2 and mid not in ids, "request identity")
                ids.add(mid)
                upper = min(upper, stamp - t)
                request_id = raw[2:4]
                if token is None:
                    token = raw[4:12]
                    require(len(token) == 8 and token not in tokens, "token reuse")
                    tokens.add(token)
                expected = b"\x48\x01" + request_id + token + bytes([176 + len(path)]) + path
                if j == 2:
                    expected += b"\xc1\x16"
            else:
                lower = max(lower, stamp - t - duration)
                require(direction == "recv" and kind == 1, "response direction")
                expected = b"\x68\x45" + request_id + token
                if size == 4:
                    expected += b"\xd1\x0a" + bytes([14 if j == 1 else 22])
                expected += b"\xff" + body[(j//2)*1024:(j//2+1)*1024]
            require(raw == expected, "wire mismatch")
        require(last - begin <= elapsed, "wire longer than operation")
    require(max(previous, last) < group["finish"] - group["start"] < 6_500_000_000,
            "group duration")
    require(lower <= min(upper, group["finish"] - group["start"] - previous),
            "no feasible client clock origin")
    return rows[1:-1]


def verify(run, identity):
    cap = run["capture"]
    events, groups = cap["events"], cap["groups"]
    require([e[1] for e in events] == ["ADMISSION", "STARTUP", "SERVER_MEMORY", "SERVER_READY",
                                      "CLEANUP", "SERVER_TERMINAL"]
            and all(e[2]["run_id"] == identity for e in events)
            and events[3][0] == 0 and 29.9e9 <= events[-1][0] < 31e9, "physical server")
    require(all(a[0] <= b[0] for a,b in zip(events,events[1:]))
            and events[1][2]["task_created"] is True
            and events[3][2]["service_ms"] == 30000 and events[3][2]["security"] == "unprotected"
            and events[3][2]["listen_port"] == 5683 and events[3][2]["role"] == "server", "physical profile")
    terminal = events[-1][2]
    require(terminal["passed"] is True and terminal["calls"] == 96 and terminal["refused"] == 0
            and terminal["error"] == "" and cap["closure"] == ["TimeoutError"] * 3, "cleanup")
    require(len(groups) == 3 and len({g["trace"][0][2] for g in groups}) == 3, "group reuse")
    previous, ops, windows = -8_000_000_000, [], []
    for g in groups:
        require(0 < g["start"] < g["finish"] < events[-1][0]
                and 7.5e9 < g["start"]-previous < 8.5e9, "group schedule")
        ops.extend(verify_group(g, identity, run["binary_sha256"]))
        previous = g["start"]
        windows.append((previous + g["trace"][0][0], previous + g["trace"][-1][0]))
    bounds = {}
    for phase, count, scans in (("before", 400, 2), ("idle", 16, 2), ("during", 1000, 5), ("after", 40, 5)):
        health = cap["health"][phase]
        require(len(health["scanner"]) == scans and set(health["samples"]) == set("ABC"), "coverage")
        snapshots = health["scanner"]
        bounds[phase] = (snapshots[0][0], max(seq[-1][0] for seq in health["samples"].values()))
        interval = 10e9 if count >= 400 else 20e9
        require(all(abs(b[0]-a[0]-interval) < 2e9 for a,b in zip(snapshots,snapshots[1:])),
                "scanner cadence")
        signatures = set()
        for seq in health["samples"].values():
            signatures.add(tuple(r for _, r in seq))
            require(len(seq) == count and all(type(r) is int and 0 < r < 2e9 for _, r in seq)
                    and all(b[0]-b[1] >= a[0] and 0 < b[0]-a[0] < (150e6 if count >= 400 else 5e9)
                            for a,b in zip(seq,seq[1:])), "management sampling")
            require(abs(snapshots[0][0] - seq[0][0]) < 2e9, "scanner alignment")
            for stamp, samples in health["scanner"]:
                require(seq[0][0]-2e9 <= stamp <= seq[-1][0]+2e9 and len(samples) == 3
                        and all(on is True and mode in ("active", "passive") and 0 <= age <= 10 and same is True and failures == 0
                                for on, mode, age, failures, same in samples), "scanner health")
        require(len(signatures) == 3, "duplicated monitor")
    require(bounds["idle"][1] < bounds["during"][0] < 0 < events[-1][0] < bounds["during"][1],
            "monitor phase order")
    check_transitions(cap, bounds)
    summaries = []
    for label, seq in cap["health"]["during"]["samples"].items():
        active = []
        for lo, hi in windows:
            values = [r for t, r in seq if lo <= t-r and t <= hi]
            require(len(values) == 2, "burst coverage")
            active.extend(values)
        other = [r for t, r in seq if all(t < lo or t-r > hi for lo,hi in windows)]
        summaries.append((label, len(active), round(median(active)/1e6, 3),
                          len(other), round(median(other)/1e6, 3), round(max(r for _,r in seq)/1e6, 3)))
    return ops, summaries


def shift_client(group):
    for op in group["rows"][1:-1]:
        op["start_ns"] += 10_000_000
        for event in op["events"]:
            event[1] += 10_000_000


if __name__ == "__main__":
    record = json.loads(Path(sys.argv[1]).read_bytes())
    identity = record["ethernet_trial"]["capture"]["events"][3][2]["run_id"]
    run = record["lan_client"]
    verify(run, identity)
    bad = copy.deepcopy(run)
    bad["capture"]["health"]["during"]["samples"]["C"][20][1] = 1_900_000_000
    try:
        verify(bad, identity)
    except ValueError as exc:
        if str(exc) != "management sampling":
            raise
    else:
        raise AssertionError("overlapping probe accepted")
    for mutate in (
        shift_client,
        lambda g: g["rows"][1].update(sleep_ns=5_000_000_000),
        lambda g: g["rows"][3].update(send_ns=0),
        lambda g: g["trace"].pop(),
        lambda g: g["trace"][7].__setitem__(2, g["trace"][7][2][:-2]+"00"),
        lambda g: g["trace"][6].__setitem__(2, g["trace"][6][2][:-2]+"1e"),
        lambda g: g["rows"][3].update(elapsed_ns=1),
        lambda g: g["rows"][2]["events"][0].__setitem__(3, 8),
        lambda g: g["rows"][-1].update(passed=False),
        lambda g: g.update(sha256=""),
        lambda g: g.update(start=0),
    ):
        changed = copy.deepcopy(run)
        mutate(changed["capture"]["groups"][0])
        try:
            verify(changed, identity)
        except ValueError:
            continue
        raise AssertionError("altered LAN evidence accepted")
    print("Verified 72 Coaptic LAN reads and three monitoring series, rejected 12 alterations")
