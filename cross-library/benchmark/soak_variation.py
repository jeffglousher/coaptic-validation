"""Descriptive checks on a verified server soak. No new grades or ranking."""
from collections import defaultdict
from itertools import pairwise

from replay import require
from server_soak import PEERS, POLICY


NOTES = (
    "Exploratory analysis of one shared-host capture. Reads/s uses the entire finished schedule, including idle time. "
    "The offered rate limits it. The serial reference client contributes to all durations.",
    "Change is the absolute difference between consecutive verified durations in one steady or burst group. "
    "An error or period boundary breaks the chain. Each p95 uses nearest rank. "
    "Dispatch position runs from first to fifth within a slot. Slip measures time from the scheduled "
    "target. Four burst slots share one target. Offset measures time since the first server started in this slot.",
    "A measured span starts at the end of a verified abandonment and ends at completion of the verified "
    "replacement download. The later control read counts separately. "
    "It includes the imposed quiet interval. A failed abandonment or download leaves no span. "
    "Short gaps count even when the "
    "download succeeded. A span alone cannot show that the six-second requirement was met.",
    "The order rotates cyclically. Other servers, predecessor order and host load can all contribute. "
    "These observations cannot isolate a cause or establish a performance advantage.",
    "CPU windows run from the before sample to the after sample in each period. The overall CPU total also "
    "includes time between windows. Zero changes can reflect coarse counters. The smallest positive change "
    "is an observation. Memory changes compare the first and last end samples. A dash means unavailable.",
)
GROUPS = ("steady", "burst", "abandon", "recovery download", "recovery control")


def p95(values):
    return sorted(values)[(95 * len(values) - 1) // 100] if values else None


def changes(operations):
    """Use adjacent attempts, never adjacent survivors after dropping errors."""
    previous = None
    for op in operations:
        op["change_ns"] = None
        if (previous and op["group"] == previous["group"] and op["group"] in ("steady", "burst")
                and op["outcome"] == previous["outcome"] == "verified"):
            op["change_ns"] = abs(op["ns"] - previous["ns"])
        previous = op


def by_position(ops):
    groups = defaultdict(list)
    for op in ops:
        groups[op["group"], op["position"]].append(op)
    for group in GROUPS:
        for pos in range(1, len(PEERS) + 1):
            batch = groups[group, pos]
            verified = [op["ns"] for op in batch if op["outcome"] == "verified"]
            yield dict(group=group, position=pos, attempts=len(batch), verified=len(verified),
                       abandoned=sum(op["outcome"] == "abandoned" for op in batch),
                       errors=sum(op["outcome"] == "error" for op in batch),
                       late=sum(op["slip_ns"] > POLICY["slip_ns"] for op in batch),
                       slow=sum(op["ns"] > POLICY["service_ns"] for op in batch),
                       slip_p95_ns=p95([op["slip_ns"] for op in batch]),
                       offset_p95_ns=p95([op["offset_ns"] for op in batch]), service_p95_ns=p95(verified))


def peer_summary(peer, duration):
    samples = peer["periods"]
    operations = []
    windows = []
    for period in samples:
        ops = period["operations"]
        changes(ops)
        operations.extend(ops)
        abandon, download = ops[-3:-1]
        failed = []
        if abandon["outcome"] != "abandoned":
            failed.append("abandonment")
        if download["outcome"] != "verified":
            failed.append("download")
        window = period["after"]["cpu_seconds"] - period["before"]["cpu_seconds"]
        windows.append(dict(period=period["number"], cpu_seconds=window,
                            gap_ns=download["gap_ns"], short_gap=download["gap_ns"] < POLICY["gap_ns"],
                            span_status="Failed " + " and ".join(failed) if failed else "Measured",
                            control=ops[-1]["outcome"],
                            recovery_ns=None if failed else download["gap_ns"] + download["ns"]))
    verified = sum(op["outcome"] == "verified" for op in operations)
    result = dict(windows=windows, rotation=list(by_position(operations)),
                  reads_per_second=verified * 10**9 / duration if duration else None,
                  short_gaps=sum(w["short_gap"] for w in windows),
                  flat_windows=sum(w["cpu_seconds"] == 0 for w in windows),
                  smallest_increase_seconds=min((w["cpu_seconds"] for w in windows if w["cpu_seconds"] > 0),
                                                default=None))
    times = [w["recovery_ns"] for w in windows if w["recovery_ns"] is not None]
    result.update(recoveries=len(times), recovery_p95_ns=p95(times))
    for group in ("steady", "burst"):
        deltas = [op["change_ns"] for op in operations if op["group"] == group and op["change_ns"] is not None]
        result[group] = dict(pairs=len(deltas), change_p95_ns=p95(deltas))
    for field in ("private", "rss"):
        result[field + "_change"] = (samples[-1]["after"][field] - samples[0]["after"][field]
                                     if len(samples) > 1 else None)
    return result


def include(data):
    """Extend a freshly audited record only after checking observed versus planned rotation."""
    require(data["schema"] == "server-soak/1", "expected an unmodified server record")
    for i in range(data["periods"]):
        for slot in range(27):
            ops = {k: data["peers"][k]["periods"][i]["operations"][slot] for k in PEERS}
            order = sorted(PEERS, key=lambda k: ops[k]["start_ns"])
            offset = (i + slot) % len(PEERS)
            require(tuple(order) == PEERS[offset:] + PEERS[:offset]
                    and all(ops[a]["start_ns"] + ops[a]["ns"] <= ops[b]["start_ns"] for a, b in pairwise(order)),
                    "dispatch sequence differs from planned rotation")
            for pos, key in enumerate(order, 1):
                ops[key]["position"] = pos
                ops[key]["offset_ns"] = ops[key]["start_ns"] - ops[order[0]]["start_ns"]
    data.update(schema="server-soak/2", variation=list(NOTES))
    for peer in data["peers"].values():
        peer["variation"] = peer_summary(peer, data["duration_ns"] if data["state"] == "COMPLETE" else None)


def rows(data, key):
    records = [(peer, row) for peer in PEERS for row in data["peers"][peer]["variation"][key]]
    if not records:
        yield ("server", "period", "cpu_seconds", "gap_ns", "short_gap", "span_status", "control", "recovery_ns")
        return
    fields = list(records[0][1])
    yield ("server", *fields)
    for peer, row in records:
        yield (peer, *(row[field] for field in fields))
