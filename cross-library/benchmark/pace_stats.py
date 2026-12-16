"""No pooling of operations or comparisons across unlike service guarantees."""
from collections import Counter
from statistics import median

import pace_protocol as rules
import pace_replay as replay
from replay import require

LABELS = ("Fixed cadence", "Shifted cadence")
METRICS = {
    "rate": ("Verified replies/s", 1),
    "service": ("Service p99 · µs", 1000),
    "scheduled": ("Scheduled p99 · µs", 1000),
    "dispatch": ("Dispatch delay p99 · µs", 1000),
    "receive": ("Send to receive p99 · µs", 1000),
    "verify": ("Verification p99 · µs", 1000),
    "jitter": ("Service p99 minus p50 · µs", 1000),
    "server_cpu": ("Server CPU · µs/reply", 1000),
    "driver_cpu": ("Driver CPU · µs/reply", 1000),
    "server_cycles": ("Server cycles/reply", 1),
    "driver_cycles": ("Driver cycles/reply", 1),
    "private": ("Server private max sampled · MiB", 2**20),
    "rss": ("Server working set max sampled · MiB", 2**20),
    "growth": ("Server private change · KiB", 1024),
    "ready": ("Readiness wait · ms", 10**6),
}
REPEATS = ("service", "scheduled", "dispatch", "receive", "verify", "jitter", "rate",
           "server_cpu", "driver_cpu", "server_cycles", "driver_cycles", "private", "rss")


def groups(data):
    result = {(width, actor): [] for width in (1, 4) for actor in rules.PEERS}
    for spec, row in zip(rules.schedule(), data["windows"], strict=True):
        require(replay.same(row["observation"]["spec"], spec), "incorrect paced roster")
        result[spec["width"], spec["actor"]].append(row)
    return result


def phase_cost(row, role, phase):
    if row["costs"]:
        return row["costs"][role][phase]
    # The time guard interrupted measurement after a complete, checked idle phase.
    if phase == "idle" and (obs := row.get("observation")) and {"idle_start","idle_end"} <= obs.keys():
        return replay.cpu(obs["idle_start"][role], obs["idle_end"][role])
    return {}


def gates(rows):
    require(len(rows) == 10, "missing control")
    return {role+"_"+phase: sum(phase_cost(row, role, phase).get("resolved", False) for row in rows)
            for role in replay.ROLES for phase in ("active", "idle")}


def measurements(row, resolved):
    t, costs, obs = row["traffic"], row["costs"], row["observation"]
    if not costs:
        return {}
    values = dict(rate=t["rate"], ready=obs["ready_ns"], private=costs["server"]["private_max"],
                  rss=costs["server"]["rss_max"], growth=costs["server"]["growth"],
                  jitter=t["stats"]["service"]["jitter"])
    for key in ("service", "scheduled", "dispatch", "receive", "verify"):
        values[key] = t["stats"][key]["p99"]
    for role in replay.ROLES:
        values[role+"_cycles"] = costs[role]["cycles"]/t["useful"]
        if resolved[role+"_active"] == 10:
            values[role+"_cpu"] = costs[role]["active"]["ns"]/t["useful"]
    return {key: value/METRICS[key][1] for key, value in values.items()}


def census(rows):
    traffic = [row["traffic"] for row in rows]
    return dict(complete=sum(r["costs"] is not None for r in rows), windows=len(rows),
                planned=sum(t["planned"] for t in traffic), verified=sum(t["useful"] for t in traffic),
                late=sum(t["late"] for t in traffic), late_groups=sum(t["late_groups"] for t in traffic),
                early=sum(t["early"] for t in traffic),
                variants=dict(sum((Counter(t["formats"]) for t in traffic), start=Counter())))


def pairs(data, campaign):
    result = []
    for (width, actor), rows in groups(data).items():
        resolved = gates(rows)
        for turn in range(5):
            selected = {r["observation"]["spec"]["arm"]: r for r in rows
                        if r["observation"]["spec"]["rotation"] == turn}
            a, b = selected["A"], selected["B"]
            x, y = measurements(a, resolved), measurements(b, resolved)
            item = dict(campaign=campaign, width=width, actor=actor, rotation=turn+1, rotation_index=turn,
                        A=a["observation"]["spec"]["index"], B=b["observation"]["spec"]["index"],
                        image=a["observation"]["image"], complete=bool(x and y),
                        late_a=a["traffic"]["late"], late_b=b["traffic"]["late"])
            require(item["image"] == b["observation"]["image"], "different control images")
            for key in REPEATS:
                eligible = item["complete"] and key in x and key in y
                item[key+"_change_pct"] = 100*(y[key]-x[key])/x[key] if eligible and x[key] else None
                if key.endswith("_cpu"):
                    margin = (2*rules.TICK_NS/1000)/rules.COUNT
                    item[key+"_disjoint"] = abs(y[key]-x[key]) > margin if eligible else None
            result.append(item)
    return result


def unsent(t):
    # Only whole-group stops are admitted by the partial trace reader.
    # Unexpected replies or an outstanding request require a new disposition.
    if t["pending"] or t["mismatches"]:
        raise ValueError("unresolved sends in traffic summary")
    return t["planned"]-t["useful"]


def export(data, campaign):
    output = []
    for (width, actor), rows in groups(data).items():
        resolved = gates(rows)
        for row in rows:
            t, obs, costs = row["traffic"], row["observation"], row["costs"]
            values = measurements(row, resolved)
            record = dict(campaign=campaign, **obs["spec"], status=obs["status"],
                          reason=obs.get("reason", ""), image=obs["image"], trace=obs["trace"],
                          metadata=data["receipt"]["windows"][obs["spec"]["index"]],
                          started=obs["started"], finished=obs["finished"], primed=t["primed"], planned=t["planned"],
                          useful=t["useful"], unsent=unsent(t), pending=t["pending"],
                          mismatches=t["mismatches"], response_bytes=t["bytes"], late=t["late"], early=t["early"],
                          groups=t["groups"], late_groups=t["late_groups"], formats=str(t["formats"]),
                          ready_ns=obs.get("ready_ns"), warm_ns=obs.get("warm_ns"), active_ns=obs.get("elapsed_ns"),
                          useful_per_s=t["rate"] if costs else None)
            record["rotation_index"] = record["rotation"]
            record["rotation"] += 1
            for role in replay.ROLES:
                raw = costs[role] if costs else {}
                for phase in ("active", "idle"):
                    prefix = role+"_"+phase
                    record[prefix+"_ticks"] = phase_cost(row, role, phase).get("ticks")
                    record[prefix+"_resolved_windows"] = resolved[prefix]
                record[role+"_cpu_us_per_reply"] = values.get(role+"_cpu")
                record[role+"_cycles_per_reply"] = values.get(role+"_cycles")
                for key in ("private_start", "private_end", "private_max", "growth", "rss_max", "lifetime_peak"):
                    record[role+"_"+key+"_bytes"] = raw.get(key)
            for k in replay.CLOCKS:
                for stat in ("p50", "p95", "p99", "maximum", "jitter"):
                    record[k+"_"+stat+"_ns"] = t["stats"][k][stat] if costs else None
            output.append(record)
    return sorted(output, key=lambda r: r["index"])


def span(series):
    if not series or any(value is None for value in series):
        return None
    return median(series), min(series), max(series)


def bound(paired, metric):
    series = [row[metric+"_change_pct"] for row in paired]
    if len(series) != 5 or any(value is None for value in series):
        return None
    return max(map(abs, series))
