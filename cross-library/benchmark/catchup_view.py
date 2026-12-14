"""Offline audit of HOST-WAIT-400. Never adjust measured endpoint timing."""
from hashlib import sha256
from statistics import mean

import catchup_clock as probe
from replay import require

FILE = "catchup-clock.json"
SUITE = "925da1e8db96d68efb9e02f3a5e7803131e93327"
PIN = "e4a72bd0fb9ab60c66cb278434edb69528e13a4b56a34eedd5822cdec745d9ea"


def backlog(values, period):
    """Prior releases give lower bounds on how often a wait was already due."""
    streak = longest = 0
    for i, t in enumerate(values, 1):
        streak = streak + 1 if t >= i * period else 0
        longest = max(longest, streak)
    return dict(max_gap_ns=max(y - x for x, y in zip(values, values[1:])),
                already_due=sum(x >= i * period and y >= (i + 1) * period
                                for i, (x, y) in enumerate(zip(values, values[1:]), 1)),
                forced=sum(t >= i * period for i, t in enumerate(values[:-1], 2)),
                streak=longest)


def decide(rows):
    guard = max(abs(r[a] - r[b]) for r in rows for a, b in ("AC", "BD"))
    if all(r["delta_ns"] > guard for r in rows):
        verdict = "Skipping overdue waits took less time"
    elif all(r["delta_ns"] < -guard for r in rows):
        verdict = "Always waiting took less time"
    else:
        verdict = "Inconclusive"
    return guard, verdict


def audit(doc):
    plan = doc["plan"]
    rule = probe.POLICY
    require(plan["source"] == probe.source() and plan["suite"] == SUITE and
            plan["flags"] == probe.FLAGS and plan["policy"] == rule and
            "release: 1.99.0\n" in plan["compiler"] and
            "host: x86_64-pc-windows-msvc\n" in plan["compiler"], "different timer plan")
    period, count = rule["period_ns"], rule["count"]
    forced = {i + offset for i in rule["pauses"] for offset in range(rule["late_slots"])}
    orders = rule["orders"]
    require(len(doc["windows"]) == 4 * len(orders), "missing timer window")
    transcript = []
    rows = []
    zeros = dict(always=0, skip=0)
    elapsed = 0
    for turn, order in enumerate(orders):
        row = {}
        for pos, arm in enumerate(order):
            w = doc["windows"][turn * 4 + pos]
            require((w["turn"], w["arm"]) == (turn, arm) and
                    len(w["samples"]) == count, "timer order or count")
            transcript.append(f"{turn} {arm}\n")
            costs = []
            last = 0
            for i, (start, end) in enumerate(w["samples"]):
                require(type(start) is int and type(end) is int and
                        last <= start <= end and end >= i * period, "timer timeline")
                if i in rule["pauses"]:
                    require(start >= (i + rule["late_slots"]) * period, "short timer pause")
                if i in forced:
                    costs.append(end - start)
                transcript.append(f"{start} {end}\n")
                last = end
            elapsed += last
            zeros["always" if arm in rule["always"] else "skip"] += costs.count(0)
            row[arm] = mean(costs)
        row["delta_ns"] = ((row["A"] + row["C"]) - (row["B"] + row["D"])) / 2
        rows.append(row)
    raw = "".join(transcript).encode("ascii")
    require(len(raw) <= rule["max_bytes"] and sha256(raw).hexdigest() == doc["stdout_sha256"],
            "timer stdout mismatch")
    require(elapsed <= doc["elapsed_ns"] <= rule["max_seconds"] * 10**9, "timer duration")
    guard, verdict = decide(rows)
    return dict(policy=rule, evidence=FILE, suite=SUITE, sha256=PIN, rows=rows,
                elapsed_ns=doc["elapsed_ns"], zeros=zeros, guard_ns=guard, verdict=verdict)


def markdown(data):
    p = data["catchup"]
    lines = ["## Timer backlog on 1cb9dfc", "",
             "Lag measures time since a due release. Gap measures time between releases. "
             "Already due counts late releases whose predecessor reached their due time. "
             "Forced late is the subset already one full period behind at that point. "
             "Streak counts consecutive late releases. These are separate no-socket runs.", "",
             "| Timer | Late | Max lag ms | Max gap ms | Late and already due | Forced late | Streak |",
             "|---|---:|---:|---:|---:|---:|---:|"]
    for i, t in enumerate(data["campaigns"][0]["timers"], 1):
        lines.append(f"| [{i}]({t['evidence']}) | {t['missed']} | {t['max_ns']/1e6:.4f} | "
                     f"{t['max_gap_ns']/1e6:.4f} | {t['already_due']} | {t['forced']} | {t['streak']} |")
    lines += ["", "### HOST-WAIT-400", "",
              "The timer calls sleep even when due. The client can dispatch immediately. "
              "A and C always call sleep after slot zero. B and D skip an expired wait. "
              "The diagnostic forces a backlog four times per window. "
              "Δ is the mean of A and C minus the mean of B and D.", "",
              p["policy"]["metric"] + ". " + p["policy"]["acceptance"], "",
              "| Rotation | A ns | B ns | C ns | D ns | Δ ns |", "|---|---:|---:|---:|---:|---:|"]
    for i, row in enumerate(p["rows"], 1):
        lines.append(f"| {i} | " + " | ".join(f"{row[k]:.2f}" for k in (*"ABCD", "delta_ns")) + " |")
    return lines + ["", f"{p['verdict']}. Largest repeat gap {p['guard_ns']:.2f} ns. "
                    f"Elapsed {p['elapsed_ns']/1e9:.3f} s. " + p["policy"]["limits"],
                    "", f"Of 512 intervals per policy, {p['zeros']['skip']} skipped waits and "
                    f"{p['zeros']['always']} unconditional waits read zero at the observed 100 ns "
                    "timestamp granularity. A zero reading does not imply zero work.",
                    "", f"[Plan and raw timestamp pairs]({FILE}) at validation {SUITE}.", ""]
