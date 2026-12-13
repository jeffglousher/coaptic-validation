"""Replay the release-phase control without turning short readings into a rank."""
from datetime import datetime

import block1_phase as phase
import block1_slot_view as slots
from block1_slot_view import require, digest, x, NS, STEP, check_births

SUITE = "eff59417a2496f94f11d7e1f8962be9fb044b0bf"
FILE = "block1-phase.json.gz"
PACKED = "61c9a0ee4b10a2c8257f6320027841d92ae186b00348a0d4541c33e28729bb6e"
FINISH = "c74f3a8529908c05df4e0f09bfb62713376427a20b2c878470be80f45acedff4"
LABEL = {"coaptic":"Coaptic ready", "libcoap":"libcoap 4.3.5"}
ROLES = ("server", "driver")


def window(row, active):
    actor = row["actor"]
    args = ["ready", "serve"] if actor == "coaptic" else ["serve"]
    require(row["args"] == args and row["observed_worker"] == row["binding"]["worker"],
            "different worker command")
    # The original replay measures from unshifted boundaries. Debit the exact
    # offset once, for both the first dispatch and end of counter verification.
    values = slots.window(row, actor, active)
    offsets = phase.OFFSETS[row["phase"]]
    issue = [a-b for a,b in zip(values["issue"], offsets, strict=True)]
    delays = [a-b for a,b in zip(values["delays"], offsets, strict=True)]
    require(min(issue) >= 0 and all(t > s for t,s in zip(delays, issue, strict=True)),
            "early release or incorrect timing")
    # A successful window has exactly 18 events per single, 34 per pair
    # and one initial probe. Check both first sends for all eight pairs.
    full = (values["confirmed"] == values["atomic"] == 18 and values["requests"] == 309
            and not values["refusals"] and values["m_clear"] == 0)
    misses = sum(t >= STEP for t in delays)
    slips = []
    if full:
        for j in range(8):
            left, right = row["events"][19+34*j:21+34*j]
            require(left[0] == 0 and right[0] == 1 and right[1] >= left[1]
                    and left[1] == (j+1)*STEP + offsets[j+1] + issue[j+1],
                    "different pair positions")
            slips.append(issue[j+1]+right[1]-left[1])
    outside = sum(t > phase.POLICY["half_bin_ns"] for t in slips)
    for role in ROLES:
        charge = values[role]
        require(charge["cycles"] > 0 and charge["cpu_ns"] % phase.TICK == 0
                and charge["idle_ns"] % phase.TICK == 0, "different CPU accounting quantum")
    p50 = slots.quantile(delays, 50)
    return dict(index=values["index"], actor=actor, phase=row["phase"], repeat=row["repeat"],
                round=values["round"], verified=values["confirmed"], atomic=values["atomic"],
                eligible=full and not misses and not outside, outside=outside, missed=misses,
                requests=values["requests"], issue_ns=issue, last_send_ns=slips,
                delays_ns=delays, jitter_ns=max(delays)-p50,
                elapsed_ns=values["elapsed_ns"], idle_ns=values["idle_ns"],
                server=values["server"], driver=values["driver"])


def summary(rows, actor, role):
    group = [r for r in rows if r["actor"] == actor]
    require(len(group) == 16 and {(r["round"], r["phase"], r["repeat"]) for r in group}
            == {(n, p, rep) for n in range(4) for p in phase.OFFSETS for rep in (1,2)},
            "incomplete phase comparison")
    # Keep the primary and duplicate differences visible even when unresolved.
    def describe(name):
        selected = [r for r in group if r["phase"] == name]
        ticks = [r[role]["cpu_ns"] // phase.TICK for r in selected]
        verified = sum(r["verified"] for r in selected)
        delays = [t for r in selected for t in r["delays_ns"]]
        p50, p99 = (slots.quantile(delays, q) for q in (50,99))
        cpu = sum(r[role]["cpu_ns"] for r in selected)
        return dict(name=name, ticks=ticks, zeros=[
                    sum(r[role]["cpu_ns"] == 0 for r in selected if r["repeat"] == rep)
                    for rep in (1,2)], at_floor=sum(t >= phase.POLICY["cpu_floor"] for t in ticks),
                    cycles=[r[role]["cycles"] for r in selected],
                    idle_ns=sum(r[role]["idle_ns"] for r in selected), cpu_ns=cpu,
                    us_per_effect=round(cpu/1000/verified, 3) if verified else None,
                    windows=[r["index"] for r in selected], verified=verified,
                    total_ns=sum(r["elapsed_ns"] for r in selected),
                    atomic=sum(r["atomic"] for r in selected), outside=sum(r["outside"] for r in selected),
                    missed=sum(r["missed"] for r in selected),
                    p50_ns=p50, p99_ns=p99, jitter_ns=p99-p50)
    fixed, spread = describe("fixed"), describe("spread")
    diff = [s-f for s,f in zip(spread["zeros"], fixed["zeros"], strict=True)]
    eligible = all(r["eligible"] for r in rows)
    result = ("Unresolved dispatch or workload" if not eligible else
              "Fewer zeros" if max(diff) < 0 else "More zeros" if min(diff) > 0 else "Unresolved")
    return dict(actor=actor, label=LABEL[actor], role=role, eligible=eligible,
                fixed=fixed, spread=spread, zero_delta=diff, result=result)


def verify(doc, control):
    plan, windows, end = doc["plan"], doc["windows"], doc["finish"]
    require(digest(end) == FINISH and digest(plan) == end["plan"] and
            [digest(r, True) for r in windows] == end["hashes"], "phase receipt")
    order = phase.order(False)
    require(plan["suite"] == SUITE and plan["control_sha256"] == phase.REUSE_SHA
            and plan["source"] == phase.sources() and plan["pilot"] is False
            and plan["core"] == control["build"]["core"]
            and plan["images"] == {k:control["active"]["server"][k] for k in phase.NAMES}
            and len(windows) == len(order) == 32, "different phase environment")
    x.equal(plan["policy"], phase.POLICY, "different phase criteria")
    x.equal(plan["order"], order, "different rotation")
    last = 0
    seen = set()
    births = []
    rows = []
    for i, (r, slot) in enumerate(zip(windows, order, strict=True)):
        identity = (r["binding"]["worker"], r["born_us"])
        require([r["round"], r["actor"], r["phase"], r["repeat"]] == slot and r["index"] == i
                and last < r["start"] and r["driver"] == windows[0]["driver"] and identity not in seen,
                "incorrect, reused or overlapping phase window")
        rows.append(window(r, control["active"]))
        births.append((dict(start=r["start"], ready=r["end"]-r["elapsed_ns"]-r["idle_ns"]),
                       dict(birth_us=r["born_us"])))
        last = r["end"]
        seen.add(identity)
    check_births(births)
    span = datetime.fromisoformat(end["finished"])-datetime.fromisoformat(plan["started"])
    require(0 <= span.total_seconds()-(last-windows[0]["start"])/NS < 30, "phase duration")
    results = [summary(rows, actor, role) for actor in phase.NAMES for role in ROLES]
    return dict(suite=SUITE, core=plan["core"], evidence=FILE, policy=phase.POLICY, rows=rows,
                summary=results, span_s=span.total_seconds())


def load(root):
    control = phase.read(root/phase.REUSE_ARCHIVE, phase.REUSE_SHA)["plan"]
    return verify(phase.read(root/FILE, PACKED), control)


def markdown(data):
    p = data["policy"]
    lines = ["## CPU accounting control", "",
             f"Validation {data['suite']}. Coaptic {data['core']} and libcoap 4.3.5. "
             f"[Raw windows]({data['evidence']}). Duration {data['span_s']:.3f} seconds.", "",
             p["question"]+" "+p["schedule"], "", p["timing"]+" "+p["acceptance"], "",
             p["limits"], "",
             "Release offsets in nanoseconds for the spread schedule are "
             +", ".join(map(str, p["offsets_ns"]["spread"]))+". The fixed offsets are zero. "
             "Offsets are relative to each window. No alignment with the OS accounting clock was measured. "
             "Slip uses both timestamps immediately before sendto. These are not wire times. "
             "A single dispatch outside the tolerance "
             "blocks a controlled result for the experiment. The driver is the reference sender. "
             "Its work, timing and effects refer to the same uploads as the server row.", "",
             "| Server | Process | Schedule | Zeros primary + repeat | ≥20 ticks / 8 | Raw CPU ms | Idle CPU ms | Raw µs / effect | Dispatch outside / 64 | Atomic / 144 | p99 ms | Jitter ms |",
             "|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for item in data["summary"]:
        for name in ("fixed", "spread"):
            a = item[name]
            lines.append(f"| {item['label']} | {item['role']} | {name} | "
                         f"{a['zeros'][0]} + {a['zeros'][1]} | {a['at_floor']} | "
                         f"{a['cpu_ns']/1e6:.3f} | {a['idle_ns']/1e6:.3f} | {a['us_per_effect']} | "
                         f"{a['outside']} | {a['atomic']} | {a['p99_ns']/1e6:.3f} | {a['jitter_ns']/1e6:.3f} |")
    lines.extend(["", "Spread minus fixed zero counts, primary and repeat windows separately.", ""])
    for item in data["summary"]:
        delta = item["zero_delta"]
        lines.append(f"- {item['label']} {item['role']} {delta[0]:+d} and {delta[1]:+d}. {item['result']}.")
    lines.extend(["", "### Individual calibration windows", "",
                  "| Index | Server | Schedule | Round | Copy | Atomic | Late | Max paired slip ms | p99 ms | Server ticks | Driver ticks | Server cycles | Driver cycles |",
                  "|---|---|---|---|---|---|---|---|---|---|---|---|---|"])
    for row in data["rows"]:
        a,b = (row[k] for k in ROLES)
        slip = max(row["last_send_ns"], default=0)/1e6
        lines.append(f"| [{row['index']}]({FILE}#/windows/{row['index']}) | {LABEL[row['actor']]} | "
                     f"{row['phase']} | {row['round']} | {row['repeat']} | {row['atomic']} | "
                     f"{row['missed']} | {slip:.4f} | {max(row['delays_ns'])/1e6:.4f} | "
                     f"{a['cpu_ns']//phase.TICK} | {b['cpu_ns']//phase.TICK} | {a['cycles']} | {b['cycles']} |")
    return "\n".join(lines)+"\n"
