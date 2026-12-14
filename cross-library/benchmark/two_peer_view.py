"""Recompute the paired-client evidence from a sealed local capture."""
from hashlib import sha256
from pathlib import Path
from statistics import median
import gzip

from replay import require
import secure_view
import two_peer as study

SUITE = "98958d9a6dbfa10fd7e845751a7a134ce59298b5"
SEAL = "ec5e74daee4a5ed15478089cd932ead119ebf32954096cb1e283232bb1a82ede"
FOLDER = "two-native"
SERVERS = (study.base.RUST, study.base.C)
TICK = study.grade.TICK


def spread(values):
    data = list(values)
    return [median(data), min(data), max(data)]


def decide(rounds, rows):
    gap = max(abs(t[k]) for t in rounds for k in ("rust_repeat","c_repeat"))
    guard = max(gap, 2*TICK/(2*study.OPS))
    unmet = []
    if not all(r["timing"] for r in rows):
        unmet.append("timing or overlap")
    if not all(r["cpu_floor"] for r in rows):
        unmet.append("CPU resolution")
    direction = next((s for s in (-1,1) if all(r["delta"]*s>guard for r in rounds)), 0)
    if not direction:
        unmet.append("repeat gap or inconsistent direction")
    if any(r["delta"]*r["cycles"]<=0 for r in rounds):
        unmet.append("cycle agreement")
    return dict(direction="Inconclusive" if unmet else "Lower" if direction<0 else "Higher",
                reasons=unmet,gap_ns=gap,guard_ns=guard,delta_ns=spread(r["delta"] for r in rounds))


def describe(rows):
    require(len(rows)==8, "eight observations required")
    totals = dict(completed=sum(r["completed"] for r in rows),
                  late=sum(r["late"] for r in rows),timing=sum(r["timing"] for r in rows),
                  resolved=sum(r["cpu_floor"] for r in rows), clients={}, costs={})
    for key in ("wall_ns","overlap_floor_ns","useful_hz"):
        totals[key] = spread(r[key] for r in rows)
    for role in study.ROLES:
        samples = [r["costs"][role] for r in rows]
        totals["costs"][role] = {k:spread(s[k] for s in samples) for k in samples[0]}
    for side in study.CLIENTS:
        samples = [r["clients"][side] for r in rows]
        counts = ("late","completed","missed_starts","timing","bytes")
        totals["clients"][side] = {k:(sum(s[k] for s in samples) if k in counts else
                                        spread(s[k] for s in samples)) for k in samples[0]}
    # A pooled percentile can conceal one slow process. Use the slower p99
    # per window for the overview and retain both complete sets of samples.
    for metric in ("scheduled_p99_ns","service_p99_ns","jitter_ns"):
        totals[metric] = spread(max(r["clients"][k][metric] for k in study.CLIENTS) for r in rows)
    return totals


def incomplete(own):
    """Retain finished windows without projecting an eight-window estimate."""
    require(len(own) == 8 and any("interrupted" in w for w in own),
            "unexpected interrupted cohort")
    good = [w for w in own if "interrupted" not in w]
    passed = sum(w["timing"] for w in good)
    return dict(attempts=8, complete=len(good), passed=passed,
                status="FAIL" if passed < len(good) else "BLOCKED",
                completed=sum(w["completed"] for w in good),
                late=sum(w["late"] for w in good),
                missed_starts=sum(s["missed_starts"] for w in good for s in w["clients"].values()),
                resolved=sum(w["cpu_floor"] for w in good),
                costs={role: {k: spread(w["costs"][role][k] for w in good)
                              for k in good[0]["costs"][role]} for role in study.ROLES} if good else {},
                reasons=[w["interrupted"].get("reason", "interrupted") for w in own if "interrupted" in w])


def compare(windows, size):
    rows = [w for w in windows if w["size"]==size]
    expected = [s for s in study.plan()[4:] if s["size"]==size]
    require(len(rows)==len(expected)==16 and all(
        study.grade.same({k:r[k] for k in s},s) for r,s in zip(rows,expected,strict=True)),
        "missing or mismatched server, order or window")
    if any("interrupted" in r for r in rows):
        totals, blocked = {}, {}
        for kind in SERVERS:
            own = [w for w in rows if w["server"] == kind]
            if any("interrupted" in w for w in own):
                blocked[kind] = incomplete(own)
            else:
                totals[kind] = describe(own)
        return dict(size=size, direction="Inconclusive", reasons=["interrupted attempt"],
                    rounds=[], totals=totals, blocked=blocked)
    rounds = []
    for turn in range(4):
        costs = {r["arm"]:r["costs"]["server"] for r in rows if r["turn"]==turn}
        a,b,c,d = (costs[k]["cpu_ns_per_completion"] for k in "ABCD")
        cycles = sum(costs[k]["cycles_per_completion"]*(1 if k in "AC" else -1) for k in "ABCD")
        rounds.append(dict(turn=turn+1,rust_repeat=c-a,c_repeat=d-b,delta=((a+c)-(b+d))/2,
                           cycles=cycles/2,rust_ns=(a+c)/2,c_ns=(b+d)/2))
    totals = {kind:describe([r for r in rows if r["server"]==kind]) for kind in SERVERS}
    return dict(size=size,totals=totals,rounds=rounds,**decide(rounds,rows))


def load(root):
    folder = Path(root)/FOLDER
    campaign = secure_view.pinned(folder/"campaign.json", SEAL)
    plan = secure_view.pinned(folder/"plan.json",campaign["plan"])
    info = plan["inputs"]
    build = info["build"]
    refs = info["checkouts"]
    require(study.grade.same(plan["schedule"],study.plan()) and
            study.grade.same(plan["policy"],study.POLICY) and
            sha256(study.base.encoded(build)).hexdigest()==study.base.METADATA.public_digest and
            refs["core"]["revision"]==study.CHECKOUT and refs["suite"]["revision"]==SUITE and
            not any(refs[k]["status"] for k in ("core","suite")), "two-client input mismatch")
    for filename in ("two_peer.py","wire.py","secure_wire.py"):
        # Keep the earlier collector available after a squash or shallow checkout.
        if filename=="two_peer.py":
            with gzip.open(Path(__file__).parent/"evidence/windows-20261211/extended/two-peer-98958d9.py.gz") as stream:
                source = stream.read(65537)
            require(len(source)<=65536, "collector snapshot exceeds budget")
        else:
            source = Path(__file__).with_name(filename).read_bytes()
        digest = sha256(source.replace(b"\r\n",b"\n")).hexdigest()
        require(info["sources"]["cross-library/benchmark/"+filename]==digest, "wire or collector changed")
    roster = {"plan.json","campaign.json"} | {f"{i:02}.json.gz" for i in range(36)}
    require({p.name for p in folder.iterdir()}==roster and
            sum(p.stat().st_size for p in folder.iterdir())<=study.POLICY["max_bytes"],
            "unexpected two-client artifacts")
    require(len(campaign["receipts"])==36 and 0 < campaign["end"]-campaign["start"] <=
            study.POLICY["max_seconds"]*10**9, "campaign incomplete or out of budget")
    windows, controls = [], []
    owners,history = set(),set()
    previous = campaign["start"]
    for i,(spec,item) in enumerate(zip(study.plan(),campaign["receipts"],strict=True)):
        label = f"{i:02}.json.gz"
        record = secure_view.pinned(folder/label,item["sha256"])
        require(type(item["index"]) is int and item["index"]==i and
                previous<record["start"] and study.grade.same(record["spec"],spec), "receipt order")
        ref = dict(spec,evidence=FOLDER+"/"+label,sha256=item["sha256"])
        if "incomplete" in record:
            require(i>=4 and item["summary"] is None, "unverified wire control")
            windows.append(dict(ref,interrupted=record["incomplete"]))
            previous = record["incomplete"]["at"]
            continue
        result = study.check(record,spec,i<4,owners,history)
        require(study.grade.same(result,item["summary"]), "changed two-client counts")
        previous = record["end"]
        if i<4:
            controls.append(dict(ref,**result))
            continue
        windows.append(dict(ref,**result,idle_ns=record["idle"]["elapsed_ns"],
                            setup_ns=record["ready"]-record["start"],
                            ledger=record["ledger"]))
    require(previous<=campaign["end"], "trial after capture")
    return dict(policy=study.POLICY, suite=SUITE, core=study.base.METADATA.core,
                checkout=study.CHECKOUT,build=build,seal=SEAL,plan=FOLDER+"/plan.json",
                manifest=FOLDER+"/campaign.json",controls=controls,windows=windows,
                comparisons=[compare(windows,n) for n in (64,4096)])


def markdown(data):
    policy = data["policy"]
    def band(v, factor=1):
        return f"{v[0]/factor:,.3f} [{v[1]/factor:,.3f}, {v[2]/factor:,.3f}]"
    floor = policy["min_cpu_ticks"]
    lines = ["# Two clients sharing one server", "",
             "Both client processes run Coaptic for every server. Server labels identify the peer under test.", "",
             f"HOST-TWO-C1-200 · [Procedure](../../../TWO-PEER.md) · [Plan]({data['plan']}) · "
             f"[Receipts]({data['manifest']}) · [Interactive results](index.html)", "",
             f"Validation {data['suite']}. Coaptic {data['core']} with the plan-only "
             f"checkout {data['checkout']}. Stock libcoap 4.3.5b {data['build']['libcoap']}.", "",
             " · ".join(f"[RFC {rfc} §{sec}](https://www.rfc-editor.org/rfc/rfc{rfc}.html#section-{sec})"
                        for rfc,sec in (ref.split("#section-") for ref in policy["reference"])), ""]
    for key in ("scope","procedure","clocks","expected","timing","cpu","limits"):
        lines.extend([policy[key],""])
    lines.extend(["## Untimed relay checks", "",
                  "Each pair of requests arrives before either is forwarded. This artificial barrier "
                  "checks two clients on distinct ports. The timed windows connect directly.", "",
                  "| Server | Body B | GETs after warmup | Datagrams including startup |",
                  "|---|---:|---:|---:|"])
    for c in data["controls"]:
        lines.append(f"| [{c['server']}]({c['evidence']}) | {c['size']} | {c['operations']} | {c['packets']} |")
    lines += ["", "## Direct windows", "",
              "Counts are totals. Other columns show the median [min, max] of eight windows. "
              "Each scheduled p99 and jitter entry uses the worse client per window. "
              "Jitter is scheduled p99 minus scheduled median. CPU below the 20-tick floor "
              "remains in the raw ledger. A timing or resolution failure vetoes CPU direction.", "",
              "| Body B | Server | Verified | Late | Timing | CPU floor | GET/s | Scheduled p99 ms | Jitter ms |",
              "|---:|---|---:|---:|---:|---:|---:|---:|---:|"]
    for c in data["comparisons"]:
        for server,t in c["totals"].items():
            lines.append(f"| {c['size']} | {server} | {t['completed']:,} | {t['late']:,} | "
                         f"{t['timing']}/8 | {t['resolved']}/8 | {band(t['useful_hz'])} | "
                         f"{band(t['scheduled_p99_ns'],1e6)} | {band(t['jitter_ns'],1e6)} |")
        for server,b in c.get("blocked", {}).items():
            if not b["complete"]:
                lines.append(f"| {c['size']} | {server} | — | — | BLOCKED · no observed windows | — | — | — | — |")
                continue
            lines.append(f"| {c['size']} | {server} | {b['completed']:,} | {b['late']:,} | "
                         f"{b['status']} · {b['passed']}/{b['complete']} passed, "
                         f"{8-b['complete']} blocked | {b['resolved']}/{b['complete']} | — | — | — |")
    lines += ["","### Process accounting", "",
              "Each client uses its own completions. The server uses their combined verified count. "
              "CPU is in microseconds per GET. Idle is CPU milliseconds in the idle interval. A reading below the floor in any window leaves the estimate unresolved. "
              "Peak is the lifetime working set in MiB. Process values include the runtime. "
              "Client processes and the server have different roles.", "",
              "| Body B | Server | Process | CPU µs | Ticks | Idle ms | Peak MiB |",
              "|---:|---|---|---:|---:|---:|---:|"]
    for c in data["comparisons"]:
        for server,t in (c["totals"] | c.get("blocked", {})).items():
            label = server if server in c["totals"] else f"{server} · incomplete ({t['complete']}/8 observed)"
            for name,v in t["costs"].items():
                cpu = band(v["cpu_ns_per_completion"],1e3) if v["ticks"][1]>=floor else "Unresolved"
                idle = band(v["idle_cpu_ns"],1e6) if v["idle_cpu_ns"][1]>=floor*policy["tick_ns"] else "Unresolved"
                lines.append(f"| {c['size']} | {label} | {name} | {cpu} | {band(v['ticks'])} | "
                             f"{idle} | {band(v['peak_wset'],2**20)} |")
    lines += ["","### Same-binary controls", "",
              "Positive paired changes mean Coaptic used more server CPU per GET. "
              "Repeat differences are signed. The guard uses the largest absolute gap.", ""]
    for c in data["comparisons"]:
        lines += [f"#### {c['size']} B · {c['direction']}","",", ".join(c["reasons"]) or "All gates met.",""]
        if not c["rounds"]:
            continue
        lines += [f"Paired difference {band(c['delta_ns'],1e3)} µs. Guard {c['guard_ns']/1000:.3f} µs.", "",
                  "| Round | Coaptic repeat µs | C repeat µs | Paired Δ µs | Paired Δ cycles |",
                  "|---|---:|---:|---:|---:|"]
        for r in c["rounds"]:
            lines.append(f"| {r['turn']} | {r['rust_repeat']/1e3:.3f} | {r['c_repeat']/1e3:.3f} | "
                         f"{r['delta']/1e3:.3f} | {r['cycles']:.1f} |")
        lines.append("")
    lines += ["### Window ledger","",
              "Client pairs are left / right. CPU ticks are server / left / right. "
              "Timing uses separate per-client limits. The overlap bound is conservative. "
              "The full receipts include raw arrays for starts, service and dispatch order.", "",
              "| Slot | Body B | Arm | Server | Overlap s ≥ | Late starts | Late finishes | Scheduled p99 ms | CPU ticks | Timing |",
              "|---:|---:|---|---|---:|---:|---:|---:|---:|---|"]
    for r in data["windows"]:
        name = f"[{r['slot']}]({r['evidence']})"
        if "interrupted" in r:
            lines.append(f"| {name} | {r['size']} | {r['arm']} | {r['server']} | — | — | — | — | — | BLOCKED |")
            continue
        def pair(key, scale=1):
            values = [r["clients"][side][key] for side in study.CLIENTS]
            return " / ".join(str(n) if scale==1 else f"{n/scale:.3f}" for n in values)
        ticks = " / ".join(str(r["costs"][role]["ticks"]) for role in study.ROLES)
        lines.append(f"| {name} | {r['size']} | {r['arm']} | {r['server']} | "
                     f"{r['overlap_floor_ns']/1e9:.4f} | {pair('missed_starts')} | {pair('late')} | "
                     f"{pair('scheduled_p99_ns',1e6)} | {ticks} | {'PASS' if r['timing'] else 'FAIL'} |")
    return "\n".join(lines+[""])
