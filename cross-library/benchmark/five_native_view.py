"""Independent replay of the native two-client, five-server receipts."""
from hashlib import sha256
from pathlib import Path

import five_native as study
from replay import require
from secure_view import pinned
from two_peer_view import decide, describe, spread

pair = study.pair
same = pair.grade.same
SUITE = "398cc8055e537a47adff810723941e66f2ba5db8"
SEAL = "133a9658031ab69588708ce6c68b001034a33cc87954fa2ca6df531b6d09fca3"
FOLDER = "five-native"


def contrast(rows, peer):
    """Compare one peer only. Positive deltas mean higher cost on Coaptic."""
    if any("interrupted" in w for w in rows):
        return dict(direction="Inconclusive", reasons=["interrupted attempt"], rounds=[])
    turns = []
    for turn in range(4):
        current = [w for w in rows if w["turn"]==turn]
        def values(server, metric):
            samples = [w["costs"]["server"][metric] for w in current if w["server"]==server]
            require(len(samples)==2, "incomplete identical-image pair")
            return samples

        a,b = values(study.RUST, "cpu_ns_per_completion")
        c,d = values(peer, "cpu_ns_per_completion")
        cycles = (sum(values(study.RUST,"cycles_per_completion"))-
                  sum(values(peer,"cycles_per_completion")))/2
        turns.append(dict(turn=turn+1, rust_repeat=b-a, c_repeat=d-c, cycles=cycles,
                          rust_ns=(a+b)/2, peer_ns=(c+d)/2, delta=(a+b-c-d)/2))
    return dict(rounds=turns, **decide(turns,rows))


def compare(windows, size):
    specs = [r for r in study.plan()[10:] if r["size"]==size]
    rows = [w for w in windows if w["size"]==size]
    require(len(rows)==len(specs)==40 and all(same({k:w[k] for k in spec},spec)
            for w,spec in zip(rows,specs,strict=True)), "different five-server schedule")
    totals, pairs, blocked = {}, {}, {}
    for server in study.SERVERS:
        own = [w for w in rows if w["server"]==server]
        if any("interrupted" in w for w in own):
            good = [w for w in own if "interrupted" not in w]
            blocked[server] = dict(attempts=8, complete=len(good), passed=sum(w["timing"] for w in good),
                                  status="FAIL" if any(not w["timing"] for w in good) else "BLOCKED",
                                  completed=sum(w["completed"] for w in good),late=sum(w["late"] for w in good),
                                  missed_starts=sum(s["missed_starts"] for w in good for s in w["clients"].values()),
                                  resolved=sum(w["cpu_floor"] for w in good),
                                  costs={role:{k:spread(w["costs"][role][k] for w in good)
                                               for k in good[0]["costs"][role]} for role in pair.ROLES} if good else {},
                                  reasons=[w["interrupted"]["reason"] for w in own if "interrupted" in w])
        else:
            totals[server] = describe(own)
        if server!=study.RUST:
            pairs[server] = contrast([w for w in rows if w["server"] in (study.RUST,server)], server)
    return dict(size=size,totals=totals,pairs=pairs,blocked=blocked)


def validate_inputs(info):
    refs=info["checkouts"]
    require(refs["core"]["revision"]==study.CHECKOUT and refs["suite"]["revision"]==SUITE and
            not any(r["status"] for r in refs.values()), "different native source")
    require(sha256(study.base.encoded(info["build"])).hexdigest()==study.base.METADATA.public_digest,
            "different build or host")
    require(same(info["images"],study.image_map(info["python"]["runtime"])) and
            info["python"]["runtime"]=="7ca24f26d6e3f463419ee4f537ddd3acd312c38fe45e678cce08572f26a8bd1a" and
            info["python"]["tree"]=="87c8bd3217bcaa1d8d531a646433949222221c12cfee20c6a7d75098696ef098" and
            info["python"]["package"]=="0.4.16" and info["go"]["source"]==study.GO_SOURCE,
            "different peer builds")
    # Verify exact sources in the checkout. The seal independently binds
    # the compiler, controller revision, runtime options and raw samples.
    root = Path(__file__).resolve().parents[2]
    require(len(info["sources"])==30, "source inventory")
    for key,expected in info["sources"].items():
        source = (root/key).resolve(strict=True)
        require(source.is_relative_to(root) and
                sha256(source.read_bytes().replace(b"\r\n",b"\n")).hexdigest()==expected,
                "changed five-server source "+key)


def startup(row):
    """Non-overlapping controller intervals. The UDP owner check never sends a request."""
    if "incomplete" in row:
        # A timeout before readiness must never supply a completed launch
        # duration, an application grade or measured client/server costs.
        require(row["incomplete"]["error"]=="TimeoutError" and
                row["incomplete"]["reason"]=="server bind deadline" and
                not row["events"] and not row["report"] and
                not (row.keys() & {"port","bound","ready","run","before","after","bindings"}),
                "conflicting readiness timeout")
        elapsed = row["incomplete"]["at"]-row["start"]
        require(type(elapsed) is int and 10**9 <= elapsed <= 90*10**9, "readiness timeout extent")
        return dict(interrupted_ns=elapsed)
    start,bound,ready=(row[k] for k in ("start","bound","ready"))
    require(all(type(x) is int for x in (start,bound,ready)) and 0<start<bound<ready,
            "nonpositive setup interval")
    return dict(setup_ns=ready-start,launch_ns=bound-start,bootstrap_ns=ready-bound)


def load(root):
    folder = Path(root)/FOLDER
    campaign=pinned(folder/"campaign.json",SEAL)
    plan=pinned(folder/"plan.json",campaign["plan"])
    policy, specs = study.POLICY, study.plan()
    info = plan["inputs"]
    require(same(plan["schedule"],specs) and same(plan["policy"],policy),
            "changed schedule or policy")
    validate_inputs(info)
    roster = {"plan.json","campaign.json"} | {f"{i:02}.json.gz" for i in range(90)}
    require({p.name for p in folder.iterdir()}==roster and
            sum(p.stat().st_size for p in folder.iterdir())<=policy["max_bytes"],
            "unexpected native artifacts")
    require(len(campaign["receipts"])==len(specs)==90 and
            0<campaign["end"]-campaign["start"]<=policy["max_seconds"]*10**9,
            "campaign incomplete or out of budget")
    controls, windows, owners, history = [],[],set(),set()
    previous = campaign["start"]
    for i,(spec,item) in enumerate(zip(specs,campaign["receipts"],strict=True)):
        label=f"{i:02}.json.gz"
        row=pinned(folder/label,item["sha256"])
        require(type(item["index"]) is int and item["index"]==i and
                previous<row["start"] and same(spec,row["spec"]), "receipt order")
        ref=dict(spec,evidence=FOLDER+"/"+label,sha256=item["sha256"])
        if "incomplete" in row:
            require(i>=10 and item["summary"] is None and row["incomplete"]["at"]>=row["start"],
                    "missing wire prerequisite")
            previous=row["incomplete"]["at"]
            require(row["incomplete"].keys()=={"error","reason","at"} and
                    type(row["incomplete"]["reason"]) is str, "missing failure evidence")
            windows.append(dict(ref,interrupted=row["incomplete"],**startup(row)))
            continue
        result=pair.check(row,spec,i<10,owners,history,images=info["images"])
        require(same(item["summary"],result),"changed five-server counts")
        previous=row["end"]
        if i<10:
            controls.append(dict(ref,**result))
        else:
            # Check the 1 s scheduled limit independently of service timeout.
            # Keep start and service paired. Marginal p99 values do not add.
            for side,client in result["clients"].items():
                report=row["report"][side]
                starts,service=report["start_delays_ns"],report["latencies_ns"]
                scheduled=[t+s for t,s in zip(starts,service,strict=True)]
                require(pair.grade.summary(scheduled)[1]==client["scheduled_p99_ns"],"schedule mismatch")
                client.update(start_max_ns=max(starts),service_max_ns=max(service),
                              beyond_second=sum(t>=10**9 for t in scheduled))
            windows.append(dict(ref,**result,idle_ns=row["idle"]["elapsed_ns"],
                                ledger=row["ledger"],**startup(row)))
    require(previous<=campaign["end"] and sum(w["packets"] for w in controls)==700,
            "campaign extent")
    return dict(policy=policy, suite=SUITE, core=study.base.METADATA.core,
                checkout=study.CHECKOUT,build=info["build"],seal=SEAL,plan=FOLDER+"/plan.json",
                manifest=FOLDER+"/campaign.json",controls=controls,windows=windows,
                comparisons=[compare(windows,n) for n in (64,4096)])

def markdown(data):
    policy=data["policy"]
    lines=["# Two clients across five servers","",
           f"{policy['case']} · [Procedure](../../../FIVE-NATIVE.md) · "
           f"[Plan]({data['plan']}) · [Receipts]({data['manifest']}) · [Matrix](index.html) · "
           "[Earlier two-server run](TWO-PEER.md)","",
           f"Validation {data['suite']}. Coaptic {data['core']}, checkout {data['checkout']}.","",
           " · ".join(f"[RFC {r} §{s}](https://www.rfc-editor.org/rfc/rfc{r}.html#section-{s})"
                      for r,s in (ref.split("#section-") for ref in policy["reference"])),"",
           " · ".join(policy["versions"].values()),""]
    for k in ("scope","procedure","clocks","expected","timing","cpu","limits"):
        lines.extend([policy[k],""])
    complete=[w for w in data["windows"] if "interrupted" not in w]
    count=sum(w["completed"] for w in complete)
    late=sum(w["late"] for w in complete)
    lines += ["## Completion and timing","",
              f"Of {len(data['windows'])} planned 16 s windows, {len(complete)} completed. "
              f"{sum(w['timing'] for w in complete)} met timing. {count:,} GETs were verified, "
              f"including {late:,} late completions. A blocked attempt contributes no timed samples.",""]
    for w in data["windows"]:
        if "interrupted" in w:
            lines += [f"[{w['server']} · {w['size']} B · slot {w['slot']}]({w['evidence']}) "
                      f"was BLOCKED after {w['interrupted_ns']/1e9:.3f} s by the {w['interrupted']['reason']}. "
                      "This attempt supplies no evidence of an application failure or CPU cost.",""]
    lines += ["Scheduled completion includes start delay and service. A scheduled time of one second "
              "or more fails the timing limit even when service finishes within its own timeout. "
              "The two percentiles use separate distributions. No delay is assigned to a particular "
              "component from these observations.",""]
    for w in complete:
        for side,s in w["clients"].items():
            if s["beyond_second"]:
                lines += [f"[{w['server']} · {w['size']} B · slot {w['slot']} · {side}]({w['evidence']}) "
                          f"had {s['beyond_second']:,} scheduled times of at least one second. "
                          f"The direct window spanned {w['wall_ns']/1e9:.3f} s. "
                          f"Maximum start delay was {s['start_max_ns']/1e6:,.3f} ms. Scheduled p99 was "
                          f"{s['scheduled_p99_ns']/1e6:,.3f} ms and service p99 was "
                          f"{s['service_p99_ns']/1e6:,.3f} ms.",""]
    lines += ["## Separate wire checks","",
              "Both requests were present before either was forwarded. Counts include bootstrap and warmup. "
              "Timed traffic went directly to the server.","",
              "| Server | Body B | Packets | Evidence |","|---|---:|---:|---|"]
    for r in data["controls"]:
        lines.append(f"| {r['server']} | {r['size']} | {r['packets']} | [Wire]({r['evidence']}) |")

    def band(v,scale=1):
        return f"{v[0]/scale:,.3f} [{v[1]/scale:,.3f}, {v[2]/scale:,.3f}]"

    lines += ["","## Direct timing","",
              "One row per server and size. Each scheduled p99 and jitter entry uses the worse client "
              "per window. Jitter is scheduled p99 minus median. Counts are totals. Other values are "
              "median [min, max] across eight trials. One timing failure fails the cell. The CPU floor "
              "column counts windows with all three processes at 20 ticks or more. A missing attempt "
              "prevents an eight-window estimate. Partial counts include completed windows only. "
              "Any observed timing failure remains a failure.","",
              "| Body B | Server | Timing | Passed | Verified | Late | Starts missed | CPU floor | GET/s | Scheduled p99 ms | Jitter ms |",
              "|---:|---|---|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for c in data["comparisons"]:
        for server in study.SERVERS:
            t=c["totals"].get(server)
            if t is None:
                b=c["blocked"][server]
                lines.append(f"| {c['size']} | {server} | {b['status']} · incomplete | "
                             f"{b['passed']}/{b['complete']} observed | {b['completed']:,} | {b['late']:,} | "
                             f"{b['missed_starts']:,} | {b['resolved']}/{b['complete']} observed | — | — | — |")
                continue
            missed=sum(k["missed_starts"] for k in t["clients"].values())
            lines.append(f"| {c['size']} | {server} | {'PASS' if t['timing']==8 else 'FAIL'} | "
                         f"{t['timing']}/8 | {t['completed']:,} | {t['late']:,} | {missed:,} | "
                         f"{t['resolved']}/8 | {band(t['useful_hz'])} | {band(t['scheduled_p99_ns'],1e6)} | "
                         f"{band(t['jitter_ns'],1e6)} |")

    lines += ["","## Startup outside the timed interval","",
              "These observations use the existing controller timestamps. Server launch starts before "
              "fixture setup and ends after UDP ownership and any startup ledger are checked. Only "
              "Coaptic and libcoap emit that ledger. The next interval includes both client launches, "
              "bootstrap and warmup. The idle second starts later. These are harness intervals. "
              "They do not isolate stack initialization or handshake costs.","",
              "The [UDP ownership check](../../../../../tools/benchmark/udp_readiness.py) allows "
              "one second after process launch. A timeout has no observed readiness timestamp. "
              "Only completed launches contribute to these descriptive median [min, max] values. "
              "The total is computed per window before summarizing.","",
              "| Body B | Server | Completed setups | Server launch ms | Clients through warmup ms | Total setup ms |",
              "|---:|---|---:|---:|---:|---:|"]
    for c in data["comparisons"]:
        for server in study.SERVERS:
            samples=[w for w in complete if w["size"]==c["size"] and w["server"]==server]
            stats=[band(spread(w[key] for w in samples),1e6) if samples else "—"
                   for key in ("launch_ns","bootstrap_ns","setup_ns")]
            lines.append(f"| {c['size']} | {server} | {len(samples)}/8 | "+" | ".join(stats)+" |")
    lines += ["","## Process costs","",
              "Left and right always run Coaptic. Each client uses its own verified GETs. The server "
              "uses both clients’ completions. Idle CPU is measured separately in the idle interval. "
              "A below-floor value in any window leaves that estimate unresolved. Private and peak "
              "working set overlap and include the runtime. Do not add these or infer retained body size. "
              "Incomplete rows summarize the stated number of observed windows only and are ineligible "
              "for comparisons.","",
              "| Body B | Server | Process | CPU µs/GET | Ticks | Idle CPU ms | Private after MiB | Peak MiB |",
              "|---:|---|---|---:|---:|---:|---:|---:|"]
    floor=policy["min_cpu_ticks"]
    for c in data["comparisons"]:
        for server,t in (c["totals"] | c["blocked"]).items():
            label=server if server in c["totals"] else f"{server} · incomplete ({t['complete']}/8 observed)"
            for name,v in t["costs"].items():
                cpu=band(v["cpu_ns_per_completion"],1000) if v["ticks"][1]>=floor else "Unresolved"
                idle=band(v["idle_cpu_ns"],1e6) if v["idle_cpu_ns"][1]>=floor*policy["tick_ns"] else "Unresolved"
                lines.append(f"| {c['size']} | {label} | {name} | {cpu} | {band(v['ticks'])} | {idle} | "
                             f"{band(v['private_after'],2**20)} | {band(v['peak_wset'],2**20)} |")

    lines += ["","## Paired server CPU","",
              "Positive differences mean Coaptic used more CPU per GET. Each round takes the mean of "
              "the forward and reverse visits to each server. The noise threshold is the larger of "
              "the maximum absolute repeat gap and two clock ticks per window divided by 6,400. "
              "Cycle counts are a separate cross-check. These are workload observations only.",""]
    for c in data["comparisons"]:
        for peer,p in c["pairs"].items():
            lines += [f"### {c['size']} B · Coaptic minus {peer} · {p['direction']}","",
                      ", ".join(p["reasons"]) or "All measurement gates met.",""]
            if not p["rounds"]:
                continue
            lines += [f"Paired difference {band(p['delta_ns'],1000)} µs. Threshold {p['guard_ns']/1000:.3f} µs.","",
                      "| Round | Coaptic µs | Peer µs | Coaptic repeat Δ µs | Peer repeat Δ µs | Paired Δ µs | Paired Δ cycles |",
                      "|---:|---:|---:|---:|---:|---:|---:|"]
            for r in p["rounds"]:
                lines.append(f"| {r['turn']} | {r['rust_ns']/1000:.3f} | {r['peer_ns']/1000:.3f} | "
                             f"{r['rust_repeat']/1000:.3f} | {r['c_repeat']/1000:.3f} | {r['delta']/1000:.3f} | "
                             f"{r['cycles']:.1f} |")
            lines.append("")

    lines += ["## All direct windows","",
              "The first column opens the raw receipt. Client values are left / right. "
              "CPU ticks are server / left / right. Startup includes bootstrap and warmup. "
              "The overlap estimate is a lower bound.","",
              "| Slot | Body B | Server | Round | Visit | Startup ms | Overlap s | Missed starts | Late finishes | Scheduled p99 ms | CPU ticks | Timing |",
              "|---:|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---|"]
    for w in data["windows"]:
        first=(f"| [{w['slot']}]({w['evidence']}) | {w['size']} | {w['server']} | "
               f"{w['turn']+1} | {w['repeat']+1} | ")
        if "interrupted" in w:
            lines.append(first+"— | — | — | — | — | — | BLOCKED · "+w["interrupted"]["reason"]+" |")
            continue
        def both(k,scale=1):
            values=[w["clients"][s][k] for s in pair.CLIENTS]
            return " / ".join(str(n) if scale==1 else f"{n/scale:.4f}" for n in values)
        ticks=" / ".join(str(w["costs"][k]["ticks"]) for k in pair.ROLES)
        lines.append(first+f"{w['setup_ns']/1e6:.3f} | {w['overlap_floor_ns']/1e9:.4f} | "
                     f"{both('missed_starts')} | {both('late')} | {both('scheduled_p99_ns',1e6)} | "
                     f"{ticks} | {'PASS' if w['timing'] else 'FAIL'} |")
    return "\n".join(lines+[""])
