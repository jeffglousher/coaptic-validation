"""Derive a comparison from each preserved window, including missing measurements."""
from hashlib import sha256
import statistics as stats
import gzip
import json

import paced_blocks as paced
from replay import require

PHASE_DIGEST = "ea04408d7a077b42b5b3c503ef7055ecccbed50c328bce1767c2cfd6616e90c4"


def comparison(root, base, archive):
    from server_workloads import label
    name = "paced" if archive else "phase"
    directory = root/name
    raw = (directory/"manifest.json").read_bytes().replace(b"\r\n", b"\n")
    digest = paced.ARCHIVE if archive else PHASE_DIGEST
    require(sha256(raw).hexdigest() == digest, "unrecognized timing experiment")
    doc = paced.replay(directory, base, archived=archive)
    windows = []
    for i, ((turn, key), trial) in enumerate(zip(doc["plan"], doc["windows"], strict=True)):
        result = trial["result"]
        if "error" in result:
            row = json.loads(gzip.decompress((directory/f"{i:02}.json.gz").read_bytes()))
            prefix = row["groups"][:-1]
            step = doc["policy"]["step_ns"]
            done = [t[2] - j*step for j,group in enumerate(prefix) for t in group[-2:]]
            sent = [t[1] - j*step for j,group in enumerate(prefix) for t in group[:2]]
            require(result["useful"] == len(done), "partial prefix")
            result.update(prefix_missed=sum(t>=step for t in done),
                          prefix_late=sum(t>=step for t in sent),
                          prefix_beyond_200ms=sum(t>=doc["policy"]["group_timeout_ns"] for t in done))
        windows.append(dict(round=turn, actor=key, trace=name+f"/{i:02}.json.gz", **result))
    ref = {r["round"]: r for r in windows if r["actor"]=="coaptic" and "error" not in r}
    totals = {}
    for arm in paced.ARMS:
        all_rows = [r for r in windows if r["actor"] == arm]
        samples = [r for r in all_rows if "error" not in r]
        pairs = [r for r in samples if r["round"] in ref]
        def diff(key):
            return [ref[r["round"]]["server"][key] - r["server"][key] for r in pairs]
        floor = doc["policy"]["cpu_floor_ticks"]
        paired = sum(min(r["server"]["ticks"],ref[r["round"]]["server"]["ticks"])>=floor for r in pairs)
        ticks = [r["server"]["ticks"] for r in samples]
        totals[arm] = dict(label=label(arm,base['five_server']['inputs']['versions'],doc['core'],doc['previous']),
                           prefix=sum(r['useful'] for r in all_rows if 'error' in r),
                           paired_floor=paired, paired=len(pairs), complete=len(samples), timeouts=len(all_rows)-len(samples),
                           above_floor=sum(t>=doc["policy"]["cpu_floor_ticks"] for t in ticks),
                           useful=sum(r["useful"] for r in all_rows),
                           counted=sum(r["useful"] for r in samples), missed=sum(r["missed"] for r in samples),
                           late_starts=sum(r["late_starts"] for r in samples),
                           beyond_200ms=sum(r["beyond_200ms"] for r in samples),
                           cpu_delta_us=diff("cpu_us"), cycle_delta=diff("cycles"),
                           cycle_delta_pct=[100*(ref[r["round"]]["server"]["cycles"]/r["server"]["cycles"]-1)
                                            for r in pairs])
        for key in ("p50_us","p99_us","dispatch_p99_us","service_p99_us","jitter_us","throughput"):
            totals[arm][key] = stats.median(r[key] for r in samples)
        for key in ("cycles","cpu_us","private","peak","idle_ticks"):
            totals[arm][key] = stats.median(r["server"][key] for r in samples)
    return dict(policy=doc["policy"], core=doc["core"], previous=doc["previous"], suite=doc["suite"],
                manifest=name+"/manifest.json", sha256=digest, totals=totals, windows=windows,
                cpu="PARTIAL", qualification="NOT TESTED")


def spread(values):
    return f"{stats.median(values):+.1f} [{min(values):+.1f}, {max(values):+.1f}]"


def render(campaigns):
    lines = ["# Block2 on Windows loopback", "",
             "CPU **inconclusive**. A zero reading means unresolved CPU time at this clock resolution. "
             "See [the experiment and audit](../../../BATCH.md), [protocol outcomes](PROGRESS.md) and "
             "[corrected measurements](progress.json).",
             "",
             "Unprotected CON GET, two independent sockets, 16 lockstep 64-byte blocks per download. "
             "Each window schedules 1,024 downloads. Each rate is a separate experiment. "
             "No steady-state client-library, capacity, memory-equivalence or CPU winner claim. "
             "Coaptic and repeat are the identical candidate binary. Baseline is an earlier Coaptic build.",
             "",
             "Summaries are medians of complete windows. Each percentile uses nearest rank over downloads. "
             "Scheduled time starts at the intended dispatch. Slip ends at first send. Service runs from first "
             "send through final verification, including barriers and driver work. Jitter is scheduled p99 − p50. "
             "A miss reaches the next group boundary. The 200 ms group timeout begins at actual dispatch. "
             "Backlog can exceed 200 ms even where no group timed out. Prefix completions count only as useful work.",
             "",
             "CPU is raw process user plus kernel time. The clock increments in 15.625 ms steps in these runs. "
             "The floor counts complete windows with at least 20 server ticks. A high count alone does not "
             "rule out sampling bias. Raw margins include all complete pairs. Subtract each arm from the candidate in its common "
             "round. Brackets give observed minima and maxima. Positive means higher candidate cost. "
             "Cycles stay in cycles. Private bytes at end and peak working set overlap. Never add them.",
             ""]
    for c in campaigns:
        lines += ["## " + c["policy"]["id"], "",
                  f"Validation {c['suite'][:12]}, candidate {c['core'][:12]}, previous {c['previous'][:12]}. "
                  + ("Distinct MID and token." if "127" in c["policy"]["id"] else
                     "Equal MID and token. The archived manifest has incorrect percentile fields. "
                     "All percentiles here are recomputed from events."), "",
                  "| Server | Complete / 7 | Verified in full windows | Prefix | Downloads/s | Missed / timed | ≥200 ms | Slip p99 ms | "
                  "Service p99 ms | Scheduled p50 / p99 ms | Jitter ms |",
                  "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
        for k,r in c["totals"].items():
            lines.append(f"| {r['label']} | {r['complete']} | {r['counted']} | {r['prefix']} | {r['throughput']:.2f} | "
                         f"{r['missed']} / {r['counted']} | {r['beyond_200ms']} | {r['dispatch_p99_us']/1000:.3f} | "
                         f"{r['service_p99_us']/1000:.3f} | {r['p50_us']/1000:.3f} / {r['p99_us']/1000:.3f} | "
                         f"{r['jitter_us']/1000:.3f} |")
        lines += ["", "| Server | At floor | Both at floor | Raw µs/download | Raw paired Δ µs | kcycles/download | "
                  "Paired Δ cycles % | Private KiB | Peak working set KiB |",
                  "|---|---:|---:|---:|---:|---:|---:|---:|---:|"]
        for k,r in c["totals"].items():
            lines.append(f"| {r['label']} | {r['above_floor']} | {r['paired_floor']} / {r['paired']} | {r['cpu_us']:.2f} | {spread(r['cpu_delta_us'])} | "
                         f"{r['cycles']/1000:.1f} | {spread(r['cycle_delta_pct'])} | "
                         f"{r['private']/1024:.0f} | {r['peak']/1024:.0f} |")
        lines += ["", "### All rotations", "",
                  "| Round | Server | Work | Seconds | Missed | Late starts | P99 ms | CPU ticks server / driver | "
                  "Idle ticks server / driver | Wire and counters |",
                  "|---:|---|---:|---:|---:|---:|---:|---:|---:|---|"]
        for w in c["windows"]:
            line = f"| {w['round']+1} | {w['actor']} | {w['useful']} | "
            if "error" in w:
                line += (f"{w['error']}, {w['prefix_beyond_200ms']} ≥200 ms | {w['prefix_missed']} prefix | "
                         f"{w['prefix_late']} prefix | — | — | — | ")
            else:
                line += (f"{w['elapsed_ns']/1e9:.3f} | {w['missed']} | {w['late_starts']} | "
                         f"{w['p99_us']/1000:.3f} | {w['server']['ticks']} / {w['driver']['ticks']} | "
                         f"{w['server']['idle_ticks']} / {w['driver']['idle_ticks']} | ")
            lines.append(line + f"[trace]({w['trace']}) |")
        lines.append("")
    return "\n".join(lines)
