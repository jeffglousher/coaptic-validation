"""Attach both long-lived client cohorts to the scheduled R-SOAK roles."""
from check_clients import CORE, PEERS, verify
from replay import require


def add(cells, cell, docs):
    previous = None
    for i in (1,2):
        name = f"clients-{i}"
        record = docs[name]
        plan = record["trial"]["plan"]
        grades = verify(record)
        if previous:
            for field in ("core","binaries","logs","versions","sources","package_sha256","os",
                          "cpu","logical_processors","target","python","psutil"):
                require(previous["source"][field] == plan["source"][field], "different cohorts")
            require(previous["commitment"] != plan["commitment"] and
                    previous["origin"] < plan["origin"] < previous["origin"]+1800_000_000_000,
                    "unrelated trial or reused challenge")
        previous = plan
        for actor in PEERS:
            row = grades[actor]
            prefix = f"{name}.json#/trial/clients/{actor}"
            resource = (row["invalid_resource_sample"]+". Python CPU and memory excluded."
                        if "invalid_resource_sample" in row else
                        f"Peak sampled private increase {row['peak_private_growth']:,} B.")
            faults = ", ".join(f"{v} {k.replace('_',' ')}" for k,v in row["faults"].items() if v)
            reason = (f"{row['verified']} GETs verified, {row['retries']} drops retried, "
                      f"{row['recovered']} recovery reads. {resource} "
                      f"Steady p95 change {row['drift_ns']/1e6:+.3f} ms. "
                      + ("Limits missed, "+faults+"." if faults else "No observed limit misses."))
            cells[cell("R-SOAK","client",actor)].append(dict(
                status=row["status"], suite=record["suite"], coaptic_core=CORE if actor=="coaptic" else None,
                profile=f"R-CLIENT-1800 / run {i}", metrics=row, loss_injected="yes",
                reason=reason, evidence=prefix, observations=prefix+"/epochs",
                oracle="check_clients.verify"))


def markdown(doc):
    lines = ["## Client endurance across two overlapping runs", "",
             "Each row is 30 minutes with one native UDP client, 60 single-request losses and "
             "120 subsequent recovery reads. A retry must start at least 1.9 s after the dropped "
             "request and complete within 6 s of dispatch. Other reads have a 100 ms limit. "
             "Absolute p95 drift must be at most 5 ms and sampled private growth at most 8 MiB. "
             "Only the second run checks the socket owner every epoch. Run 1 measured the Python "
             "launcher, so its process counters are excluded. Timings include IPC and the test driver. "
             "The runs overlapped on this shared host. No CPU, memory or latency ranking. "
             "See [limits and reproduction](../../../CLIENT-SOAK.md).", "",
             "| Client | Run | Result | Verified | Late retries | Max retry s | Max ordinary ms | "
             "First → last steady p95 ms | Peak private growth KiB |",
             "|---|---|---|---:|---:|---:|---:|---:|---:|"]
    for r in doc["rows"]:
        if r["case"] != "R-SOAK" or r["role"] != "client":
            continue
        for t in r["trials"]:
            if "metrics" not in t:
                continue
            v = t["metrics"]
            start = v["first_p95_ns"]/1e6
            end = v["last_p95_ns"]/1e6
            growth = f"{v['peak_private_growth']/1024:,.1f}" if "peak_private_growth" in v else "Excluded"
            file = t["evidence"].split("#")[0]
            lines.append(f"| {r['actor']} | [{t['profile'][-1]}]({file}) | {t['status']} | "
                         f"{v['verified']} | {v['faults']['retry_late']} | {v['retry_max_ns']/1e9:.4f} | "
                         f"{v['ordinary_max_ns']/1e6:.3f} | {start:.3f} → {end:.3f} | {growth} |")
    return lines + [""]
