"""Join source-specific five-server measurements to their server obligations."""
import comparisons
import five
from replay import require


def label(actor,versions,core,previous=None):
    if actor in ("baseline","coaptic","repeat"):
        return actor+" "+(previous if actor=="baseline" else core)[:7]
    return actor+" "+versions[actor].removeprefix(actor+" ")


def cpu_readings(values):
    result={}
    for key in ("server_cpu","driver_cpu"):
        ticks=values["ticks"][key]
        require(len(ticks)==5 and all(type(t) is int and t>=0 for t in ticks),"invalid CPU sample")
        count=sum(t>=comparisons.MIN_TICKS for t in ticks)
        result[key]=dict(count=count,windows=len(ticks),resolved=count==len(ticks))
    return result


def summarize(base, doc):
    inputs = base["five_server"]["inputs"]
    profiles = comparisons.profile_groups(base)
    require(tuple(doc["versions"]) == five.PEERS, "changed server column order")
    rows = []
    for profile in profiles:
        for actor, values, windows in zip(five.PEERS, profile["cells"], profile["windows"], strict=True):
            require(len(windows)==5 and values["n"][0] > 0, "missing server control")
            rows.append(dict(actor=actor, profile=profile["key"], name=profile["name"],
                             case=profile["case"], sockets=profile["width"], groups_hz=profile["rate"],
                             limits=profile["note"], values=values, windows=windows))
    ids = [w["index"] for r in rows for w in r["windows"]]
    require(sorted(ids)==list(range(200)), "missing or reused five-server window")
    scheduled={(r["actor"],r["case"]) for r in doc["rows"] if r["role"]=="server" and r["scheduled"]}
    matched={(r["actor"],r["case"]) for r in rows}
    require(len(matched)==30 and matched<=scheduled, "invalid benchmark to protocol mapping")
    return dict(suite=inputs["suite"], core=inputs["core"], versions=inputs["versions"],
                policy=base["five_server"]["policy"], source="../results.json#/five_server",
                minimum_ticks=comparisons.MIN_TICKS, metrics=comparisons.METRICS,
                cases=sorted({case for _,case in matched}), cells=len(matched), rows=rows)


def markdown(data):
    lines = ["# Five-server controls by workload", "",
             "Windows IPv4 UDP loopback, unprotected. Validation "+data["suite"]+
             " and Coaptic "+data["core"]+". [Source record](../results.json) at /five_server. "
             "The 200 indexed windows in [progress.json](progress.json) under /servers/rows "
             "are replayed from that record. The controls overlap "+str(data["cells"])+
             " server obligations. They cannot upgrade protocol grades.", "",
             data["policy"]["procedure"], "", data["policy"]["limits"], "",
             "Each line totals verified completions and late finishes across five rotations. "
             "Other columns show medians of the five window estimates. Brackets span min to max. "
             "The last column counts windows with at least "+str(data["minimum_ticks"])+
             " CPU ticks for the server and driver respectively. All five windows must reach the floor. Numbers below the floor are raw diagnostics only. "
             "The driver is the Python reference. Private memory and working set overlap.", ""]
    for row in data["rows"]:
        if row["actor"] == five.PEERS[0]:
            lines += ["## "+row["case"]+" / "+row["name"], "",
                      f"{row['sockets']} socket(s), {row['groups_hz']} groups/s. "+row["limits"], "",
                      "| Server | Verified | Late | /s | Scheduled p99 ms | Service p99 ms | Jitter ms | Server CPU us/work | Driver CPU us/work | Private MiB | CPU floor / 5 |",
                      "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
        v = row["values"]
        def interval(key, scale=1):
            center, lo, hi = (t/scale for t in v[key])
            return f"{center:.3f} [{lo:.3f}, {hi:.3f}]"
        actor=label(row["actor"],data["versions"],data["core"])
        readings=cpu_readings(v)
        counts = [readings[k]["count"] for k in ("server_cpu","driver_cpu")]
        def cpu(key):
            details = readings[key]
            if details["resolved"]:
                return interval(key)
            return f"Unresolved ({details['count']}/{details['windows']}) / raw {interval(key)}"
        lines.append(f"| {actor} | {v['n'][0]} | {v['misses'][0]} | {v['hz'][0]:.1f} | "
                     f"{interval('scheduled',1000)} | {v['p99'][0]/1000:.3f} | {v['jitter'][0]/1000:.3f} | "
                     f"{cpu('server_cpu')} | {cpu('driver_cpu')} | {v['private'][0]:.2f} | "
                     f"{counts[0]} and {counts[1]} |")
        if row["actor"]==five.PEERS[-1]:
            lines.append("")
    return "\n".join(lines)
