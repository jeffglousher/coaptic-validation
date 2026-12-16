"""Exploratory sampling detail for both processes in the paced GET controls."""
from html import escape
from math import ceil, floor

import pace_protocol as rules
import pace_replay as replay
import pace_stats as stats
from replay import require

METHOD = ("Each point shows the change in private commit since warm-up. Horizontal steps represent 2,048 verified replies. Elapsed time can vary. "
          "The first point follows 64 warm requests. A complete series ends after 16,384 timed replies. "
          "Every chart for a given process role uses the same vertical range. The dotted line is zero change. "
          "An interrupted series ends with its last sample. Empty space to the right means missing readings.")
MEANING = ("The server restarts for each window. The reference driver continues through 100 windows per schedule. "
           "Its trace buffers, scheduling and validation can contribute to growth. Driver readings belong to "
           "that process and cannot be attributed to a server library. The schedules ran separately.")
LIMIT = ("Private commit and working set overlap. Do not add them. The lifetime peak is the process working "
         "set high-water mark, including earlier activity. Short samples cannot establish a leak, a plateau, "
         "allocator ownership or long-term drift. Different capacities and retention rules preclude ranking.")
PROBE = ("The driver reads both processes in sequence within one snapshot interval. Interior intervals are included "
         "in the timed workload. The sum counts each interval once. It excludes idle and boundary snapshots. "
         "This is elapsed time inside the probe, including possible preemption. Measuring the effect on the workload requires a separate control.")
SERIES = ("server","driver")


def observations(obs):
    yield "idle_start","idle start",None,obs["idle_start"]
    yield "idle_end","idle end",None,obs["idle_end"]
    yield "before","after warm-up",0,obs["before"]
    for n in range(1,rules.SECONDS):
        sample=obs["samples"][n-1] if n<=len(obs["samples"]) else None
        yield f"samples/{n-1}","interior",n*rules.RATE,sample
    yield "after","end",rules.COUNT,obs.get("after")


def describe(row):
    obs=row["observation"]
    complete=obs["status"]=="complete"
    if complete:
        checked=replay.costs(obs,row["inputs"]["logical_cpus"])
        require(replay.same(checked,row["costs"]),"altered process costs")
    else:
        replay.validate_prefix(obs,row["inputs"]["logical_cpus"])
        require(row["costs"] is None and obs["status"]=="incomplete","incomplete window has final costs")
    require(row["traffic"]["useful"]==obs["useful"] and obs["primed"]==rules.WARM,"incorrect completion prefix")
    slots=list(observations(obs))
    require(len(slots)==11 and sum(s is not None for _,phase,_,s in slots if phase=="interior")==len(obs["samples"]),
            "wrong number of probe intervals")
    points = []
    for step,(name,phase,done,s) in enumerate(slots):
        point=dict(position=step,phase=phase,planned_boundary=done,observed=s is not None,
                   checked=done if s else None,start_ns=None,end_ns=None,span_ns=None,path=name)
        if s is not None:
            require(done is None or done<=obs["useful"],"sample after stopped work")
            point.update(start_ns=s["at"]-obs["offset_ns"],end_ns=s["end"]-obs["offset_ns"],span_ns=s["end"]-s["at"])
        points.append(dict(point,sample=s))
    return points


def analyze(runs):
    seen=set()
    groups=[]
    for k,(label,run) in enumerate(zip(stats.LABELS,runs,strict=True)):
        series=[]
        stats.groups(run)
        require(len(run["receipt"]["windows"])==len(run["windows"]), "missing process receipt")
        for index,row in enumerate(run["windows"]):
            o=row["observation"]
            spec=o["spec"]
            require(spec["index"]==index and o["trace"] not in seen,"wrong memory window")
            seen.add(o["trace"])
            shots=describe(dict(row,inputs=run["plan"]["inputs"]))
            probes=sum(s["span_ns"] for s in shots if s["phase"]=="interior" and s["observed"])
            full=o["status"]=="complete"
            require(all(s["start_ns"]>=0 and (not full or s["end_ns"]<=o["elapsed_ns"])
                        for s in shots if s["phase"]=="interior" and s["observed"]),
                    "probe outside timed work")
            series.append(dict(campaign=label,**spec,complete=full,useful=o["useful"],
                   elapsed_ns=o["elapsed_ns"] if full else None,probe_ns=probes,shots=shots,
                   fraction=probes/o["elapsed_ns"] if full else None,
                   pointer=f"#/paced/{k}/windows/{index}/observation",image=o["image"],
                   receipt=run["receipt"]["windows"][index]))
        require(len({w["observation"]["driver_pid"] for w in run["windows"]})==1,"ambiguous driver lifetime")
        groups.append(series)
    return groups


def role_points(row,role):
    base=row["shots"][2]["sample"][role]
    for s in row["shots"]:
        observed=s["observed"]
        v=s["sample"][role] if observed else {}
        active=observed and s["checked"] is not None
        yield dict(private_bytes=v.get("private"),working_set_bytes=v.get("rss"),lifetime_peak_bytes=v.get("peak"),
                   change_private_bytes=v["private"]-base["private"] if active else None,
                   change_working_set_bytes=v["rss"]-base["rss"] if active else None)


def export(groups):
    for series in groups:
        for row in series:
            for role in SERIES:
                for s,v in zip(row["shots"],role_points(row,role),strict=True):
                    yield dict(campaign=row["campaign"],window=row["index"],server=row["actor"],sockets=row["width"],
                        rotation=row["rotation"]+1,arm=row["arm"],endpoint=role,complete=row["complete"],
                        useful=row["useful"],phase=s["phase"],planned_boundary=s["planned_boundary"],
                        observed=s["observed"],verified_boundary=s["checked"],probe_start_ns=s["start_ns"],
                        probe_end_ns=s["end_ns"],**v,window_sha256=row["receipt"],
                        pointer=row["pointer"]+f'/{s["path"]}/{role}' if s["observed"] else "",
                        window_pointer=row["pointer"])


def overhead(groups):
    for series in groups:
        for r in series:
            observed=sum(s["observed"] and s["phase"]=="interior" for s in r["shots"])
            yield dict(campaign=r["campaign"],window=r["index"],server=r["actor"],sockets=r["width"],
                 rotation=r["rotation"]+1,arm=r["arm"],complete=r["complete"],useful=r["useful"],
                 planned=rules.SECONDS-1,observed=observed,interior_span_ns=r["probe_ns"],
                 window_ns=r["elapsed_ns"],fraction_of_window=r["fraction"],
                 window_sha256=r["receipt"],pointer=r["pointer"])


def summary(groups):
    control=list(overhead(groups))
    observed=sum(s["observed"] for series in groups for r in series for s in r["shots"])
    complete=[r["fraction_of_window"] for r in control if r["complete"]]
    return (f'{observed:,} snapshots cover both processes across {len(control)} windows. '
            f'{len(control)*11-observed} planned snapshots are missing. '
            f'For the {len(complete)} complete windows, the interior probes occupied '
            f'{min(complete):.4%} to {max(complete):.4%} of elapsed time. '
            'Incomplete windows are excluded from final changes and probe fractions.')


def bounds(groups,role):
    # Use the entire observed range and zero for the same role in both runs.
    changes=[v["change_private_bytes"] for group in groups for row in group
             for v in role_points(row,role) if v["change_private_bytes"] is not None]
    unit=1024**2
    return (min(0,floor(min(changes)/unit)),max(1,ceil(max(changes)/unit)))


def plot(values,limits):
    low,high=limits
    def y(v):
        return 55-50*(v/2**20-low)/(high-low)
    points=" ".join(f'{5+20*i},{y(v):.3f}' for i,v in enumerate(values))
    ticks="".join(f'<circle cx="{5+20*i}" cy="{y(v):.3f}" r="2.4"/>' for i,v in enumerate(values))
    return (f'<svg aria-hidden="true" focusable="false" width="170" height="60" viewBox="0 0 170 60">'
            f'<path d="M5 {y(0):.3f} H165" stroke="currentColor" stroke-dasharray="2 3" fill="none"/>'
            f'<polyline points="{points}" fill="none" stroke="currentColor" stroke-width="1.6"/>'
            f'<g fill="currentColor">{ticks}</g></svg>')


def sockets(width):
    return "1 socket" if width==1 else f"{width} sockets"


def cell(row,role,limits):
    values=list(role_points(row,role))
    samples=[v["change_private_bytes"] for v in values if v["change_private_bytes"] is not None]
    change=f'{samples[-1]/1024:+,.1f} KiB' if row["complete"] else "Incomplete"
    identity=(f'{row["campaign"]} · {sockets(row["width"])} · {row["actor"]} · {role} · '
              f'rotation {row["rotation"]+1} · arm {row["arm"]}')
    lines=[]
    for s,v in zip(row["shots"],values,strict=True):
        target=s["planned_boundary"]
        label=s["phase"] if target is None else f'{target:,} replies'
        if s["observed"]:
            text=(f'{s["start_ns"]/1e6:+,.3f} ms · {v["private_bytes"]:,} private · '
                  f'{v["working_set_bytes"]:,} working set · {v["lifetime_peak_bytes"]:,} lifetime peak')
            if target is not None:
                text += f' · {v["change_private_bytes"]:+,} private change'
        else:
            text="No observation"
        lines.append(f'<li>{label} · {text}</li>')
    # The summary names the series. All values and missing slots are plain
    # text beside the graphic, including two pre-workload snapshots.
    return ('<details class="memory-series"><summary><span class="sr">'+escape(identity)+
            f' · </span>Window {row["index"]} · {change}<br>'+plot(samples,limits)+
            f'</summary><p>{row["useful"]:,} verified · interior probes {row["probe_ns"]:,} ns for both processes. '
            'Values in bytes. Probe start times relative to the first scheduled release.</p><ol>'+
            "".join(lines)+f'</ol><p>{row["pointer"]}</p></details>')


def ranges(series,width,role):
    out=[]
    for actor in rules.PEERS:
        rows=[r for r in series if r["actor"]==actor and r["width"]==width]
        require(len(rows)==10,"missing process window")
        def summarize(key):
            vals=[list(role_points(row,role))[-1][key] for row in rows if row["complete"]]
            if not vals:
                return "Unresolved"
            return f'{min(vals)/1024:+,.1f} to {max(vals)/1024:+,.1f}'
        out.append([actor,str(sum(r["complete"] for r in rows))+" / 10",
                    summarize("change_private_bytes"),summarize("change_working_set_bytes")])
    return out


def render(groups,table):
    out=['<section id="memory"><h2>Process memory during paced GETs</h2><p>',summary(groups),'</p><p>',
         MEANING,'</p><p>',LIMIT,'</p><p>',PROBE,'</p><p>',METHOD,
         '</p><p><a href="memory.csv">All samples and missing positions</a> · '
         '<a href="probes.csv">Probe spans per window</a> · <a href="#paced">Paced GET policy</a></p>']
    for role in SERIES:
        scale=bounds(groups,role)
        name="Server" if role=="server" else "Reference driver"
        out.append(f'<h3>{name} private commit change</h3>')
        for series in groups:
            for width in (1,4):
                label=f'{name} · {series[0]["campaign"]} · {sockets(width)}'
                rows={(r["rotation"],r["arm"],r["actor"]):r for r in series if r["width"]==width}
                header="Server" if role=="server" else "Server contacted"
                out.append(table([header,"Complete","Private change · KiB","Working set change · KiB"],
                          ranges(series,width,role),label+" · end minus warm-up, ranges among complete windows only"))
                out.append('<details><summary>'+escape(label)+' · show 50 windows</summary>'
                    f'<p>Vertical scale {scale[0]} to {scale[1]} MiB. Each cell shows the change in KiB '
                    'and a private commit plot from 0 to 16,384 replies. Open it for all readings. An apparently '
                    'flat line may include changes smaller than one screen pixel.</p>')
                out.append(table(["Rotation · arm",*rules.PEERS],[
                    [f'{turn+1} · {arm}',*[cell(rows[turn,arm,peer],role,scale) for peer in rules.PEERS]]
                    for turn in range(5) for arm in ("A","B")],label+" · individual windows by server"))
                out.append("</details>")
    return "".join(out)+"</section>"


def markdown(groups):
    out=["","## Process memory during paced GETs","",summary(groups),"",MEANING,"",LIMIT,"",PROBE,"",METHOD,"",
         "[Samples](memory.csv) · [Time inside probes](probes.csv) · [Individual windows](index.html#memory)",""]
    for role in SERIES:
        for series in groups:
            for width in (1,4):
                out += [f'### {role.capitalize()} · {series[0]["campaign"]} · {sockets(width)}',"",
                    "End minus warm-up, ranges among complete windows only.","",
                    "| Server contacted | Complete | Private change (KiB) | Working set change (KiB) |",
                    "|---|---:|---:|---:|"]
                out.extend("| "+" | ".join(row)+" |" for row in ranges(series,width,role))
                out.append("")
    return out
