"""Descriptive reporting for the private Windows retention follow-up."""
from html import escape
import json

import deadline_stages
import retention_sources
import pace_view
import retention_replay as replay
from retention_replay import p, policy, ROLES, MEMORY, digest, require

LABEL = deadline_stages.LABEL
OBSERVER = "303364f06094c73ce7c5df62e0b77a97b7477519"
RECEIPT = "43b5957c2168c2f9d930107626cbb2ba39c655caea09979a746e74df8809d2a5"
ANALYSIS = "b5a89420bd22f1305d2ea3dcb95fa7823517f9c066fa4f87ae247b6102e8db7e"
CONTEXT = ("One process per server and sampling arm on Windows IPv4 UDP loopback. "
           "Each process receives two windows on the same four sockets, separated by at least 260 s of quiet. "
           "Each window starts with 64 warm-up GETs, then 16,384 timed GETs at 2,048/s.")
LIMITS = ("This diagnostic cannot rank peers or establish a leak, a plateau or state expiry. Runtimes, "
          "capacities and retention guarantees differ. Order, tokens and host activity can change between arms. "
          "RFC 7252 §4.8.2 gives a 247 s reference exchange lifetime under default parameters. "
          "There is no corresponding process memory release deadline.")
METRICS = ("Signed changes use the first warm baseline unless a different baseline is named. "
           "An asterisk marks an absolute change greater than 1 MiB in this diagnostic. "
           "Private commit and working set overlap. Do not sum them. The Python driver spans all trials.")
CLOCKS = ("Scheduled latency starts at the planned release. Service starts at send. Both end at external "
          "verification. A reply at or beyond the next group boundary is late. CPU per reply requires at least "
          "20 whole ticks (15.625 ms each) in that window and process. Zero ticks cannot establish zero cost.")
ARMS = {True:"Interior probes",False:"Boundary probes only"}
NAMES = {"server":"Server","driver":"Python driver","private":"Private commit","rss":"Working set"}


def fingerprint(data):
    return digest(json.dumps(data,sort_keys=True,separators=(",",":"),allow_nan=False).encode())


def check(data):
    require(fingerprint(data) == ANALYSIS and data["receipt"] == RECEIPT
            and data["plan"]["inputs"]["observer"] == OBSERVER, "changed retention analysis")
    replay.check_plan(data["plan"])
    require(data["source_notes"] == retention_sources.notes(),"changed source notes")


def load(path,proof):
    data = dict(replay.review(path,RECEIPT),source_notes=retention_sources.notes())
    require(data["plan"]["inputs"]["proof"] == proof,"different server build")
    check(data)
    return data


def index(run):
    return run["observation"]["spec"]["index"]


def pointer(run):
    return f"#/retention/runs/{index(run)}"


def arm(run):
    return ARMS[run["observation"]["spec"]["sampled"]]


def change(value):
    n = value["bytes"]
    sign = "+" if n>0 else ""
    return sign+f"{n/1024:,.10f}".rstrip("0").rstrip(".")+("*" if value["material"] else "")


def arm_runs(data,sampled):
    order = {r["observation"]["spec"]["actor"]:r for r in data["runs"]
             if r["observation"]["spec"]["sampled"] is sampled}
    return [order[a] for a in p.PEERS]


def pending(run):
    return "Unverified prefix · "+", ".join(
        f'W{r["window"]} {r["state"]} ({r["unobserved"]:,} unobserved)' for r in run["open"])


def describe(run):
    if "open" in run:
        return pending(run)
    return " · ".join(f'W{i} {w["traffic"]["late"]:,} late replies, {w["traffic"]["late_groups"]:,} late groups'
                      for i,w in enumerate(run["windows"],1))


def trials(data,entry):
    plan = data["plan"]
    info = plan["inputs"]
    proof = info["proof"]
    for run in data["runs"]:
        obs = run["observation"]
        spec = obs["spec"]
        i = index(run)
        actor = spec["actor"]
        server = run["changes"]["server"] if "open" not in run else None
        image = pace_view.actor_label(actor)+" · "+obs["image"]+" · source "+data["source_notes"][actor]["revision"]
        if actor == "aiocoap":
            image += " · package "+proof["package"]
        traces = " · ".join(f'{i:02}-{n}.wire SHA-256 {t["sha256"]}' for n,t in enumerate(obs["traces"]))
        grade = "PARTIAL" if "open" in run else "DIAGNOSTIC"
        yield entry(LABEL,"P-GET","server",actor,"","Windows UDP · 4 sockets · "+arm(run),grade,
                    pending(run) if "open" in run else "32,768 timed replies verified · "+describe(run)+" · server private change at 260 s "+
                    change(server["idle"][-1]["private"])+" KiB · second warm minus first "+
                    change(server["warm"]["private"])+" KiB",pointer(run),suite=proof["suite"],core=proof["core"],
                    sample=f'Process {i:02} · pass {spec["turn"]} · {arm(run)}',images={actor:image},
                    collector=info["observer"],refs="RFC 7252 §§4.2, 4.4, 4.8.2, 5.2.1, 5.3.2 and 5.8.1",
                    obligation=CONTEXT,stimulus=f'Unprotected CON GET /test · seed {plan["seed"]} · '+arm(run),
                    expected=plan["policy"]["success"],oracle="Independent header and body replay, group clocks and "
                    "three process identity checks. "+CLOCKS,limits=LIMITS+" "+METRICS,
                    evidence=f'{i:02}.json SHA-256 {data["finish"]["runs"][i]} · '+traces)


def common(data,run):
    obs = run["observation"]
    spec = obs["spec"]
    return dict(trial=index(run),server=spec["actor"],pass_number=spec["turn"],arm=arm(run),
                seed=data["plan"]["seed"],image=obs["image"],pointer=pointer(run),
                source_revision=data["source_notes"][spec["actor"]]["revision"],
                outer_clock_difference_ns=run.get("outer_clock_difference_ns"),
                stderr_sha256=obs.get("stderr_sha256",""))


def complete_windows(data):
    for run in data["runs"]:
        obs = run["observation"]
        for i,window in enumerate(run["windows"]):
            wave = obs["waves"][i]
            traffic = window["traffic"]
            row = dict(common(data,run),window=i+1,primed=wave["primed"],planned=16384,useful=wave["useful"],
                       late=traffic["late"],groups=traffic["groups"],late_groups=traffic["late_groups"],
                       duration_ns=wave["elapsed_ns"],replies_per_second=traffic["rate"],
                       response_bytes=traffic["bytes"],wire_sha256=obs["traces"][i]["sha256"],
                       interior_probes=len(wave["samples"]),probe_span_ns=window["costs"]["driver"]["interior_probe_ns"])
            for value in ("absent","0","42"):
                row["format_"+value] = traffic["formats"].get(value,0)
            for role in ROLES:
                c = window["costs"][role]
                for m in MEMORY:
                    row[role+"_"+m+"_change_bytes"] = c["change"][m]["bytes"]
                    row[role+"_"+m+"_over_margin"] = c["change"][m]["material"]
                row[role+"_lifetime_peak_rss_bytes"] = c["lifetime_peak"]
                row[role+"_cpu_ns"] = c["cpu"]["ns"]
                row[role+"_ticks"] = c["cpu"]["ticks"]
                row[role+"_cpu_resolved"] = c["cpu"]["resolved"]
                row[role+"_cpu_ns_per_reply"] = c["cpu_per_reply"]
                row[role+"_cycles"] = c["cycles"]
                row[role+"_cycles_per_reply"] = c["cycles_per_reply"]
            for field in replay.base.CLOCKS:
                for key in ("p50","p95","p99","maximum","jitter"):
                    row[field+"_"+key+"_ns"] = traffic["stats"][field][key]
            yield row


def windows(data):
    rows = list(complete_windows(data))
    for run in data["runs"]:
        for slot in run.get("open",[]):
            rows.append(dict(common(data,run),window=slot["window"],planned=16384,
                             state=slot["state"],unobserved=slot["unobserved"]))
    for row in rows:
        row.setdefault("state","complete")
        row.setdefault("unobserved",0)
    fields = dict.fromkeys(k for row in rows for k in row)
    for row in sorted(rows,key=lambda r:(r["trial"],r["window"])):
        yield fields|row


PROBE_FIELDS = ["trial","server","pass_number","arm","seed","image","pointer","source_revision","outer_clock_difference_ns",
                "stderr_sha256","process","phase","at_ns","end_ns","idle_elapsed_ns","span_ns","kernel_ns",
                "user_ns","cycles","lifetime_peak_rss_bytes"] + [
                    k+"_"+field for k in MEMORY for field in
                    ("bytes","from_first_warm_bytes","over_margin","from_first_end_bytes")]


def probes(data):
    for run in data["runs"]:
        obs = run["observation"]
        if "open" in run:
            continue
        origin = obs["waves"][0]["after"]["end"]
        for phase,shot in replay.samples(obs):
            for role in ROLES:
                counter = shot[role]
                baseline = obs["waves"][0]["before"][role]
                elapsed = shot["at"]-origin if phase.startswith("idle ") else None
                row = dict(common(data,run),process=role,phase=phase,at_ns=shot["at"],end_ns=shot["end"],
                           idle_elapsed_ns=elapsed,span_ns=shot["end"]-shot["at"],kernel_ns=counter["kernel"],
                           user_ns=counter["user"],cycles=counter["cycles"],lifetime_peak_rss_bytes=counter["peak"])
                for k,v in replay.delta(baseline,counter).items():
                    row[k+"_bytes"] = counter[k]
                    row[k+"_from_first_warm_bytes"] = v["bytes"]
                    row[k+"_over_margin"] = v["material"]
                    row[k+"_from_first_end_bytes"] = counter[k]-obs["waves"][0]["after"][role][k]
                yield row


def contrasts(run,role,metric):
    if "open" in run:
        for name in ("End 1 vs warm 1","Idle 260 s vs warm 1","Warm 2 vs warm 1","End 2 vs warm 2","End 2 vs end 1"):
            yield name,None
        return
    changes = run["changes"][role]
    a,b = run["windows"]
    yield "End 1 vs warm 1",a["costs"][role]["change"][metric]
    yield "Idle 260 s vs warm 1",changes["idle"][-1][metric]
    yield "Warm 2 vs warm 1",changes["warm"][metric]
    yield "End 2 vs warm 2",b["costs"][role]["change"][metric]
    yield "End 2 vs end 1",changes["final"][metric]


def matrix(runs,role,metric):
    yield ["Trial number",*[f"{index(r):02}" for r in runs]]
    for values in zip(*(contrasts(run,role,metric) for run in runs),strict=True):
        yield [values[0][0],*[change(c) if c is not None else "Open" for _,c in values]]


def source_rows(data):
    for actor in p.PEERS:
        info = data["source_notes"][actor]
        refs = " · ".join(f'{f["path"]} lines {f["lines"]}' for f in info["files"])
        yield [actor,info["claim"],info["limits"],refs+" · "+info["revision"]]


def markdown(data):
    yield from ["","## "+LABEL,"",CONTEXT,"",LIMITS,"",METRICS,"",CLOCKS,"",
                "See retention.csv for each timed window and retention-probes.csv for both process timelines.",
                "For trial n, inspect matrix.json at #/retention/runs/n.",""]
    yield from ["### Source review","","| Server | Declaration or code path | Limits | Source |","|---|---|---|---|"]
    for row in source_rows(data):
        yield "| "+" | ".join(row)+" |"
    yield ""
    for sampled,name in ARMS.items():
        runs = arm_runs(data,sampled)
        yield from ["### "+name,"","| Change in KiB | "+" | ".join(p.PEERS)+" |","|---|"+"---:|"*5]
        for role in ROLES:
            for metric in MEMORY:
                for i,row in enumerate(matrix(runs,role,metric)):
                    if i == 0 and (role,metric) != ("server","private"):
                        continue
                    title = row[0] if i == 0 else f"{NAMES[role]} · {NAMES[metric]} · {row[0]}"
                    yield "| "+" | ".join([title,*[x.replace("*",r"\*") for x in row[1:]]])+" |"
        yield ""
        for actor,run in zip(p.PEERS,runs,strict=True):
            yield "- "+actor+" · "+describe(run)
        yield ""


def series(run,role,metric,limit):
    if "open" in run:
        return escape(pending(run))
    obs = run["observation"]
    base = obs["waves"][0]["after"]["end"]
    active = run["windows"][0]["costs"][role]["change"][metric]
    records = [(0,active)]+[(shot["at"]-base,value[metric]) for shot,value in
                            zip(obs["idle"],run["changes"][role]["idle"],strict=True)]
    points,details = [],[]
    for t,v in records:
        x = 5+166*t/262e9
        y = 32-27*v["bytes"]/limit
        points.append((f"{x:.3f}",f"{y:.3f}"))
        details.append(f'<li>{t/1e9:.6f} s · {change(v)} KiB</li>')
    line = " ".join(x+","+y for x,y in points)
    dots = "".join(f'<circle cx="{x}" cy="{y}" r="2" fill="currentColor"/>' for x,y in points)
    svg = ('<svg aria-hidden="true" focusable="false" width="176" height="64" viewBox="0 0 176 64">'
           '<path d="M5 32H171" stroke="currentColor" stroke-dasharray="3 4"/>'
           f'<polyline points="{line}" fill="none" stroke="currentColor" stroke-width="1.5"/>{dots}</svg>')
    first = obs["waves"][0]["before"][role][metric]
    desc = f'{obs["spec"]["actor"]} · {arm(run)} · {NAMES[role]} · {NAMES[metric]}'
    return ('<details class="quiet-curve"><summary><span class="sr">'+escape(desc)+'</span>'
            f'Trial {index(run):02} · {change(records[-1][1])} KiB at last probe<br>'+svg+
            f'</summary><p>First warm value {first:,} bytes. Change over idle time</p><ol>'+
            "".join(details)+f'</ol><p>{pointer(run)}/observation</p></details>')


def timing(run,number):
    if "open" in run:
        return escape(pending(run))
    obs = run["observation"]
    w = run["windows"][number]
    t = w["traffic"]
    lines = [f'{t["rate"]:,.2f} replies/s · {t["late_groups"]:,} late groups of 4,096']
    s = t["stages"]
    lines.append(f'First late timestamp · {s["dispatch"]:,} at dispatch, {s["receive"]:,} by receive, '
                 f'{s["verify"]:,} by verification · longest run {s["longest"]:,} late groups')
    for metric in ("scheduled","service"):
        stats = t["stats"][metric]
        values = " / ".join(f'{stats[k]/1000:,.2f}' for k in ("p50","p95","p99","maximum","jitter"))
        lines.append(f'{metric.capitalize()} µs · {values}')
    for role in ROLES:
        c = w["costs"][role]
        value = c["cpu_per_reply"]
        resolved = "Unresolved" if value is None else f'{value/1000:,.2f} µs'
        ticks = c["cpu"]["ticks"]
        label = "Off tick grid" if ticks is None else str(ticks)+" ticks"
        lines.append(f'{NAMES[role]} · {label} · CPU {resolved} per reply · {c["cycles_per_reply"]:,.1f} cycles per reply')
    lines.append(f'Interior probe spans · {w["costs"]["driver"]["interior_probe_ns"]/1e6:,.4f} ms total')
    if "stderr_sha256" in obs:
        lines.append("Server emitted a diagnostic. Review the retained digest in the trial record.")
    lines.append(f'Outer UTC span minus monotonic trial span · {run["outer_clock_difference_ns"]:,} ns')
    path = pointer(run)+f"/windows/{number}"
    identity = f'{obs["spec"]["actor"]} · {arm(run)} · Window {number+1}'
    return ('<details class="retention-time"><summary><span class="sr">'+escape(identity)+'</span>'+
            f'Trial {index(run):02} · Late replies {t["late"]:,}</summary><ul>'+
            "".join(f"<li>{line}</li>" for line in lines)+f"</ul><p>{path}</p></details>")


def render(data,table):
    out = ['<section id="retention"><h2>'+LABEL+'</h2>',f"<p>{CONTEXT}</p><p>{LIMITS}</p>",
           '<p><a href="retention.csv">Timed windows</a> · '
           '<a href="retention-probes.csv">Process samples</a> · '
           '<a href="#trials">Find a trial by campaign and number</a></p>',
           f"<p>{METRICS}</p><p>{CLOCKS}</p>",
           "<p>Each complete window has 16,384 verified timed replies. Expand a late count for throughput, CPU and "
           "scheduled and service times in µs, in order of p50, p95, p99, maximum and jitter (p99 minus p50). "
           "Both arms sample the boundaries and the quiet interval. Interior probes add seven samples per active window. "
           "Probe spans cover both processes and do not measure total instrumentation cost.</p>"]
    out.append('<details><summary>Source review for the five runtimes</summary>'
               '<p>Code paths and profile declarations give context. We did not measure cache occupancy, '
               'entry removal or allocator behavior. A source ID is a commit or, for coap-rs, the crate SHA-256.</p>'+
               table(["Server","Declaration or code path","Limits","Source"],
                     [[escape(c) for c in line] for line in source_rows(data)],"Source review · separate from observations")+
               '</details>')
    for sampled,name in ARMS.items():
        runs = arm_runs(data,sampled)
        out += ["<h3>"+name+"</h3>",table(["Timed replies",*p.PEERS],[
                [f"Window {n+1}",*[timing(r,n) for r in runs]] for n in (0,1)],name+" · timeliness")]
    for role in ROLES:
        for metric in MEMORY:
            title = NAMES[role]+" · "+NAMES[metric]
            limit = max([policy.BYTES]+[abs(shot[role][metric]-r["observation"]["waves"][0]["before"][role][metric])
                        for r in data["runs"] if "open" not in r for shot in [r["observation"]["waves"][0]["after"],*r["observation"]["idle"]]])
            out += ["<h3>"+title+"</h3>",
                    f'<p>Both arms share axes from 0 to 262 s and −{limit/1024:,.2f} to +{limit/1024:,.2f} KiB. '
                    'The dashed line marks zero change. The first point is the end of window 1. '
                    'Expand a trace for actual sample times. Closely spaced points can overlap.</p>']
            for sampled,name in ARMS.items():
                runs = arm_runs(data,sampled)
                rows = list(matrix(runs,role,metric))[1:]
                rows.append(["Quiet interval",*[series(r,role,metric,limit) for r in runs]])
                out.append(table(["Change in KiB",*p.PEERS],rows,title+" · "+name))
    return "".join(out)+"</section>"
