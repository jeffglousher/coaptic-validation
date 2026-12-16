"""Paced Windows observations. Keep on-time service separate from wire success."""
from html import escape

import pace_protocol as rules
import pace_replay as replay
import pace_stats as stats
from replay import require

RECEIPTS = ("5eeeccd8802a01dbc2a7fdd7c9f4f26c5cb9aabc03a1fbf5f6b15244a0d2a5c3", "cfccbc27f09bced9ddc339be5913e391777173a3b4fd731aa7af52bb8299d0ca")
ANALYSES = ("fdfde83ebe5cfed2ba848181184d4a24800aac01b486f4ff31a17e54b35bd525", "5e9175d936e13e0f23ed977ad322d079588492d316897b0872aedf66da3ad8f3")
OBSERVERS = (replay.ACQUIRED, "01eaf6f688dd1bdc28e268f85293c4a9223032c2")
NOTE = ("Diagnostic only. The five servers share the same request load and 13-byte reply body. "
        "Content-Format, retained state, admission limits and runtimes differ. No server is eligible "
        "for a strongest-peer or crossover claim. The reference client includes scheduling, tracing, "
        "verification and periodic counter reads.")
TIMING = ("Each window targets 16,384 replies in eight seconds. One socket sends individual requests. "
          "Four sockets send synchronized groups. A group waits for all its replies, so late groups "
          "can delay later sends. Verification at or after the next release boundary counts as late. Service starts "
          "at send. Scheduled latency also includes dispatch delay. Both end after external verification.")
RESOLUTION = ("A cell requires ten complete windows and at least 20 whole ticks in each. Check the driver "
              "and server separately. One tick is 15.625 ms. Zero ticks cannot establish zero cost. "
              "Cycles remain in their own units. Memory is sampled per process. Private bytes and working "
              "set overlap. The driver's lifetime peak spans prior windows.")
NOISE = ("Each rotation runs both arms on the same image. The repeat envelope is the largest absolute "
         "change from A to B across five rotations. A change inside this envelope or within 5% cannot "
         "establish a practical difference. For CPU also require non-overlapping one-tick intervals. "
         "Observed extrema are not confidence bounds. A missing pair leaves the envelope open. "
         "Display values are rounded. Apply thresholds to unrounded repeats.csv values.")
PHASE = ("The second experiment gradually shifts release times and returns to the original phase every "
         "1,024 groups. Both schedules target 2,048 requests/s overall. The two campaigns ran in sequence "
         "with the same server and arm order. Spacing and token prefixes differ. Host activity was uncontrolled. The observations alone "
         "cannot identify the cause of a change in CPU accounting.")


def load(folder, clean):
    runs = []
    for path, digest in zip((folder, folder/"shifted"), RECEIPTS, strict=True):
        data = replay.review(path, digest)
        require(data["plan"]["inputs"]["proof"] == clean, "unmatched clean server campaign")
        runs.append(data)
    check(runs)
    return runs


def check(runs):
    import json
    from hashlib import sha256
    seen = set()
    for index, (run, digest) in enumerate(zip(runs, RECEIPTS, strict=True)):
        def seal(obj):
            return sha256((json.dumps(obj, sort_keys=True, indent=2, allow_nan=False)+"\n").encode()).hexdigest()
        derived = json.dumps(run, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
        require(sha256(derived).hexdigest() == ANALYSES[index], "changed paced statistics or sample provenance")
        receipt, plan = run["receipt"], run["plan"]
        replay.validate_plan(plan)
        require(run["sha256"] == digest == seal(receipt) and receipt["plan"] == seal(plan)
                and plan["inputs"] == receipt["inputs"] and plan["inputs"]["observer"] == OBSERVERS[index]
                and plan["policy"] == (replay.pace_phase.POLICY if index else rules.POLICY)
                and run["edges_us"] == list(replay.EDGES), "unreviewed pace schedule")
        groups = stats.groups(run)
        for row, pin in zip(run["windows"], receipt["windows"], strict=True):
            obs = row["observation"]
            require(seal(obs) == pin and obs["trace"] not in seen, "altered window or repeated stream")
            seen.add(obs["trace"])
        require(len(groups) == 10 and len(stats.pairs(run, stats.LABELS[index])) == 50, "incomplete controls")


def number(n):
    if n is None:
        return "Unresolved"
    if n == 0:
        return "0"
    return f"{n:,.2f}" if abs(n) >= .01 else f"{n:.3g}"


def fmt_span(data):
    measured = stats.span(data)
    if not measured:
        return "Unresolved"
    center, low, high = measured
    return f"{number(center)} [{number(low)}, {number(high)}]"


def actor_label(actor):
    return actor+" "+rules.fresh_campaign.VERSIONS[actor].removeprefix(actor+" ")


def status(row):
    if not row["costs"]:
        return "PARTIAL"
    return "MISSED DEADLINE" if row["traffic"]["late"] else "UNRANKED"


def detail(row, resolved):
    t, obs = row["traffic"], row["observation"]
    spec = obs["spec"]
    lines = [f'Window {spec["index"]} · rotation {spec["rotation"]+1} · arm {spec["arm"]}',
             f'{t["useful"]:,} of {t["planned"]:,} verified · {t["late"]:,} late replies · '
             f'{t["late_groups"]:,} late complete groups · {t["primed"]} warm-up replies',
             f'Content-Format counts {t["formats"]} · {t["bytes"]:,} measured reply bytes']
    if not row["costs"]:
        lines.append(f'{obs["reason"]} · {t["planned"]-t["useful"]:,} planned but unverified · '
                     f'{stats.unsent(t):,} unsent · {t["pending"]} awaiting reply · {t["mismatches"]} mismatched. '
                     'Prefix kept outside distributions.')
        if "prefix_lag_ns" in t:
            lines.append(f'Last verified completion {number(t["prefix_lag_ns"]/1e6)} ms from its release target.')
    else:
        m = stats.measurements(row, resolved)
        lines.append(f'Readiness wait {number(m["ready"])} ms · {number(m["rate"])} replies/s')
        for key in ("dispatch", "receive", "verify", "service", "scheduled", "group"):
            series = t["stats"][key]
            times = " / ".join(number(series[name]/1000) for name in ("p50", "p95", "p99", "maximum"))
            lines.append(f'{key} p50 / p95 / p99 / max · {times} µs · n={series["n"]:,}')
        lines.append(f'Service jitter {number(m["jitter"])} µs')
        for role in replay.ROLES:
            raw = row["costs"][role]
            cpu = number(m[role+"_cpu"])+" µs/reply" if role+"_cpu" in m else "unresolved CPU"
            active = raw["active"]["ticks"]
            idle = raw["idle"]["ticks"]
            lines.append(f'{role} · {active if active is not None else "off-grid"} active ticks · '
                         f'{idle if idle is not None else "off-grid"} idle ticks · '
                         f'{cpu} · {number(m[role+"_cycles"])} cycles/reply')
            lines.append(f'{role} · private max {number(raw["private_max"]/2**20)} MiB · '
                         f'private change {number(raw["growth"]/1024)} KiB · sampled working set max '
                         f'{number(raw["rss_max"]/2**20)} MiB')
    return "\n".join(lines)


def trials(runs, entry):
    for index, run in enumerate(runs):
        label = stats.LABELS[index]
        inputs = run["plan"]["inputs"]
        proof = inputs["proof"]
        for (width, actor), rows in stats.groups(run).items():
            gates = stats.gates(rows)
            for row in rows:
                obs = row["observation"]
                spec = obs["spec"]
                i = spec["index"]
                image = actor_label(actor)+" · "+obs["image"]
                if actor == "aiocoap":
                    image += " · package "+proof["package"]
                yield entry(label, "P-GET", "server", actor, "", f"Windows UDP · {width} socket"+("s" if width > 1 else ""),
                            status(row), detail(row, gates), f"#/paced/{index}/windows/{i}",
                            sample=f'Window {i} · rotation {spec["rotation"]+1} · arm {spec["arm"]}',
                            suite=proof["suite"], collector=inputs["observer"], core=proof["core"], images={actor: image},
                            refs="RFC 7252 §§4.2, 5.2.1, 5.3.2 and 5.8.1 · suite deadlines",
                            obligation=label+" · "+TIMING+" Seed "+str(run["plan"]["policy"]["seed"]),
                            expected=run["plan"]["policy"]["expected"], oracle="External header, option and body replay. "
                            "Timeliness is assessed separately against the next release boundary. "+RESOLUTION,
                            limits=NOTE, evidence=f'{label} · {i:03}.json · {i:03}.zlib SHA-256 {obs["trace"]} · '
                            f'collector {inputs["observer"]}')


def clock_summary(rows, role):
    ticks = [r["costs"][role]["active"]["ticks"] if r["costs"] else None for r in rows]
    ready = stats.gates(rows)[role+"_active"]
    gate = "Meets floor" if ready == 10 else "Unresolved"
    return f'{gate} · {ready}/10 windows meeting the floor · {ticks.count(0)} zero · {ticks.count(None)} incomplete or off grid'


def breakdown(run):
    totals = stats.census(run["windows"])
    unopened = sum(stats.unsent(row["traffic"]) for row in run["windows"])
    return (f'{totals["complete"]} of 100 windows complete. '
            f'{totals["verified"]:,} of {totals["planned"]:,} measured replies verified, '
            f'including {totals["late"]:,} late. {unopened:,} requests were never sent. '
            f'{totals["late_groups"]:,} complete groups missed their boundary.')


def issues(run):
    for row in run["windows"]:
        if row["costs"] is None:
            spec = row["observation"]["spec"]
            yield f'{spec["actor"]} · {spec["width"]} socket(s) · '+detail(row, {})


def comparisons(run, width):
    groups = stats.groups(run)
    summary = []
    for actor in rules.PEERS:
        observations = groups[width, actor]
        info = stats.census(observations)
        gate = stats.gates(observations)
        values = [stats.measurements(row, gate) for row in observations]
        data = {"Verified / planned": f'{info["verified"]:,} / {info["planned"]:,}',
                "Late replies / late groups": f'{info["late"]:,} / {info["late_groups"]:,}',
                "Content-Format and count": ", ".join(f"{key} · {n:,}" for key, n in info["variants"].items()),
                "Server CPU gate": clock_summary(observations, "server"),
                "Driver CPU gate": clock_summary(observations, "driver")}
        data.update({meta[0]: fmt_span([item.get(k) for item in values]) for k, meta in stats.METRICS.items()})
        summary.append(data)
    return [[name, *[result[name] for result in summary]] for name in summary[0]]


def context(*items):
    return '<span class="sr">'+escape(" · ".join(items))+' · </span>'


def scope(label, width):
    return context(label, str(width)+" socket"+("s" if width > 1 else ""))


def aligned(run, width, cell):
    rows = {}
    for item in run["windows"]:
        spec = item["observation"]["spec"]
        if spec["width"] != width:
            continue
        key = spec["rotation"], spec["arm"]
        actor = spec["actor"]
        text = (cell(item, spec) if item["costs"] else
                f'Window {spec["index"]} · incomplete')
        columns = rows.setdefault(key, {})
        require(actor not in columns, "duplicate timing cell")
        columns[actor] = text
    require(len(rows) == 10, "missing timing arm")
    return [[f"Rotation {rotation+1} · {arm}", *[columns[actor] for actor in rules.PEERS]]
            for (rotation, arm), columns in sorted(rows.items())]


def histogram_labels():
    edges = replay.EDGES
    return ([f"≤ {edges[0]} µs"]+[f"> {left:,} to ≤ {right:,} µs" for left, right in zip(edges, edges[1:])]
            +[f"> {edges[-1]:,} µs"])


def histograms(run, label, width, table):
    bounds = histogram_labels()
    blocks = []
    for clock in ("service", "scheduled"):
        def cell(row, spec):
            obs = row["traffic"]
            counts = obs["bins"][clock]
            require(len(counts) == len(bounds) and sum(counts) == obs["useful"], "bad latency distribution")
            bars = "".join(f'<rect x="{j*10}" y="{100-n*100/obs["useful"]:.3f}" width="9" '
                           f'height="{n*100/obs["useful"]:.3f}" fill="currentColor"/>'
                           for j, n in enumerate(counts))
            identity = scope(label, width)+context(spec["actor"], clock,
                f'rotation {spec["rotation"]+1} arm {spec["arm"]}')
            readings = "<br>".join(f"{escape(k)} · {v:,}" for k, v in zip(bounds, counts, strict=True))
            return (f'<details><summary>{identity}Window {spec["index"]} · '
                    f'p99 {number(obs["stats"][clock]["p99"]/1000)} µs'
                    f'<svg aria-hidden="true" viewBox="0 0 110 100" width="110" height="55" '
                    f'preserveAspectRatio="none" style="display:block;border-bottom:1px solid">{bars}</svg>'
                    f'Max {number(obs["stats"][clock]["maximum"]/1000)} µs · {counts[-1]:,} above 12,800 µs'
                    '</summary>'+readings+'</details>')
        blocks.append(table(["Rotation and arm", *map(actor_label, rules.PEERS)], aligned(run, width, cell),
                            f'{label} · {width} socket(s) · {clock} times'))
    return ('<details><summary>'+scope(label, width)+'Window distributions · service and scheduled latency</summary>'
            '<p>Each chart shows a single window. Bar height runs from zero to 100% of verified replies. '
            'The horizontal categories have unequal time widths. The upper bounds in µs from left to right '
            'are '+", ".join(f"{x:,}" for x in replay.EDGES)+'. The last bar is above 12,800 µs. '
            'Small counts can fall below one pixel. Select a window to read the count in each interval.</p>'+
            "".join(blocks)+"</details>")


def repeat_table(run, label, width, table):
    paired = stats.pairs(run, label)
    records = []
    for key in stats.REPEATS:
        cells = []
        for actor in rules.PEERS:
            selected = [p for p in paired if p["actor"] == actor and p["width"] == width]
            noise = stats.bound(selected, key)
            items = []
            for pair in selected:
                delta = pair[key+"_change_pct"]
                change = (("+" if delta > 0 else "")+number(delta)+"%") if delta is not None else "unresolved"
                separate = pair.get(key+"_disjoint")
                if separate is not None:
                    change += " · intervals "+("disjoint" if separate else "overlap")
                items.append(f'Rotation {pair["rotation"]} · A{pair["A"]} → B{pair["B"]} · {change}' )
            identity = scope(label, width)+context(actor, stats.METRICS[key][0])
            cells.append("<details><summary>"+identity+(number(noise)+"%" if noise is not None else "Unresolved")+
                         "</summary>"+"<br>".join(items)+"</details>")
        records.append([stats.METRICS[key][0], *cells])
    return ('<details><summary>'+scope(label, width)+'Identical-image repeat differences</summary><p>'+NOISE+
            ' Signed change is 100 × (B − A) / A. A zero baseline has no ratio. '
            'Select an envelope for all five pairs.</p>'+
            table(["Maximum absolute change", *map(actor_label, rules.PEERS)], records,
                  f'{label} · {width} socket(s) · repeat envelope')+"</details>")


def trajectories(run, label, width, table):
    def cell(item, spec):
        obs = item["observation"]
        shots = [obs["before"], *obs["samples"], obs["after"]]
        values = [s["server"]["private"] for s in shots]
        growth = (values[-1]-values[0])/1024
        lines = [f'{i*2048:,} replies · {number((s["at"]-obs["offset_ns"])/1e6)} ms · '
                 f'{number(v/2**20)} MiB' for i, (v, s) in enumerate(zip(values, shots, strict=True))]
        identity = scope(label, width)+context(spec["actor"], "change in private memory",
                                                f'rotation {spec["rotation"]+1} arm {spec["arm"]}')
        return (f'<details><summary>{identity}Window {spec["index"]} · {growth:+,.1f} KiB</summary>'+
                "<br>".join(lines)+"</details>")
    return ('<details><summary>'+scope(label, width)+'Server private memory over each window</summary>'
            '<p>Change from the pre-window sample to the final sample. Expand a window for the nine '
            'readings in completion order, relative to the first release. Sampling is discrete. '
            'Eight seconds cannot establish long-term drift or explain allocation ownership.</p>'+
            table(["Rotation and arm", *map(actor_label, rules.PEERS)], aligned(run, width, cell),
                  f"{label} · {width} socket(s) · sampled growth")+"</details>")


def markdown(runs):
    lines = ["", "## Paced GET controls", "", NOTE, "", TIMING, "", RESOLUTION, "", PHASE, "", NOISE, "",
             "[Per-window data](paced.csv) · [Paired controls](repeats.csv) · [Timing distributions](index.html#paced)"]
    for label, run in zip(stats.LABELS, runs, strict=True):
        lines.extend(["", "### "+label, "", breakdown(run), ""])
        for reason in issues(run):
            lines.extend([reason, ""])
        for width in (1, 4):
            lines.extend(["", f"#### {width} socket"+("s" if width > 1 else ""), "",
                          "Median [minimum, maximum] across ten process windows. Counts include verified prefixes.", "",
                          "| Measure | "+" | ".join(map(actor_label, rules.PEERS))+" |", "|---|---|---|---|---|---|"])
            lines.extend("| "+" | ".join(row)+" |" for row in comparisons(run, width))
    return lines


def render(runs, table):
    html = ['<section id="paced"><h2>Paced GET controls</h2>',
            '<p>'+NOTE+'</p><p>'+TIMING+'</p><p>'+RESOLUTION+'</p>',
            '<p><a href="paced.csv">Per-window data</a> · <a href="repeats.csv">All control pairs</a>. '
            'Filter individual windows in <a href="#trials">Find a trial</a>. '
            'Every reported time includes the units in its row label.</p>',
            '<h3>Clock resolution under two release schedules</h3><p>'+PHASE+'</p>']
    by_run = [stats.groups(run) for run in runs]
    for role in replay.ROLES:
        counts = []
        for width in (1, 4):
            for i, label in enumerate(stats.LABELS):
                counts.append([f"{width} socket(s) · {label}",
                               *[clock_summary(by_run[i][width, actor], role) for actor in rules.PEERS]])
        html.append(table(["Release schedule", *map(actor_label, rules.PEERS)], counts,
                          role.capitalize()+" · active CPU clock observations by process"))
    for label, run in zip(stats.LABELS, runs, strict=True):
        html.extend(["<h3>"+label+"</h3><p>"+breakdown(run)+"</p>"])
        for reason in issues(run):
            html.append('<p><strong>Incomplete window</strong> · '+escape(reason).replace("\n", "<br>")+"</p>")
        for width in (1, 4):
            html.extend([f'<h4>{width} socket'+("s" if width > 1 else "")+'</h4>',
                         '<p>Counts retain incomplete prefixes. Other cells show the median [minimum, maximum] '
                         'across ten process windows. Missing windows leave the summary unresolved. '
                         'Ticks and cycles are separate diagnostics.</p>',
                         table(["Measure", *map(actor_label, rules.PEERS)], comparisons(run, width),
                               f'{label} · {width} socket(s) · accounting and service'),
                         histograms(run, label, width, table), repeat_table(run, label, width, table),
                         trajectories(run, label, width, table)])
    return "".join(html)+"</section>"
