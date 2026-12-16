"""Inspect the frozen paced controls without changing endpoints, populations or eligibility."""
from collections import Counter
from html import escape

import pace_protocol as rules
import pace_replay as replay
import pace_stats as stats
from replay import require

CLOCKS = ("active","idle")
METRICS = {"service":"Service p99 · µs","scheduled":"Scheduled p99 · µs",
           "dispatch":"Dispatch delay p99 · µs","verify":"Verification p99 · µs",
           "server_cpu":"Server CPU · µs/reply","driver_cpu":"Driver CPU · µs/reply",
           "server_private":"Server private peak sampled · MiB",
           "driver_private":"Driver private peak sampled · MiB"}
RULE = ("Each pair uses the same server image, release schedule, socket count and rotation. "
        "A and B are separate server processes. The reference driver persists within the campaign. "
        "B can run first. Percent change uses A as the denominator. A missing window or zero "
        "baseline gives no ratio. The charts count changes strictly above 5% in either direction. "
        "For CPU the intervals widened by one tick on either side must also be disjoint.")
LIMITS = ("These are repeat differences on the same binary. They measure observed variation only. "
          "One pair outside the practical margin does not establish a regression. A product comparison "
          "must also clear the full repeat envelope and match service guarantees. No ranking is eligible.")
WINDOW = ("One process tick is 15.625 ms. A phase needs at least 20 whole ticks in every one of "
          "ten windows to report a CPU cost. In clocks.csv, state describes one window. "
          "The series_cpu_resolved field applies to all ten for a given schedule, socket count, "
          "server, process role and phase. An observed zero cannot establish zero cost. Cycles "
          "are a separate counter. The driver includes scheduling, tracing and verification. "
          "Idle snapshots precede warm-up and remain available when the active interval stops early. "
          "Idle driver counts include sampling work.")


def clocks(row, role, phase):
    obs = row["observation"]
    if phase == "active" and not row["costs"]:
        return dict(state="incomplete",ticks=None,ns=None,cycles=None)
    a,b = (("idle_start","idle_end") if phase=="idle" else ("before","after"))
    x,y = obs[a][role],obs[b][role]
    cost = replay.cpu(x,y)
    cycles = y["cycles"]-x["cycles"]
    require(cycles >= 0 and x["user"] <= y["user"] and x["kernel"] <= y["kernel"],
            "regressing process counts")
    if row["costs"]:
        require(cost == row["costs"][role][phase] and
                (phase != "active" or cycles == row["costs"][role]["cycles"]), "different replayed counters")
    t = cost["ticks"]
    state = ("off grid" if t is None else "zero" if not t else "below floor"
             if not cost["resolved"] else "meets floor")
    return dict(state=state,ticks=t,ns=cost["ns"],cycles=cycles)


def value(row, name, resolved):
    if not row["costs"]:
        return None
    if name.endswith("_cpu"):
        role = name.split("_")[0]
        return row["costs"][role]["active"]["ns"] if resolved[role] else None
    if name.endswith("_private"):
        return row["costs"][name.split("_")[0]]["private_max"]
    return row["traffic"]["stats"][name]["p99"]


def sensitivity(x,y):
    """Extrema of 100(B/A - 1) over the existing one-tick CPU intervals."""
    tick=rules.TICK_NS
    require(all(type(z) is int and z%tick==0 and z>=rules.MIN_TICKS*tick for z in (x,y)),
            "unresolved tick inputs")
    # The complete A and B windows have identical completion counts. Compute
    # both signs using integers before rounding any displayed percentage.
    low,high=y-x-2*tick,y-x+2*tick
    beyond=100*low>5*(x+tick) or 100*high< -5*(x-tick)
    return dict(tick_low_pct=100*low/(x+tick),tick_high_pct=100*high/(x-tick),
                entire_tick_range_beyond_five=beyond)


def contrast(a,b,name,resolved):
    x,y = (value(row,name,resolved) for row in (a,b))
    scale = (rules.COUNT*1000 if name.endswith("_cpu") else 2**20 if name.endswith("_private") else 1000)
    difference = separate = above = None
    if not a["costs"] or not b["costs"]:
        status = "incomplete"
    elif x is None or y is None:
        status = "clock unresolved"
    elif not x:
        status = "zero baseline"
    else:
        difference = 100*(y-x)/x
        above = 100*abs(y-x) > 5*x
        if name.endswith("_cpu"):
            separate = abs(y-x) > 2*rules.TICK_NS
        status = ("within margin" if not above else "tick intervals touch or overlap"
                  if separate is False else "higher" if y > x else "lower")
    band=dict(tick_low_pct=None,tick_high_pct=None,entire_tick_range_beyond_five=None)
    if name.endswith("_cpu") and difference is not None:
        band=sensitivity(x,y)
    return dict(metric=name,quantity=METRICS[name],**band,A_value=x/scale if x is not None else None,
                B_value=y/scale if y is not None else None,change_pct=difference,above_five_pct=above,
                disjoint_tick_intervals=separate,classification=status)


def analyze(runs):
    windows, paired = [], []
    for k,(label,run) in enumerate(zip(stats.LABELS,runs,strict=True)):
        for (width,actor),rows in stats.groups(run).items():
            series = dict(campaign=label,sockets=width,actor=actor)
            items = {(r["observation"]["spec"]["rotation"],r["observation"]["spec"]["arm"]):r for r in rows}
            require(len(items) == 10 and len(rows) == 10 and
                    len({r["observation"]["image"] for r in rows}) == 1,"unmatched control roster")
            require(all(not r["costs"] or r["traffic"]["useful"] == rules.COUNT for r in rows),
                    "changed useful completion denominator")
            resolved = {}
            for role in replay.ROLES:
                for phase in CLOCKS:
                    shots = [clocks(r,role,phase) for r in rows]
                    gate = all(v["state"] == "meets floor" for v in shots)
                    if phase == "active":
                        resolved[role] = gate
                    for row,point in zip(rows,shots,strict=True):
                        obs = row["observation"]
                        spec = obs["spec"]
                        i = spec["index"]
                        windows.append(dict(**series,role=role,phase=phase,index=i,rotation=spec["rotation"]+1,
                                            arm=spec["arm"],**point,series_cpu_resolved=gate,
                                            server_image=obs["image"],trace=obs["trace"],
                                            pointer=f"#/paced/{k}/windows/{i}"))
            for turn in range(5):
                a,b = items[turn,"A"],items[turn,"B"]
                oa,ob = a["observation"],b["observation"]
                ai,bi = oa["spec"]["index"],ob["spec"]["index"]
                pair = dict(**series,rotation=turn+1,A=ai,B=bi,first="A" if ai < bi else "B",
                            A_late=a["traffic"]["late"],B_late=b["traffic"]["late"],
                            A_useful=a["traffic"]["useful"],B_useful=b["traffic"]["useful"],
                            A_pointer=f"#/paced/{k}/windows/{ai}",B_pointer=f"#/paced/{k}/windows/{bi}",
                            server_image=oa["image"])
                for name in METRICS:
                    paired.append(dict(**pair,**contrast(a,b,name,resolved)))
    require(len(windows) == 800 and len(paired) == 100*len(METRICS), "missing paced controls")
    return windows,paired


def cohort(records, label, width, **filters):
    return [r for r in records if r["campaign"] == label and r["sockets"] == width and
            all(r[k] == v for k,v in filters.items())]


def exposure(rows):
    counts = Counter(r["classification"] for r in rows)
    above = counts["higher"]+counts["lower"]
    usable = above+counts["within margin"]+counts["tick intervals touch or overlap"]
    return above,usable


def clock_lines(groups):
    for label in stats.LABELS:
        for width in (1,4):
            for role in replay.ROLES:
                rows = cohort(groups,label,width,role=role,phase="active")
                counts = Counter(r["state"] for r in rows)
                zero_cycles = sum(r["cycles"] > 0 for r in rows if r["state"] == "zero")
                yield [label,str(width),role,str(len(rows)),str(counts["meets floor"]),str(counts["zero"]),
                       str(zero_cycles),str(counts["below floor"]),str(counts["off grid"]),str(counts["incomplete"])]


def idle_note(groups):
    phrases = []
    for role in replay.ROLES:
        rows = [r for r in groups if r["role"] == role and r["phase"] == "idle"]
        zero = [r for r in rows if r["state"] == "zero"]
        phrases.append(f'{role.capitalize()} · {len(zero)}/{len(rows)} idle intervals recorded zero CPU '
                       f'ticks, including {sum(r["cycles"] > 0 for r in zero)} with positive cycle counts.')
    return " ".join(phrases)


def signals(paired):
    for label in stats.LABELS:
        for width in (1,4):
            fields = [label,str(width)]
            for key in METRICS:
                selected = cohort(paired,label,width,metric=key)
                above,usable = exposure(selected)
                fields.append(f"{above}/{usable}" if usable else "Unresolved")
            yield fields


HEADER = ["Schedule","Sockets","Process","Windows","≥20 ticks","Zero ticks","Of zero, positive cycles",
          "1–19 ticks","Off grid","Incomplete"]
TOTAL = ("Every metric starts with 25 pairs per row, five per server. Counts show changes outside "
         "the margin divided by pairs with a defined ratio. The CPU numerator also requires disjoint "
         "tick intervals. No pairs contribute to an unresolved cell. Each metric reuses the same runs.")


BAND_HEADER=["Schedule","Sockets","Process","Scheduled pairs","Incomplete","Clock unresolved",
             "Defined","Original screen","Entire range beyond 5%","Screen only"]
BAND_SCOPE=("CPU sensitivity check on identical binaries. The original screen requires a change over 5% and "
            "disjoint one-tick intervals. Move each active process delta one tick in either direction. "
            "Divide the low B value by the high A value for the lowest ratio, and the high B value by the "
            "low A value for the highest. Subtract one and express as a percentage. For defined ratios, both windows have "
            "16,384 useful replies. Screen only counts pairs that pass the original screen but can reach "
            "or cross the 5% boundary under that adjustment. Use unrounded values. "
            "These retrospective bounds describe clock sensitivity only. They give no confidence level, "
            "change no grades and cannot establish which implementation is faster.")


def band_lines(paired):
    for label in stats.LABELS:
        for width in (1,4):
            for role in replay.ROLES:
                group=cohort(paired,label,width,metric=role+"_cpu")
                original,defined=exposure(group)
                beyond=sum(r["entire_tick_range_beyond_five"] is True for r in group)
                incomplete=sum(r["classification"]=="incomplete" for r in group)
                unresolved=sum(r["classification"]=="clock unresolved" for r in group)
                require(len(group)==25==len({(r["actor"],r["rotation"]) for r in group}) and
                        defined+incomplete+unresolved==25 and
                        all((r["entire_tick_range_beyond_five"] is None)==(r["change_pct"] is None)
                            and (not r["entire_tick_range_beyond_five"] or r["classification"] in ("higher","lower"))
                            for r in group),"inconsistent control counts")
                yield [label,str(width),role,"25",str(incomplete),str(unresolved),str(defined),
                       *(str(n) if defined else "Unresolved" for n in (original,beyond,original-beyond))]


def band_note(r):
    if r["entire_tick_range_beyond_five"] is None:
        return ""
    status=("entire range beyond 5%" if r["entire_tick_range_beyond_five"] else
            "screen only" if r["classification"] in ("higher","lower") else "does not clear the original screen")
    return (f'Clock sensitivity {r["tick_low_pct"]:+.5g}% to {r["tick_high_pct"]:+.5g}% · {status}. ')


def markdown(data):
    clocks_observed,paired = data
    out = ["","### Clock limits and identical-binary variation","",WINDOW,"",idle_note(clocks_observed),"",
           "[Clock readings](clocks.csv) · [All paired contrasts](contrasts.csv) · [Rotation chart](index.html#controls)",""]
    for names,rows,caption in ((HEADER,clock_lines(clocks_observed),"Active measurements across five servers"),
            (["Schedule","Sockets",*METRICS.values()],signals(paired),RULE+" "+TOTAL+" "+LIMITS),
            (BAND_HEADER,band_lines(paired),BAND_SCOPE)):
        out += [caption,"","| "+" | ".join(names)+" |","|"+"---|"*len(names)]
        out.extend("| "+" | ".join(r)+" |" for r in rows)
        out.append("")
    return out


STYLE = """
#controls .tiles{display:inline-grid;grid-template-columns:repeat(5,1.5em);gap:2px;vertical-align:middle}
#controls .tiles b{display:inline-grid;place-items:center;background:#e1e9ed;color:#173743;border:1px solid currentColor}
#controls .tiles .pos{background:#835100;color:white}
#controls .tiles .neg{background:#005969;color:white}
#controls .tiles .missing{background:white;border-style:dashed;color:#465c69}
#controls .tiles .overlap{background:#f7e2ab;color:#43340e}
#controls summary small{display:block;margin-top:.25rem;color:#314c59}
@media(forced-colors:active){#controls .tiles b{color:CanvasText;background:Canvas}}
"""
MARKS = {"higher":("+","pos"),"lower":("−","neg"),"within margin":("=",""),
         "tick intervals touch or overlap":("≈","overlap"),"clock unresolved":("?","missing"),
         "incomplete":("×","missing"),"zero baseline":("0","missing")}


def point(r):
    def fmt(x):
        return "unavailable" if x is None else f"{x:,.5g}"
    direction = r["classification"]
    delta = r["change_pct"]
    change = f"{delta:+.5g}%" if delta is not None else "unresolved"
    return (f'Rotation {r["rotation"]} · {r["first"]} first · A{r["A"]} {fmt(r["A_value"])} · '
            f'B{r["B"]} {fmt(r["B_value"])} · {change} · {direction}. '
            f'{band_note(r)}Late / verified replies · A {r["A_late"]:,}/{r["A_useful"]:,} and B {r["B_late"]:,}/{r["B_useful"]:,}. '
            f'matrix.json pointers · {r["A_pointer"]} · {r["B_pointer"]}')


def strip(rows):
    require([r["rotation"] for r in rows] == [1,2,3,4,5],"misordered repeat grid")
    first = rows[0]
    context = " · ".join((first["campaign"],str(first["sockets"])+" socket(s)",first["actor"],first["quantity"]))
    marks = "".join(f'<b class="{css}">{symbol}</b>' for symbol,css in
                    (MARKS[r["classification"]] for r in rows))
    above,usable = exposure(rows)
    text = f"{above}/{usable} outside margin" if usable else "Unresolved"
    return (f'<details><summary><span class="sr">{escape(context)} · </span>'
            f'<span class="tiles" aria-hidden="true">{marks}</span><small>{text}</small></summary>'
            +escape(first["quantity"])+"\n"+"\n".join(escape(point(r)) for r in rows)
            +"\nServer image "+escape(first["server_image"])+"</details>")


def render(data,table):
    samples,paired = data
    html = ['<section id="controls"><h2>What changed on the same binary?</h2><p>',escape(RULE),
            '</p><p>',escape(LIMITS),'</p><p><a href="contrasts.csv">All paired contrasts</a> · '
            '<a href="clocks.csv">Clock readings</a> · <a href="#paced">Workload and full distributions</a></p>',
            '<h3>Active CPU clock coverage</h3><p>',escape(WINDOW),'</p><p>',escape(idle_note(samples)),'</p>',
            table(HEADER,list(clock_lines(samples)),"Active windows by process · the positive-cycle column counts only zero-tick windows"),
            '<h3>Changes outside the practical margin</h3><p>',escape(TOTAL),'</p>',
            table(["Schedule","Sockets",*METRICS.values()],list(signals(paired)),
                  "Same-image pairs · outside margin / defined ratios, by metric"),
            '<h3>How sensitive are the CPU changes to clock resolution?</h3><p>',escape(BAND_SCOPE),'</p>',
            table(BAND_HEADER,list(band_lines(paired)),"Identical-image CPU controls · pair counts by process"),
            '<p>Open any CPU pair strip below to see the unadjusted result and the percentage range '
            'for each defined pair. The strip symbols retain the original screen.</p>',
            '<p>Read each strip left to right from rotation 1 to 5. Each tile represents one pair. '
            '<b>+</b> and <b>−</b> mark B higher and lower than A outside the margin. '
            '<b>=</b> means within 5%. <b>≈</b> means beyond 5% with overlapping or touching CPU intervals. '
            '<b>?</b> means the clock failed the ten-window rule. <b>×</b> means incomplete. '
            '<b>0</b> marks a zero baseline. Open a strip for the two window IDs, order, values and deadline misses. '
            'The driver persists, so memory may include state left by earlier windows. '
            'The driver total cannot isolate the cost of instrumentation. The verification interval '
            'measures receive to completion, excluding scheduling and the rest of the driver.</p>']
    for label in stats.LABELS:
        for width in (1,4):
            cells = [[quantity,*(strip(cohort(paired,label,width,actor=actor,metric=key)) for actor in rules.PEERS)]
                     for key,quantity in METRICS.items()]
            html.append(table(["Metric",*rules.PEERS],cells,
                              f'{label} · {width} socket(s) · identical-binary controls, rotations 1–5'))
    return "".join(html)+"</section>"
