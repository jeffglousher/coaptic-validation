"""Verify both phases and report CPU, repeats, deadlines and failures without a rank."""
from datetime import datetime
from pathlib import Path
from statistics import median

import pace_guard as gate
from pace_guard import c, slots, NS, require, x


SUITE="9227c159ae4965c4f359ab329852061f20ab7576"
PILOT_FILE="block1-pace-pilot.json.gz"
PILOT_SHA="70a41c4e80855d17b42f92550a450515faa1dc5829a19ed6f7a10b7a23f6deaf"
FILE="block1-pace.json.gz"
PACKED="afbb05d4374ac1acfa7c237c2a63360927f18eaee87af8bfc50a130351cb3ad1"
END="ca2b4a3d0c0bc846e6da9771ea5bca5ca15692db6874286c6ad9671dcaeb726c"
ROLES=("server","driver")


def metadata(root):
    depth=c.phase.read(root/c.prior.FILE,c.prior.PACKED)["plan"]
    source=c.sources()
    source["pace_guard.py"]=x.c.observe.digest(Path(gate.__file__))
    return dict(suite=SUITE,core=c.prior.CORE,build=c.depth.BUILD,reference=c.prior.PACKED,
                images=dict(coaptic=depth["build"]["binary"],libcoap=depth["reference"]["images"]["libcoap"]),
                source=source,policy=c.POLICY)


def window(raw):
    work=len(raw["groups"])*2
    def endpoint(role):
        stats=slots.counters(raw,role)
        cpu=stats["cpu_ns"]
        ticks=cpu//c.POLICY["quantum_ns"]
        return dict(**stats,ticks=ticks,at_floor=ticks>=c.POLICY["floor"],
                    us_per_upload=round(cpu/1000/work,3))
    delays=[end-g*NS//c.RATE for g,(_,_,end) in enumerate(raw["groups"])]
    missed=[g for g,(_,_,end) in enumerate(raw["groups"]) if end>=(g+1)*NS//c.RATE]
    slips=[second-g*NS//c.RATE for g,(_,second,_) in enumerate(raw["groups"])]
    p50,p99=(slots.quantile(delays,q) for q in (50,99))
    return dict(index=raw["index"],round=raw["round"],actor=raw["actor"],arm=raw["arm"],
                exchanges=raw["exchanges"],verified=work,elapsed_ns=raw["elapsed_ns"],
                idle_ns=raw["idle_ns"],per_s=round(work*NS/raw["elapsed_ns"],3),
                misses=len(missed),misses_125=sum(t>=125_000_000 for t in delays),
                worst_group=delays.index(max(delays)),maximum=max(delays),max_slip=max(slips),
                p50=p50,p99=p99,jitter=p99-p50,server=endpoint("server"),driver=endpoint("driver"))


def compare(rows,role):
    indexed={(r["round"],r["arm"]):r[role]["cpu_ns"] for r in rows}
    paired=[]
    for turn in range(4):
        a,b,ar,br=[indexed[turn,arm] for arm in c.ARMS]
        paired.append(dict(round=turn,difference_ns=a-b,repeat_difference_ns=ar-br,
                           coaptic_repeat_ns=abs(ar-a),libcoap_repeat_ns=abs(br-b),
                           pct=round(100*(a-b)/b,3) if b else None))
    variation=max(max(p["coaptic_repeat_ns"],p["libcoap_repeat_ns"]) for p in paired)
    floor=sum(r[role]["at_floor"] for r in rows)
    diffs=[p["difference_ns"] for p in paired]
    return dict(role=role,at_floor=floor,pairs=paired,max_repeat_ns=variation,
                median_difference_ns=median(diffs),range_ns=[min(diffs),max(diffs)])


def sensitivity(rows, role):
    """Reconstruct both pairings of each round without timing conversions."""
    require(role in ROLES and len(rows) == 16, "expected one full campaign")
    indexed = {}
    for index, (row, (turn, arm)) in enumerate(zip(rows, c.order(False), strict=True)):
        actor = "libcoap" if arm.startswith("libcoap") else "coaptic"
        require((row["index"], row["round"], row["arm"], row["actor"]) == (index,turn,arm,actor)
                and type(row["verified"]) is int and row["verified"] == c.N*2,
                "unbalanced inputs or different work")
        counters = row[role]
        require(all(type(counters[k]) is int and counters[k]>=0 for k in ("cpu_ns","cycles")),
                "invalid process reading")
        indexed[turn,arm] = row

    result = []
    for metric in ("cpu_ns","cycles"):
        pairs = []
        for turn in range(4):
            ordered = [indexed[turn,arm] for arm in c.ARMS]
            a,b,ar,br = (r[role][metric] for r in ordered)
            pairs.append(dict(round=turn, indices=[r["index"] for r in ordered],
                              primary=a-b, repeat=ar-br, coaptic_gap=abs(a-ar), libcoap_gap=abs(b-br)))
        maximum = max(max(p["coaptic_gap"], p["libcoap_gap"]) for p in pairs)
        deltas = [p[k] for p in pairs for k in ("primary","repeat")]
        result.append(dict(metric=metric, pairs=pairs, max_gap=maximum,
                           reversals=sum(p["primary"]*p["repeat"]<0 for p in pairs),
                           ties=deltas.count(0), beyond=sum(abs(d)>maximum for d in deltas)))
    time,cycles = result
    different = sum(a[k]*b[k]<0 for a,b in zip(time["pairs"],cycles["pairs"],strict=True)
                    for k in ("primary","repeat"))
    return dict(role=role, work=2*c.N, measures=result, opposite_signs=different)


SENSITIVITY = (
    "Retrospective control on all 16 full windows. Pair Coaptic with libcoap twice per round, "
    "first the primary builds and then the same-image repeats. Show both signed differences "
    "per verified PUT. A sign change requires two nonzero differences with opposite signs. "
    "Compare each absolute difference with the largest same-image gap for that process and "
    "counter across all four rounds. Exact ties stay separate. CPU time and cycle counts use "
    "different units. No conversion, statistical significance, speed rank or new acceptance rule."
)


def sensitivity_lines(data):
    lines = ["", "### Repeat sensitivity by process", "", data["sensitivity_policy"], "",
             "| Process | Per PUT | Primary vs repeat sign changes / 4 | Ties / 8 | Beyond repeat gap / 8 | Largest gap |",
             "|---|---|---:|---:|---:|---:|"]
    for check in data["sensitivity"]:
        for m in check["measures"]:
            unit = "ns" if m["metric"]=="cpu_ns" else "cycles"
            lines.append(f"| {check['role']} | {unit} | {m['reversals']} | {m['ties']} | "
                         f"{m['beyond']} | {m['max_gap']/check['work']:.3f} |")
    lines += ["", "Window order in the last column is Coaptic, libcoap, Coaptic repeat, libcoap repeat.", "",
              "| Process | Round | Unit / PUT | Primary | Repeat | Coaptic gap | libcoap gap | Windows |",
              "|---|---:|---|---:|---:|---:|---:|---|"]
    for check in data["sensitivity"]:
        for m in check["measures"]:
            unit = "ns" if m["metric"]=="cpu_ns" else "cycles"
            for p in m["pairs"]:
                nums = " | ".join(f"{p[k]/check['work']:.3f}" for k in
                                  ("primary","repeat","coaptic_gap","libcoap_gap"))
                ids = ", ".join(map(str,p["indices"]))
                lines.append(f"| {check['role']} | {p['round']} | {unit} | {nums} | {ids} |")
    for check in data["sensitivity"]:
        lines += ["", f"{check['role'].capitalize()} CPU time and cycles gave opposite signs "
                  f"in {check['opposite_signs']} of 8 pairings."]
    return lines


def overview(rows, actor):
    items=[r for r in rows if r["actor"]==actor]
    require(len(items)==8, "expected eight full windows per server")
    def describe(values):
        return [median(values),min(values),max(values)]
    return dict(actor=actor,uploads=sum(r["verified"] for r in items),
                groups=sum(r["verified"]//2 for r in items),
                misses=sum(r["misses"] for r in items),max_ns=max(r["maximum"] for r in items),
                p99_ns=describe([r["p99"] for r in items]),
                jitter_ns=describe([r["jitter"] for r in items]),
                rate=describe([r["verified"]*NS/r["elapsed_ns"] for r in items]),
                cpu_us={role:describe([r[role]["cpu_ns"]/1000/r["verified"] for r in items])
                        for role in ROLES})


def check_accounting(rows):
    previous = (0,0,0)
    for row in rows:
        require(all(type(pid) is int and 0<pid<2**32 for pid in
                    (row["driver"],row["binding"]["worker"])), "invalid process ID")
        for key in ("idle_start","idle_end","before","after"):
            for role in ROLES:
                ticks,cycles,_,peak = row[key][role]
                require(ticks % c.POLICY["quantum_ns"] == 0, "fractional CPU increment")
                if role=="driver":
                    values = ticks,cycles,peak
                    require(all(a<=b for a,b in zip(previous,values,strict=True)), "driver counter regressed")
                    previous = values


def verify(pilot,full,meta):
    require(slots.digest(pilot["finish"])==gate.PIN and slots.digest(full["finish"])==END,
            "changed pilot or full trial")
    pilot_span=gate.verify_windows(pilot,gate.pilot_meta(meta),True)
    span=gate.verify_windows(full,dict(meta,pilot_finish=gate.PIN),False)
    require(datetime.fromisoformat(pilot["finish"]["finished"])<datetime.fromisoformat(full["plan"]["started"]),
            "full trial preceded pilot")
    check_accounting(pilot["windows"])
    check_accounting(full["windows"])
    return report(pilot,full,meta,pilot_span,span,gate.PILOT,PILOT_FILE,FILE)


def report(pilot,full,meta,pilot_span,span,pilot_suite,pilot_file,full_file):
    rows=[window(r) for r in full["windows"]]
    return dict(suite=meta["suite"],core=meta["core"],pilot_suite=pilot_suite,pilot_evidence=pilot_file,
                evidence=full_file,pilot_span=pilot_span,span=span,policy=meta["policy"],
                pilot=[window(r) for r in pilot["windows"]],rows=rows,
                overview=[overview(rows,name) for name in ('coaptic','libcoap')],
                cpu_rank='UNRESOLVED',floor_met=all(r[k]["at_floor"] for k in ROLES for r in rows),
                sensitivity_policy=SENSITIVITY, sensitivity=[sensitivity(rows,k) for k in ROLES],
                totals=[compare(rows,k) for k in ROLES])


def load(root):
    return verify(c.phase.read(root/PILOT_FILE,PILOT_SHA),c.phase.read(root/FILE,PACKED),metadata(root))


def markdown(data,title="## Longer Block1 CPU windows"):
    lines=[title, "",
           f"Validation {data['suite']}. Pilot {data['pilot_suite']}. Coaptic {data['core']}. "
           f"[Pilot data]({data['pilot_evidence']}) and [all observations]({data['evidence']}).", ""]
    for field in ("question","profile","schedule","oracle","acceptance","limits"):
        lines.extend([data["policy"][field],""])
    lines.extend(["### Full observations by server","","Eight windows per server including four repeats. "
                  "Values are the median [minimum, maximum] of the window statistics. "
                  "CPU direction is unresolved. No timing or product qualification follows.","",
                  "| Server | Verified PUTs | Late groups | Worst ms | Scheduled p99 ms | Jitter ms | Server µs per PUT | Driver µs per PUT |",
                  "|---|---:|---:|---:|---|---|---|---|"])
    def spread(values,scale=1):
        mid,lo,hi=values
        return f"{mid/scale:.3f} [{lo/scale:.3f}, {hi/scale:.3f}]"
    for row in data["overview"]:
        lines.append(f"| {row['actor']} | {row['uploads']} | {row['misses']} / {row['groups']} | "
                     f"{row['max_ns']/1e6:.3f} | {spread(row['p99_ns'],1e6)} | {spread(row['jitter_ns'],1e6)} | "
                     f"{spread(row['cpu_us']['server'])} | {spread(row['cpu_us']['driver'])} |")
    lines.extend(["","### All windows",""])
    lines.extend(["Each group requires two final receipts and an independent counter increase of two. Active times "
                  "are user plus kernel CPU over the entire window. Scheduled times start at "
                  "the intended release and finish at the counter verification. Jitter is p99 "
                  "minus p50. The last column counts late groups at 125 ms. Separate pilot "
                  "and main windows have distinct indices.", "",
                  "| Run | Arm | PUTs | PUT/s | CPU ms server / driver | µs per PUT server / driver | Scheduled p50 / p99 ms | Jitter ms | Worst ms | Late / 1536 | ≥125 ms |",
                  "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|"])
    for label,items,path in (("pilot",data["pilot"],data["pilot_evidence"]),("full",data["rows"],data["evidence"])):
        for row in items:
            a,b=row["server"],row["driver"]
            lines.append(f"| [{label} {row['index']}]({path}#/windows/{row['index']}) | {row['arm']} | "
                         f"{row['verified']} | {row['per_s']} | {a['cpu_ns']/1e6:.3f} / {b['cpu_ns']/1e6:.3f} | "
                         f"{a['us_per_upload']} / {b['us_per_upload']} | {row['p50']/1e6:.3f} / {row['p99']/1e6:.3f} | "
                         f"{row['jitter']/1e6:.3f} | {row['maximum']/1e6:.3f} | {row['misses']} | {row['misses_125']} |")
    lines.extend(["","### Repeat variability", "",
                  "Full rotations only. Positive differences mean more total CPU in the Coaptic "
                  "window. The server and driver process costs both refer to the same work. "
                  "The resolution threshold says nothing about separation from repeat noise.", "",
                  "| Process | Round | Primary delta ms | Primary delta % | Repeat delta ms | Coaptic repeat gap ms | C repeat gap ms |",
                  "|---|---:|---:|---:|---:|---:|---:|"])
    for item in data["totals"]:
        for t in item["pairs"]:
            lines.append(f"| {item['role']} | {t['round']} | {t['difference_ns']/1e6:.3f} | "
                         f"{t['pct'] if t['pct'] is not None else '—'} | {t['repeat_difference_ns']/1e6:.3f} | "
                         f"{t['coaptic_repeat_ns']/1e6:.3f} | {t['libcoap_repeat_ns']/1e6:.3f} |")
    for item in data["totals"]:
        lines.extend(["",f"{item['role'].capitalize()} cleared the floor in {item['at_floor']}/16 windows. "
                      f"Primary median delta {item['median_difference_ns']/1e6:.3f} ms. "
                      f"Largest same-image difference {item['max_repeat_ns']/1e6:.3f} ms."])
    return "\n".join(lines+sensitivity_lines(data))+"\n"
