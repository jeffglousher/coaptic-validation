"""Drill down from a server screen to each period, useful read and deliberate abandonment."""
from html import escape

import soak_history as ev


FILES=("lifetime.csv","lifetime-periods.csv","lifetime-slots.csv")
POLICY=("One serial reference client rotated among five co-resident servers. Each 30 s period started "
        "with 20 small reads at 1 Hz and a burst of four 1,024 B transfers in 64 B blocks. The five-minute "
        "reuse screen kept the socket for two checks after silence. The longer runs also abandoned "
        "one download after block zero, then used a replacement socket. Recovery tested one transfer "
        "at +28 s and one small GET at +29 s. Neither test disrupted the network.")
RULES=("Required service ≤100 ms, dispatch slip ≤1 s, silence ≥6 s and private growth ≤8 MiB above "
       "the first end sample. Reuse limited the increase in steady p95 to 5 ms over the first and "
       "last two periods. The longer trials limited absolute change to 5 ms over the first and last ten. "
       "Only completed runs receive a drift grade. No interrupted period fills a repeat.")
SCOPE=("The 25 server rows cover 925 of 1,250 planned server periods. The 24,925 recorded operations "
       "include 24,050 verified reads and 875 deliberate abandonments. Another 8,775 positions have "
       "no receipt. A missing observation cannot identify a server exit. The earlier stop recorded "
       "a missing process without identifying it. The candidate stop lacks an end receipt and reason.")
CLOCK=("Process CPU readings fall on a 15.625 ms grid. Zero increments do not imply zero cost. "
       "They measure the whole process over the sampled span. Both complete 30-minute trials had zero "
       "increments between periods for all five servers. There are no counter timestamps, separate "
       "client counters or host-load series. All planned offsets are multiples of that grid. "
       "The accounting cadence and phase are unknown. No cause or CPU ranking can be inferred.")
MATCH=("Across the two full 30-minute runs, direction and bytes agree for all 300 matched server periods. "
       "The same holds for both interrupted prefixes. Every complete packet list with socket ports "
       "is distinct across the 24,925 operations. Fixed inputs explain why bytes can recur. "
       "Distinct ports and timing sequences cannot prove independent execution. Each interval "
       "contains 204 datagrams per server in this longer profile.")
CAVEAT=("These are older Windows IPv4 loopback builds. Earlier full reused matching Rust artifacts in "
        "a clean preflight at c9ebb5b after a dirty rebuild at 7b71bd3. Earlier stop has reused Rust "
        "artifacts without a confirmed rebuild revision and no separate Python adapter receipt. "
        "The runs lack matched capacities and retained-body guarantees. The runtime was shared. "
        "Elapsed times include reference work. No result transfers to the current release.")


READING=("Candidate full expands the five existing Historical R-SOAK server rows. Find these by "
         "searching for Candidate full in Find a trial. The other 20 are under Server lifetime history. "
         "The 120 phase rows inherit their server screen grade. They are not independent trials. "
         "Scheduled latency includes dispatch slip. The service limit applies to elapsed time alone. "
         "Private peaks include before readings, except the first Reuse baseline reading. Trends show "
         "only end readings. The CPU trend excludes between-period changes. Coaptic Reuse adds two "
         "units between periods to 97 within periods.")
MEMORY=("In Candidate full the Go process rose from 8,409,088 to 47,554,560 B resident during "
        "the first period. Private commit rose by 991,232 B. The private-growth limit uses the "
        "first end reading as its baseline. It does not cap working set. In Earlier full, no coap-rs "
        "private end reading exceeded the first end reading. The before sample in period 10 "
        "exceeded it by 4 KiB.")


def servers(data):
    for j,run in enumerate(data["runs"]):
        for name in ev.PEERS:
            yield run,name,run["servers"][name],f"#/lifetime/runs/{j}/servers/{name}"


def source(run):
    return "../results.json#/"+run["path"]


def trials(data,entry):
    for run,name,server,ptr in servers(data):
        s=server["summary"]
        policy=data["policies"][run["case"]]
        image=f'{server["version"]} · executable {server["image"]} · adapter '+(server["adapter"] or "unrecorded")
        actual=(f'{s["periods"]}/{run["planned"]} periods · {s["verified"]} verified · '
                f'{s["abandoned"]} abandoned · {s["missing"]} missing periods. '+run["stop"])
        yield entry(ev.LABEL,run["case"],"server",name,"",run["label"],s["status"],actual.strip(),ptr,
                    suite=run["suite"],collector=run["source"],core=run["core"],images={name:image},
                    refs=["RFC 7252 §5.8.1","RFC 7959 §2.4"],obligation=policy.get("schedule",POLICY),
                    expected=policy.get("expected") or policy["rule"],
                    oracle=("stability_audit.regrade" if run["short"] else
                            "soak_audit.grade, exact request, response, body, order and process checks")+
                            " · "+data["seed"],
                    evidence=source(run)+" · record SHA256 "+run["record_sha256"]+" · "+FILES[1]+" · "+FILES[2],
                    sample=f'{s["periods"]} periods × 30 s',limits=data["limits"]+" "+CAVEAT)


def indexed(data,history,events,entry):
    # Keep the five Candidate full results under their original historical trial pointers.
    by_source={r["evidence"]:r for r in events if r["case"]=="R-SOAK" and r["role"]=="server"}
    linked=set()
    for row in trials(data,entry):
        if row["profile"]!="Candidate full":
            yield row
            continue
        name=row["server"]
        source_key="../results.json#/candidate_soak/plan/hashes/"+name
        obj=by_source[source_key]
        ptr=obj["pointer"].split("/")
        trial=history["rows"][int(ptr[-3])]["trials"][int(ptr[-1])]
        ev.require(obj["server"]==name and obj["suite"]==row["collector"]
                   and obj["verdict"]==row["verdict"] and trial["evidence"]==source_key
                   and ev.long.digest(trial["metrics"])==ev.long.digest(data["runs"][4]["servers"][name]["grade"]),
                   "detached historical soak result")
        obj.update(collector=row["collector"],base_suite=row["suite"],identities=row["identities"],
                   evidence=source_key+" · Same observation "+row["pointer"]+" · "+row["evidence"],
                   limits="Candidate full in Server reuse and soak. "+row["limits"])
        linked.add(name)
    ev.require(linked==set(ev.PEERS),"incomplete historical lifetime join")


def summary(data):
    for r,name,v,ptr in servers(data):
        s=v["summary"]
        for phase,stats in s["phases"].items():
            yield dict(attempt=r["label"],case=r["case"],server=name,screen_grade=s["status"],phase=phase,
                       **stats,planned_periods=r["planned"],observed_periods=s["periods"],
                       version=v["version"],image=v["image"],adapter=v["adapter"],preflight_suite=r["suite"],
                       rust_rebuild_suite=(v["rust_rebuild"] or {}).get("commit"),
                       rust_rebuild_dirty=(v["rust_rebuild"] or {}).get("dirty"),
                       collector=r["source"],build_core=r["core"],duration_ns=r["duration_ns"],
                       source=source(r),source_sha256=r["record_sha256"],pointer=ptr+"/summary/phases/"+phase)


def periods(data):
    for r,name,v,ptr in servers(data):
        for i in range(r["planned"]):
            p=v["periods"][i] if i<len(v["periods"]) else None
            fields={}
            for phase in ("before","after"):
                for key in ("private","rss","peak_wset","cpu_seconds"):
                    suffix="" if key=="cpu_seconds" else "_bytes"
                    fields[phase+"_"+key+suffix]=p[phase][key] if p else None
            raw=source(r)+(f"/observations/{name}/{i}" if r["short"] else f"/epochs/{i}")
            yield dict(attempt=r["label"],server=name,period=i,observed=p is not None,
                       screen_grade=v["summary"]["status"],**fields,
                       cpu_units=p["units"] if p else None,
                       cpu_unit_ns=ev.QUANTUM,wire_sha256=p["wire_sha256"] if p else None,
                       row_sha256=p["sha256"] if p else None,period_sha256=r["periods_sha256"][i] if p else None,
                       gzip_mtime_s=r["gzip_mtime_s"][i] if p and not r["short"] else None,
                       source=raw if p else "",pointer=f"{ptr}/periods/{i}" if p else "",
                       plan=ptr.split("/servers/")[0])


def positions(data):
    for r,name,v,ptr in servers(data):
        values=iter(ev.readings(r,name))
        specs=list(ev.schedule(r["short"]))
        for i in range(r["planned"]):
            for slot in specs:
                j=slot["slot"]
                op=next(values) if i<len(v["periods"]) else None
                if op:
                    ev.require((i,j)==(op["period"],op["slot"]),"lifetime read out of position")
                yield dict(attempt=r["label"],server=name,period=i,slot=j,phase=slot["phase"],
                           order=(ev.PEERS.index(name)-i-j)%5+1,scheduled_start_ns=i*ev.soak.PERIOD+slot["second"]*ev.NS,
                           outcome=("verified" if op["useful"] else "abandoned") if op else "missing",
                           dispatch_slip_ns=op["dispatch_ns"] if op else None,
                           **{key:op[key] if op else None for key in
                              ("start_ns","elapsed_ns","scheduled_latency_ns","preceding_gap_ns")},
                           pointer=f"{ptr}/periods/{i}/timing/{j}" if op else "")
        ev.require(next(values,None) is None,"extra lifetime read")


def exports(data,csv_text):
    return {f:csv_text(list(rows(data))) for f,rows in zip(FILES,(summary,periods,positions),strict=True)}


def cell(value,scale=1):
    return "—" if value is None else f"{value/scale:,.3f}"


def metrics(run):
    data=[run["servers"][k] for k in ev.PEERS]
    s=[v["summary"] for v in data]
    yield ["Screen grade",*[v["status"] for v in s]]
    yield ["Periods recorded / planned",*[f'{v["periods"]}/{run["planned"]}' for v in s]]
    yield ["Verified / abandoned",*[f'{v["verified"]} / {v["abandoned"]}' for v in s]]
    yield ["Steady GET p95 (ms)",*[cell(v["phases"]["steady"]["p95_ns"],1e6) for v in s]]
    yield ["All full transfers p95 (ms)",*[cell(v["blocks"]["p95_ns"],1e6) for v in s]]
    yield ["Quiet gap min (s)",*[cell(v["minimum_gap_ns"],1e9) for v in s]]
    for phase in ev.PHASES[3:]:
        yield [phase.capitalize()+" p95 (ms)",*[cell(v["phases"][phase]["p95_ns"],1e6) for v in s]]
    yield ["Steady p95 change (µs)",*[cell(v["steady_drift_ns"],1000) for v in s]]
    yield ["Max dispatch slip (ms)",*[cell(v["max_dispatch_ns"],1e6) for v in s]]
    yield ["First end private (KiB)",*[cell(v["first_end_private"],1024) for v in s]]
    yield ["Peak private growth (KiB)",*[cell(v["growth"],1024) for v in s]]
    yield ["Peak working set (KiB)",*[cell(v["peak_working_set"],1024) for v in s]]
    yield ["Process CPU units",*[str(v["cpu_units"]) for v in s]]
    yield ["Between-period units",*[str(v["between_units"]) for v in s]]
    yield ["Periods with zero advance",*[str(v["zero_periods"]) for v in s]]
    yield ["Image SHA-256 prefix",*[v["image"][:10] for v in data]]


def tables(data):
    for run in data["runs"]:
        title=run["label"]+" · "+run["case"]+" · collector "+run["source"][:8]+" · core "+run["core"][:8]
        yield title,["Measure",*ev.PEERS],list(metrics(run)),run["stop"]


def comparison(data):
    # Compare the same 12 periods, without treating a stopped run as a full repetition.
    runs=data["runs"][1:]
    rows=[]
    for name in ev.PEERS:
        cells=[]
        for run in runs:
            server=run["servers"][name]
            periods=server["periods"][:12]
            total=sum(elapsed for p in periods for _,elapsed in p["timing"])
            ticks=ev.units(periods[-1]["after"])-ev.units(periods[0]["before"])
            cells.append(f'{cell(total,1e6)} / {ticks}')
        rows.append([name,*cells])
    return ("First 12 periods · sum of operation times (ms) / process CPU units",
            ["Server",*[r["label"] for r in runs]],rows)


def observations(data):
    earlier,later=data["runs"][2],data["runs"][4]
    def bounds(run):
        series=[sum(s["periods"][i]["units"] for s in run["servers"].values()) for i in range(60)]
        return f"{min(series)}–{max(series)}"
    prefixes=[r["servers"]["go-coap"]["image"] for r in data["runs"][1:]]
    ev.require(len(set(prefixes))==1,"changed historical Go executable")
    reuse=data["runs"][0]["servers"]["coaptic"]["summary"]
    yield (f'Across all five processes, increments per period ranged from {bounds(earlier)} in Earlier full '
           f'to {bounds(later)} in Candidate full. Go, libcoap and aiocoap kept the same executable hashes '
           'across those runs, including the aiocoap adapter. Both Rust builds changed. Compare the same '
           'Go image over the first 12 periods. Its times in the first three columns below are close, '
           'yet their CPU counts differ widely. The time sum includes intentional abandonments and '
           'excludes gaps. Process counters cover both.')
    yield (f'The earlier five-minute Coaptic screen recorded a median of {cell(reuse["blocks"]["median_ns"],1e6)} ms '
           f'and a maximum of {cell(reuse["blocks"]["max_ns"],1e6)} ms over 50 full transfers. '
           'The slower transfers appear both within bursts and after quiet periods. The service limit was '
           '100 ms. All 50 stayed within that limit. The later runs changed binaries and workloads.')


# Fixed axes, one point per observed period. Never draw a missing suffix as zero.
AXES=(("CPU units",0,16),("Private change (MiB)",-8,8),("Recovery transfer (ms)",0,45))


def series(server):
    base=server["summary"]["first_end_private"]
    periods=server["periods"]
    yield [p["units"] for p in periods]
    yield [(p["after"]["private"]-base)/2**20 for p in periods]
    yield [p["timing"][-2][1]/1e6 for p in periods]


def trend(run,name,axis,vals):
    title,lo,hi=axis
    n=run["planned"]
    ev.require(all(lo<=v<=hi for v in vals),"lifetime chart would clip samples")
    coords=[(4+240*i/(n-1),56-52*(v-lo)/(hi-lo)) for i,v in enumerate(vals)]
    points=" ".join(f"{x:.1f},{y:.2f}" for x,y in coords)
    missing=n-len(vals)
    summary=(f'{run["label"]} · {name} · {title}. Range {min(vals):.3f} to {max(vals):.3f}. '
             f'{len(vals)} of {n} periods observed. {missing} missing.')
    zero=56+52*lo/(hi-lo)
    blank=""
    if missing:
        start=4+240*(len(vals)-.5)/(n-1)
        blank=(f'<rect x="{start:.2f}" y="4" width="{244-start:.2f}" height="52" fill="none" '
               'stroke="currentColor" stroke-dasharray="3 2"/>')
    nums=" · ".join(f"{i} = {t:.4f}" for i,t in enumerate(vals))
    return (f'<svg width="248" height="60" viewBox="0 0 248 60" role="img" aria-label="{escape(summary)}">'
            f'<path d="M4 {zero}H244" stroke="currentColor" stroke-opacity="0.45"/>{blank}'
            f'<polyline points="{points}" fill="none" stroke="currentColor" stroke-width="1.6"/></svg>'
            f'<details><summary><span class="sr">{escape(run["label"]+" · "+name+" · "+title)} · </span>'
            f'{len(vals)} values · {missing} missing</summary>{nums}</details>')


def render(data,table):
    parts=['<section id="lifetime"><h2>Server reuse and soak</h2>',
           "<p>"+" · ".join(f'<a href="{f}">{f}</a>' for f in FILES)+"</p>"]
    def note(s):
        parts.append("<p>"+escape(s)+"</p>")
    for s in (SCOPE,POLICY,RULES,READING,CAVEAT,MEMORY,MATCH,CLOCK):
        note(s)
    cpu,transfer=observations(data)
    note(cpu)
    title,head,rows=comparison(data)
    parts.append(table(head,rows,title))
    note(transfer)
    note("The paired values above use operation times and process counters from different scopes. "
         "The five tables below preserve each acquisition. A dash for drift means the trial stopped early. "
         "Each chart spans all planned periods, starting at zero, with 30 s between points. "
         "A dashed box marks missing periods. Open the numbers for each plotted series or use "
         "the CSV files for exact samples. Private change uses each end reading relative to the first end.")
    for run,(title,head,rows,reason) in zip(data["runs"],tables(data),strict=True):
        parts.append("<h3>"+escape(run["label"])+"</h3>")
        if reason:
            note(reason)
        parts.append(table(head,rows,title))
        plots=[[name,*[trend(run,name,a,v) for a,v in zip(AXES,series(run["servers"][name]),strict=True)]]
               for name in ev.PEERS]
        labels=["Server",*[f"{t} · {lo} to {hi}" for t,lo,hi in AXES]]
        parts.append("<details><summary>"+escape(run["label"])+" · Period trends</summary>"+
                     table(labels,plots,run["label"]+" · period 0 to "+str(run["planned"]-1))+"</details>")
    return "".join(parts)+"</section>"


def markdown(data):
    cpu,transfer=observations(data)
    lines=["","## Server reuse and soak",""," · ".join(f"[{f}]({f})" for f in FILES),""]
    for note in (SCOPE,POLICY,RULES,READING,CAVEAT,MEMORY,MATCH,CLOCK,cpu):
        lines.extend([note,""])
    for title,head,rows,reason in [(*comparison(data),""),*tables(data)]:
        lines.extend(["### "+title,""])
        if reason:
            lines.extend([reason,""])
        lines.extend(["| "+" | ".join(head)+" |","|"+"---|"*len(head)])
        lines.extend("| "+" | ".join(r)+" |" for r in rows)
        lines.append("")
    return lines+[transfer,""]
