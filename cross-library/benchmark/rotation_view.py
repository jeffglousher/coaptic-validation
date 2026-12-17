"""Present native measurements without assigning a library rank to a host control."""
from collections import defaultdict
from html import escape
from statistics import median

import host_rotations as ev


FILES=("rotation-windows.csv","rotation-samples.csv","rotation-controls.csv","rotation-storage.csv",
       "rotation-preflights.csv")
TITLE="Native host timing and repeatability"
METHOD=("One Coaptic client ran a single outstanding CON GET over IPv4 loopback on Windows. Each "
        "window followed 32 warmups and scheduled 1,600 reads at 400/s. The 4,096 B representation "
        "used 1,024 B blocks. Unprotected replies used piggybacked ACKs. Established OSCORE used "
        "separate CON replies. Setup and warmup are outside the timed service.")
CLOCK=("Each slot allowed 2.5 ms from its scheduled start. Every start had some delay. A late start "
       "means the delay reached a full period. A late finish means delay plus service reached a period. "
       "Late starts are included in late finishes. All 204,800 services finished within the one-second "
       "operation deadline. The longest service was 1.6956 ms. The longest scheduled duration was 3.6009 ms.")
COST=("The process gate includes pacing. One Windows CPU tick is 15.625 ms. Of 128 windows, 105 server "
      "and 91 client readings fall below a 20-tick resolution screen. One server reading and all "
      "idle CPU deltas were zero ticks. These readings leave cost unresolved. The process gate exceeded client elapsed time by "
      "0.289–0.739 ms. The control CSV omits CPU percentage contrasts when either reading is "
      "below 20 ticks. Cycles are separate "
      "process counters. Private bytes, working set, cumulative peak and nested components cannot be added.")
SCOPE=("The timed client checked complete bodies and aggregate packet counts. The 36 separate wire "
       "checks report 1,152 reads, including additional response modes. Only 22 distinct summaries "
       "remain without run context. The first two campaigns have 16 and eight checks. The deadline "
       "experiment has four each for A, B and C. D reused A’s image and had no separate preflight. "
       "Counts cannot certify the shape of "
       "each timed exchange. Capacity, runtime and storage guarantees differ. No fastest eligible "
       "peer can be selected from these controls. Go, coap-rs and aiocoap did not take part.")
OUTCOME=("The proposed change failed its adoption rule. At 64 B unprotected, the experimental server "
         "cycle range overlapped the original. That criterion required every experimental value below "
         "every original. This is a local experiment decision. A successful capture can contain late reads.")
NOISE=("In the deadline experiment A and D ran the same original server, B the experimental build, "
       "and C libcoap. All used the original client. The reported five-server soak cannot be aligned to individual windows without wall times. At 64 B "
       "OSCORE the repeated server’s median cycles per completion differed by +10.14%. The experiment "
       "was +7.26% against A and −2.62% against D. Even separated ranges can occur on identical images.")
SCATTER=("Compare medians across four windows per arm. Percentages use 100 × (first / second − 1). "
         "The within-order range covers the four individual D versus A ratios. No outlier was removed. "
         "These ranges describe observations and carry no confidence level.")
TAIL=("After inspecting the readings, we scanned every window for clustering in 20 consecutive positions. "
      "The count includes all service times at or above that window’s p99, including ties. Positions start "
      "at zero. The earliest densest span is shown. In record 87, 15 of 17 such reads fell between "
      "positions 1,412 and 1,431. In record 58, all 17 fell in the first 20. No read was removed. "
      "The data cannot identify a cause.")
BUILDS=("The recorded checkout for the deadline experiment was 6fa4521. Only B used that server "
        "build. A, D and every client used 09e8357. libcoap 851533c used fixture 3bede4c with mbedTLS 3.6.7. The deadline driver "
        "was archived at 8a99c0e after collection. Its hash matches the receipt, but its source was "
        "absent from the recorded suite checkout.")
BOUND=("Service runs from the client dispatch clock through complete reply verification. "
       "Scheduled time adds dispatch delay. P50 is the median, p95 and p99 use nearest rank. "
       "Jitter is service p99 minus the median. Values below are per window. Use record numbers to join the "
       "window, sample and storage exports. Control rows link to their source records. Preflight numbers are separate.")


def workload(r):
    return f'{r["body"]:,} B · {r["security"]}'


def trials(data,entry):
    for i,r in enumerate(data["windows"]):
        baseline=r["client_revision"]
        coap=r["server_revision"] if r["actor"]=="coaptic" else baseline
        evidence=(f'{r["campaign"]} · window {r["window"]} · rotation-samples.csv record {i} · '
                  f'canonical window SHA-256 {r["receipt"]}')
        actual=(f'{r["verified"]} verified · {r["missed"]} late finishes including {r["late_starts"]} late starts. '
                f'Service p99 {r["service"]["p99"]/1000:,.1f} µs · scheduled p99 '
                f'{r["scheduled"]["p99"]/1000:,.1f} µs. Original capture {r["acquisition"]}.')
        ident=(f'Client Coaptic {baseline} · {r["client_image"]} · server {r["mode"]} '
               f'{r["server_revision"]} · {r["server_image"]} · server build suite {r["server_build_suite"]}')
        row=entry(r["campaign"],"HOST-CON-"+str(r["body"])+"-"+r["security"],"pair",
                  "coaptic",r["actor"],workload(r)+" · "+r["label"],"UNRANKED",actual,
                  f"#/rotations/windows/{i}",suite=r["suite"],core=coap,
                  sample=f'Record {i} · {r["order"]} · slot {r["slot"]} · {r["arm"]} · {r["missed"]} late',
                  refs=["RFC 7252 §§4.2, 5.2.2"]+(["RFC 7959 §2.4"] if r["body"]>1024 else [])+
                       (["RFC 8613 §8.4"] if r["security"]=="oscore" else []),
                  obligation=METHOD,expected="Read within 1 s and finish before the next scheduled 2.5 ms slot.",
                  oracle="Host serial replay, original client verification and separate wire counters",
                  evidence=evidence,limits=SCOPE+(" "+BUILDS+" The archive reports a simultaneous soak."
                                                 if r["campaign"]==ev.EXPERIMENT else ""))
        row.update(identities=ident,client_build=baseline,base_suite=r["client_build_suite"])
        yield row
    yield entry("Deadline decision","HOST-OBS-EMPTY","engine","coaptic","","Local change screen",
                data["adoption"]["decision"],OUTCOME,"#/rotations/adoption",suite=ev.deadline.SUITE,
                core=ev.deadline.CANDIDATE,base_suite=ev.perf.RUNNER,expected=data["inputs"]["deadline_experiment"]["expected"],
                obligation="Local adoption only",oracle="check_deadline.verdict",evidence="rotation-controls.csv · 64 windows",
                limits=NOISE+" "+BUILDS)


def exports(data,csv_text):
    base,experiment=ev.replay(data)
    streams=(ev.metadata(data),ev.samples(data,base,experiment),ev.contrasts(data["windows"]),
             ev.storage(data),ev.preflights(data))
    samples=["record","position","dispatch_delay_ns","service_ns","scheduled_ns","late_start","miss"]
    return {name:csv_text(records,samples) if name=="rotation-samples.csv" else csv_text(list(records))
            for name,records in zip(FILES,streams,strict=True)}


def span(nums,d=1,digits=1):
    return f"{min(nums)/d:,.{digits}f}–{max(nums)/d:,.{digits}f}"


def summary(data):
    windows=data["windows"]
    rows=[]
    for name in (ev.PAIR,ev.DISPATCH,ev.EXPERIMENT):
        rr=[r for r in windows if r["campaign"]==name]
        rows.append([name,str(len(rr)),f'{sum(r["verified"] for r in rr):,}',
                     str(sum(r["late_starts"] for r in rr)),str(sum(r["missed"] for r in rr)),
                     str(sum(r["missed"]>0 for r in rr)),str(sum(r["service_at_least_period"] for r in rr))])
    yield ("Timing by campaign",["Campaign","Windows","Verified","Late starts","Late finishes",
                                  "Affected windows","Service ≥2.5 ms"],rows)
    groups=defaultdict(list)
    for r in ev.contrasts(windows):
        if r["metric"]=="server_cycles":
            groups[r["body_bytes"],r["security"]].append(r)
    rows=[]
    for (size,security),group in groups.items():
        def ratio(a,b):
            return f'{ev.percent(median(r[a] for r in group),median(r[b] for r in group)):+.2f}%'
        values=[r["D_vs_A_pct"] for r in group]
        rows.append([f"{size:,} B · {security}",ratio("D","A"),
                     f"{min(values):+.2f}% to {max(values):+.2f}%",ratio("B","A"),ratio("B","D"),
                     ratio("B","C")])
    yield ("Server cycles per completion · descriptive changes only",
           ["Workload","D / A","D / A within orders","B / A","B / D","B / C"],rows)


def tables(data):
    for name in (ev.PAIR,ev.DISPATCH,ev.EXPERIMENT):
        groups=defaultdict(list)
        for i,r in enumerate(data["windows"]):
            if name==r["campaign"]:
                groups[workload(r),r["arm"],r["label"]].append((i,r))
        rows=[]
        for (task,arm,label),members in sorted(groups.items()):
            rr=[r for _,r in members]
            rows.append([task+" · "+arm+" "+label,", ".join(str(i) for i,_ in members),
                         span([r["service"]["p99"] for r in rr],1000),
                         span([r["scheduled"]["p99"] for r in rr],1000),
                         str(sum(r["missed"] for r in rr)),
                         span([r["server"]["cpu_ns"] for r in rr],1000),
                         span([r["client"]["cpu_ns"] for r in rr],1000)])
        yield (name+" · time and CPU ranges across four windows",
               ["Workload and arm","Records","Service p99 (µs)","Scheduled p99 (µs)","Total late finishes",
                "Server CPU (µs/read)","Client CPU (µs/read)"],rows)




def distributions(data,name,table):
    columns=["Record and arm","<50","50–<100","100–<200","200–<400","400–<800",
             "800–<1,600","1,600–<2,500","≥2,500"]
    parts=["<details><summary>Latency distributions for "+escape(name)+"</summary>",
           "<p>Each bar covers 0 to 1,600 reads. Columns show counts in separate duration ranges "
           "in microseconds. Each upper bound is exclusive. The final column includes the 2.5 ms boundary.</p>"]
    for key,title in (("service_bins","Service"),("scheduled_bins","Scheduled")):
        rows=[]
        for i,r in enumerate(data["windows"]):
            if r["campaign"]==name:
                label=f'{i} · {r["arm"]} · {workload(r)}'
                counts=[f'<span>{n:,}</span><meter min="0" max="{ev.OPS}" value="{n}" '
                        f'aria-hidden="true" style="display:block;width:100%"></meter>' for n in r[key]]
                rows.append([escape(label),*counts])
        parts.append(table(columns,rows,name+" · "+title+" (µs) · counts per window"))
    return "".join(parts)+"</details>"


def details(data,table):
    for name in (ev.PAIR,ev.DISPATCH,ev.EXPERIMENT):
        rows=[]
        for i,r in enumerate(data["windows"]):
            if r["campaign"]!=name:
                continue
            rows.append([str(i),r["order"]+" · "+r["arm"],workload(r),r["label"],
                         f'{r["useful_per_second"]:.2f}',
                         *[f'{r["service"][k]/1000:,.1f}' for k in ("p50","p95","p99","maximum")],
                         f'{r["scheduled"]["p99"]/1000:,.1f}',str(r["late_starts"]),str(r["missed"]),
                         *[str(r[side]["ticks"]) for side in ("server","client")],
                         *[str(r[side]["private_after"]) for side in ("server","client")]])
        columns=["Record","Order · arm","Workload","Server","Reads/s","Service p50","p95","p99","Max",
                 "Scheduled p99","Late starts","Late finishes","Server ticks","Client ticks",
                 "Server private B","Client private B"]
        yield ("<details><summary>"+escape(name)+f" · {len(rows)} records</summary>"+
               table(columns,rows,name+" · times in µs, private bytes at end of resource gate")+"</details>")
        yield distributions(data,name,table)


def sections(data):
    counts,changes=summary(data)
    yield METHOD+" "+CLOCK,counts
    yield OUTCOME+" "+NOISE+" "+SCATTER,changes
    notes=("ABBA then BAAB compared the original asynchronous server with libcoap.",
           "The mode control changed the runtime or handler on the same two server images. "
           "Each mode has its own row. No OSCORE reads in this control.",
           "ABDC, BCAD, CDBA and DACB each contribute one window per arm and workload.")
    for note,tab in zip(notes,tables(data),strict=True):
        yield note,tab


def render(data,table):
    parts=['<section id="host-rotations"><h2>'+TITLE+"</h2>",
           "<p>"+" · ".join(f'<a href="{f}">{f}</a>' for f in FILES)+"</p>",
           "<p>"+escape(SCOPE)+"</p><p>"+escape(COST)+"</p>"]
    for note,(title,header,rows) in sections(data):
        parts.extend(["<p>"+escape(note)+"</p>",table(header,rows,title)])
    for line in (BUILDS,TAIL,BOUND):
        parts.append("<p>"+escape(line)+"</p>")
    parts.extend(details(data,table))
    return "".join(parts)+"</section>"


def markdown(data):
    lines=["","## "+TITLE,""," · ".join(f"[{f}]({f})" for f in FILES),"",SCOPE,"",COST,""]
    for note,(title,header,rows) in sections(data):
        lines.extend([note,"","### "+title,"","| "+" | ".join(header)+" |","|"+"---|"*len(header)])
        lines.extend("| "+" | ".join(r)+" |" for r in rows)
        lines.append("")
    return lines+[BUILDS,"",TAIL,"",BOUND,""]
