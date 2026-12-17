"""Read timing bands, within-block contrasts and unpooled retry evidence."""
from collections import defaultdict
from html import escape

import retry_phase_archive as ev


FILES=("offset-cells.csv","offset-ops.csv","offset-rounds.csv","offset-deltas.csv")
POLICY=ev.rules.PROFILE
METHOD=("Each round started five clients on unprotected IPv4 loopback with a separate reference socket per client. "
        "The reference checked a warm GET, withheld one reply, acknowledged the identical retry and checked a "
        "recovery GET. Blocks cover all six orders of the three offsets. Submission order rotates between "
        "blocks and stays fixed within each block. All 90 first arrivals met the 50 ms offset window.")
STARTUP=("Dispatch offsets use each client’s own READY. Setup spans driver task entry to the reader’s "
         "READY timestamp. Process creation time was not captured. Tasks started in submission order in nine of "
         "18 rounds. In round 6 aiocoap took 1,319.462 ms to reach READY and the five READY times "
         "spanned 1,272.852 ms. In round 7 four clients dispatched the loss request before the last "
         "READY. All five were ready before any driver finished its exit checks. Startup load varied.")
EXPECT=("The offset starts at the reader thread’s READY timestamp. Service runs from dispatch to the reader’s "
         "receipt of the client result, including IPC. Keep ordinary GETs within 100 ms. The loss case allows 6 s and requires "
         "at least 1.9 s between the first request and retry. These local budgets do not establish RFC compliance. "
         )
MEASURE=EXPECT+("Both warm and recovery requests completed within budget in all 90 cells.")
MAIN=("Go exceeded 6 s in all six trials at 1,750 ms. In each case the retry itself arrived after the "
      "service deadline. All 270 challenge bodies matched, including the late results. All other loss "
      "observations met the budget. The six misses remain eligible for timing analysis.")
BANDS=("For each group of six, counts show retries received within 150 ms of 4 s or 8 s after READY. "
       "The band clock starts before service. A match describes timing only.")
DELTA=("Each difference is the service time at 2,500 ms minus the service time at 500 ms within one block. "
       "The frozen comparison asks whether every difference is at least +1,000 ms. Meeting it means "
       "a consistently longer delay at the later offset. The middle offset is reported separately.")
LIMIT=("Only Go met the six-difference criterion. The pattern agrees with the default four-second "
       "expiration checker in the pinned Go source. Individual delay draws, wakeups and the exact "
       "phase of the timer were not observed. READY is an external reference. These short trials "
       "cannot determine why the long-running trials missed their deadlines.")
PILOTS=("Two five-client pilots are excluded from the 90 cells. The first lost the reader timestamp "
        "in its single round. Its five cells remain PARTIAL. Before the full run we corrected "
        "an imbalance in the proposed rotation. "
        "The revised pilot met the offset conditions, but neither pilot contributes to the comparisons.")
COST=("The client process readings span all three exchanges and the wait before dispatch. Reference "
      "deltas cover all five drivers and setup together. They cannot price one request. Read the "
      "sample spans, private bytes and working set in the exports. Worker CPU advanced by one "
      "15.625 ms tick in ten full cells. No tick in 80 cells leaves CPU cost unresolved. No ranking.")


def ms(n):
    return f"{n/1e6:,.3f}"


def trials(data,entry):
    for r,d,round_,c in ev.index(data,ev.checked(data)):
        src=d["plan"]["inputs"]
        name=r["actor"]
        key=r["run"]
        trial=ev.NAMES[ev.KEYS.index(key)]
        images={name:f'{src["versions"][name]} · worker {c["identity"]["image"]} · '
                     f'launcher {src["info"]["binaries"][name]}'}
        outcome=(f'{ms(r["service_ns"])} ms from drop dispatch to result. '
                 +("Late before retry receipt. " if r["status"]=="FAIL" else "")
                 +"Verified three GET bodies, including retry and recovery.")
        if key=="pilot":
            outcome+=" Reader receipt time unavailable."
        else:
            outcome+=f' Retry at {ms(r["ready_retry_ns"])} ms from READY.'
        if name=="aiocoap":
            images[name]+=" · package "+src["info"]["package_sha256"]
        row=entry(ev.LABEL,POLICY["id"],"client",name,"",trial+f' · {r["offset_ms"]} ms',
                    r["status"],outcome,r["pointer"],suite=src["original_suite"],core=src["original_core"],
                    collector=src["info"]["suite"],refs=["RFC 7252 §§4.2, 4.4, 5.8.1"],
                    obligation=METHOD if key=="full" else PILOTS,expected=EXPECT if key!="pilot" else "Verify warm, drop and recovery. No offset grade without a reader timestamp.",
                    oracle="retry_phase_replay · exact ACK, challenge, retry, owner and result",stimulus="injected",
                    sample=f'Round {r["index"]} · block {r["block"]} · submission {r["client_index"]+1}',
                    evidence=f'{key}/round-{r["index"]:02}.json · seed {round_["seed"]} · '
                             f'plan {ev.PINS[key][0]} · terminal {ev.PINS[key][1]}',
                    limits=POLICY["limits"]+" Driver task start recorded. Process creation timestamp unavailable. "+r.get("reason",""),images=images)
        row["client_build"]=src["info"]["package_sha256"] if name=="aiocoap" else c["identity"]["image"]
        yield row


def grouped(rows):
    groups=defaultdict(list)
    for r in rows:
        if r["run"]=="full":
            groups[r["actor"],r["offset_ms"]].append(r)
    return groups


def tables(rows):
    groups=grouped(rows)
    matrix=[]
    for name in ev.rules.ACTORS:
        cells=[]
        for delay in ev.rules.OFFSETS:
            rr=groups[name,delay]
            values=[r["service_ns"] for r in rr]
            cells.append(f'{ms(min(values))}–{ms(max(values))} · {sum("drop" in r["misses"] for r in rr)}/6')
        matrix.append([name,*cells])
    yield ("Drop service range (ms) · late / six",["Client","500 ms offset","1,750 ms offset","2,500 ms offset"],matrix)
    band=[]
    for name in ev.rules.ACTORS:
        for delay in ev.rules.OFFSETS:
            rr=groups[name,delay]
            band.append([name,str(delay),*[str(sum(r["band_s"]==s for r in rr)) for s in (4,8,None)],
                         ms(max(r["receipt_slip_ns"] for r in rr))])
    yield ("Retry arrival from READY · counts by band",
           ["Client","Offset (ms)","Near 4 s","Near 8 s","Outside both","Max first arrival slip (ms)"],band)
    diffs=list(ev.differences(rows))
    matrix=[]
    for name in ev.rules.ACTORS:
        rr=[r for r in diffs if r["client"]==name]
        matrix.append([name,*[ms(r["delta_ns"]) for r in rr],rr[0]["all_six"]])
    yield ("Within-block service differences (ms)",["Client",*[f"Block {i}" for i in range(6)],"All ≥1,000 ms"],matrix)


def exports(data,csv_text):
    rows=ev.checked(data)
    return {f:csv_text(list(records)) for f,records in zip(FILES,
            (ev.cell_rows(data,rows),ev.ops(data,rows),ev.rounds(data),ev.differences(rows)),strict=True)}


def render(data,table):
    rows=ev.checked(data)
    parts=['<section id="retry-offset"><h2>Retry timing by dispatch offset</h2>',
           "<p>"+" · ".join(f'<a href="{f}">{f}</a>' for f in FILES)+"</p>"]
    for s in (MAIN,METHOD,STARTUP,PILOTS):
        parts.append("<p>"+escape(s)+"</p>")
    for text,(title,head,body) in zip((MEASURE,BANDS,DELTA),tables(rows),strict=True):
        parts.append("<p>"+escape(text)+"</p>"+table(head,body,title))
    parts.append("<p>"+escape(LIMIT)+"</p><p>"+escape(COST)+"</p>")
    for name in ev.rules.ACTORS:
        body=[[str(r["block"]),str(r["index"]),str(r["offset_ms"]),ms(r["setup_ns"]),ms(r["service_ns"]),
               ms(r["gap_ns"]),ms(r["ready_retry_ns"]),ms(r["recovery_ns"]),r["status"],r["pointer"]]
              for r in rows if r["run"]=="full" and r["actor"]==name]
        head=["Block","Round","Offset","Setup","Drop service","Retry gap","Retry from READY","Recovery","Grade","Record path"]
        parts.append("<details><summary>"+escape(name)+" · 18 planned positions</summary>"+
                     table(head,body,name+" · all times in ms")+"</details>")
    return "".join(parts)+"</section>"


def markdown(data):
    lines=["","## Retry timing by dispatch offset",""," · ".join(f"[{f}]({f})" for f in FILES),""]
    for s in (MAIN,METHOD,STARTUP,PILOTS):
        lines.extend([s,""])
    for note,(title,head,rows) in zip((MEASURE,BANDS,DELTA),tables(ev.checked(data)),strict=True):
        lines.extend([note,"","### "+title,"","| "+" | ".join(head)+" |","|"+"---|"*len(head)])
        lines.extend("| "+" | ".join(r)+" |" for r in rows)
        lines.append("")
    return lines+[LIMIT,"",COST,""]
