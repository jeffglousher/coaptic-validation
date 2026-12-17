"""Display the early serial windows without attributing a dispatch delay to the server."""
from collections import defaultdict
from html import escape
from statistics import median

import early_serial as ev

FILES=("early-windows.csv","early-samples.csv","early-storage.csv","early-preflights.csv","early-comparisons.csv")
TITLE="Earlier serial timings"
METHOD=("Windows IPv4 loopback. One Coaptic client scheduled confirmable GETs to one server at 400 reads/s. "
        "Each of 96 windows had 32 warmups, an idle interval, then 1,600 measured reads. "
        "The 64 B and 4,096 B bodies used one and four data requests per read respectively. "
        "The fixture requested separate CON for OSCORE and piggybacked responses for unprotected reads. "
        "The client verified payloads and observed consistent packet totals. There is no independent trace of every measured exchange.")
ORDER=("Records 0–31 and 32–63 each used ABBA then BAAB, where A requested Coaptic async and B libcoap. "
       "Records 64–95 rotated four modes in orders ABDC, BCAD, CDBA and DACB. "
       "There A requested Coaptic async, B Coaptic mio, C libcoap and D libcoap with a handler response. "
       "These last two requests used the same C executable. It emitted no startup resource ledger. "
       "Neither requested libcoap mode can be independently confirmed.")
DEADLINE=("Dispatch delay is measured from the scheduled start. Service runs from admission before send through client verification. "
          "A finish at least 2.5 ms from the scheduled start is late for this screen. "
          "All reads started after their due time. No service reached 2.5 ms or the separate one-second limit. "
          "In the first 51,200 reads the total, maximum and count of late starts bound late finishes to 2–1,118. "
          "Individual delays are unavailable there. The next 51,200 had 11 late finishes, seven already late at dispatch. "
          "The last 51,200 had seven, three already late at dispatch.")
CLUSTER=("Record 36, 64 B OSCORE on Coaptic async, accounts for six late finishes at dispatch indices "
         "608, 614, 616, 618, 633 and 678. Three already had delays of at least 2.5 ms. The largest service "
         "in the window was 687.3 µs. The observations do not identify a scheduling or endpoint cause.")
COST=("Each cell summarizes four windows. Times show the median and range of the four nearest-rank service p99s "
      "in µs. Late counts cover all 6,400 reads in the row. Cycle counts are medians per verified read for the two processes. "
      "The counter interval includes the ready/run and measured/report gates. Idle and startup are separate. "
      "70 client windows and 77 server windows fall below the 20-unit CPU reporting floor. Their CPU times per read "
      "are blank in the export. One unit is 15.625 ms in this screen. Private bytes, working set and peak overlap. "
      "App storage includes subcomponents. Missing C storage is unknown.")
LIMIT=("These are historical diagnostics. The earlier service-only client reserved 12,800 B for timing, "
       "the paired clients 38,400 B. The core and harness also changed. The later client and Coaptic server "
       "image hashes match the earlier grouped controls at ff4ca7b and f151f40 respectively. "
       "The C binary has a separate supplied build receipt. No measured instrumentation cost, practical margin, "
       "CPU ranking or qualification follows.")
ACK=("Separate preflight checks reported 32 reads each in 16 ACK summaries and eight dispatch summaries. "
     "Four summaries occur twice within those 24. All 24 match the same positions in the later native controls "
     "on different server images. There are 20 distinct exact summaries among the first 24 and 22 distinct "
     "exact summaries among all 60. The scripts used coaptic and coaptic-async for the same requested mode. "
     "Treating those two names as aliases leaves 18 distinct summaries in either set. Equal counters alone "
     "cannot establish that the runs were independent or copied. Join matching_later_indices and equivalent_later to the global preflight column of rotation-preflights.csv. Only timing streams were checked "
     "for exact duplication across 352 windows. All 352 service streams and 256 delay streams were distinct.")
HEAD=["Requested server","Body","Protection","Service p99 µs","Late finishes","Client cycles/read","Server cycles/read","Records"]


def revisions(event):
    if not event["pointer"].startswith(ev.ROOT):
        return {}
    client=[event["coaptic_core"],event["client_build"]]
    if event["server"]=="libcoap":
        server=[ev.later.C,ev.FIXTURE]
    else:
        server=[event["coaptic_core"],ev.FIRST if event["coaptic_core"]==ev.CORE else ev.group.ORIGINAL]
    return dict(client=client,server=server)


def attribution(data,r):
    source=data["inputs"][r["run"]]
    c=r["actor"]=="libcoap"
    return dict(runner=source["runner"],reported_build_suite=source["reported_build_suite"],
                client_revision=source["core"],client_build=source["client_build"],client_image=source["client"],
                server_revision=ev.later.C if c else source["core"],
                server_build=ev.FIXTURE if c else source["server_build"],
                server_image=source["libcoap" if c else "server"])


def late_text(rows):
    if rows[0]["late"] is not None:
        return str(sum(r["late"] for r in rows))
    lo,hi=(sum(r[key] for r in rows) for key in ("late_low","late_high"))
    return str(lo) if lo==hi else f"{lo:,}–{hi:,} possible"


def trials(data,entry):
    for i,row in enumerate(data["rows"]):
        origin=attribution(data,row)
        c=row["case"]
        profile=f'{c["server"]} · {c["bytes"]:,} B · {c["security"]} · {c["exchange"]}'
        result=(f'{row["verified"]:,} verified. Service p99 {row["service"]["p99"]/1000:,.1f} µs. '
                f'Late starts of at least one period {row["starts_at_least_one_period_late"]}. '
                f'Late finishes {late_text([row])}.')
        item=entry(ev.TITLES[row["run"]],"SERIAL-CON-GET","pair","coaptic",row["actor"],profile,"UNRANKED",
                   result,ev.ROOT+str(i),suite=origin["runner"],base_suite=origin["reported_build_suite"],
                   core=origin["client_revision"],refs=["7252/5.8.1"]+(["7959/2.4"] if c["bytes"]>64 else [])
                   +(["8613/8"] if c["security"]=="oscore" else []),obligation=METHOD,
                   expected="Check each body within one second of dispatch. Count late starts and finishes separately.",
                   oracle="host_control.regrade, check_paired_host.verify, check_dispatch.check, early_serial.window",
                   sample=f'Record {i} · {c["order"]} slot {c["slot"]} · fixed schedule, no random seed',
                   limits=ORDER+" "+LIMIT,evidence=row["origin"]+" · canonical row SHA-256 "+row["receipt"]+" · "+FILES[1])
        item.update(client_build=origin["client_build"],
                    identities=f'Client core {origin["client_revision"]} · client fixture {origin["client_build"]} · image {origin["client_image"]} · '
                    f'server {origin["server_revision"]} · image {origin["server_image"]} · '
                    f'server fixture {origin["server_build"]} · reported build suite {origin["reported_build_suite"]}')
        yield item


def windows(data):
    for i,row in enumerate(data["rows"]):
        c=row["case"]
        out=dict(record=i,pointer=ev.ROOT+str(i),**attribution(data,row),
                 **{k:c[k] for k in ("bytes","security","exchange","order","slot","server")})
        for k,v in row.items():
            if not isinstance(v,(dict,list)) and k not in ("ledger","dispatch","scheduled"):
                out[k]=v
        for field in ("service","scheduled","dispatch","client","server","phases"):
            stats=row[field]
            suffix="_s" if field=="phases" else "_ns" if field in ("service","scheduled","dispatch") else ""
            for k in (row["service"] if stats is None else stats):
                out[field+"_"+k+suffix]=stats[k] if stats is not None else None
        yield out


def storage(data):
    for i,row in enumerate(data["rows"]):
        for side,key in (("client","client_storage"),("server","ledger")):
            for name,value in (row[key] or {"ledger":None}).items():
                yield dict(record=i,endpoint=side,field=name,value=value,known=value is not None,
                           pointer=ev.ROOT+str(i)+"/"+key+("/"+name if row[key] else ""))


def proofs(data):
    for i,r in enumerate(data["preflights"]):
        yield dict(preflight=i,pointer=f"#/early_serial/preflights/{i}",**{k:v for k,v in r.items() if k!="wire"},**r["wire"])


def comparisons(data):
    for i,r in enumerate(data["comparisons"]):
        yield dict(pointer=f"#/early_serial/comparisons/{i}",run=r["run"],case=r["case"],
                   original_verdict=r["summary"]["status"],record_numbers=r["windows"],origin=r["origin"],
                   original_summary_pointer=f"#/early_serial/comparisons/{i}/summary",
                   comparison_verdict="UNRANKED")


def compare_rows(data):
    for r in data["comparisons"]:
        yield [ev.TITLES[r["run"]],r["case"],r["summary"]["status"],", ".join(map(str,r["windows"]))]


GRADES=["Campaign","Original case","Original verdict","Records"]
HISTORY=("All 96 measurement windows completed. The eight original CPU comparisons retained PARTIAL verdicts. "
         "The last campaign had no such comparison grade. The historical CPU estimates remain under each "
         "comparison’s summary in the canonical record, including readings below today’s reporting floor. "
         "None of these windows qualifies for a ranking.")


def exports(data,csv_text):
    return {file:csv_text(list(rows)) for file,rows in zip(FILES,
            (windows(data),ev.samples(data),storage(data),proofs(data),comparisons(data)),strict=True)}


def panel(data,name,html=False):
    by=defaultdict(list)
    for i,row in enumerate(data["rows"]):
        c=row["case"]
        if row["run"]==name:
            by[c["bytes"],c["security"],c["server"]].append((i,row))
    for (body,security,mode),members in by.items():
        rows=[r for _,r in members]
        vals=[r["service"]["p99"]/1000 for r in rows]
        band=f"{median(vals):,.1f} ({min(vals):,.1f}–{max(vals):,.1f})"
        ids=", ".join(str(i) for i,_ in members)
        if html:
            detail="".join(f'<li>Record {i} · {r["case"]["order"]} slot {r["case"]["slot"]} · '
                           f'p99 {r["service"]["p99"]/1000:,.1f} µs · late finishes {late_text([r])}</li>'
                           for i,r in members)
            ids=(f'<details><summary>{ids}<span class="sr"> · {escape(ev.TITLES[name])} · '
                 f'{escape(mode)} · {body} B · {security}</span></summary><ul>{detail}</ul></details>')
        yield [escape(mode),f"{body:,} B",security,band,late_text(rows),
               *[f'{median(r[s]["cycles_per_read"] for r in rows):,.1f}' for s in ("client","server")],ids]


def render(data,table):
    links=" · ".join(f'<a href="{f}">{f}</a>' for f in FILES)
    links+=' · <a href="rotation-preflights.csv">rotation-preflights.csv</a>'
    out=[f'<section id="early-serial"><h2>{TITLE}</h2><p>{links}</p>']
    out.extend(f"<p>{escape(p)}</p>" for p in (METHOD,ORDER,DEADLINE,CLUSTER,COST))
    for name,title in ev.TITLES.items():
        out.append(table(HEAD,list(panel(data,name,True)),title))
    out.extend([f"<p>{escape(HISTORY)}</p>",table(GRADES,list(compare_rows(data)),"Original comparisons")])
    return "".join(out)+f"<p>{escape(LIMIT)}</p><p>{escape(ACK)}</p></section>"


def markdown(data):
    yield from ["","## "+TITLE,""," · ".join(f"[{f}]({f})" for f in (*FILES,"rotation-preflights.csv")),"",METHOD,"",ORDER,"",
                DEADLINE,"",CLUSTER,"",COST,""]
    for name,title in ev.TITLES.items():
        yield from ["### "+title,"","| "+" | ".join(HEAD)+" |","|"+"---|"*len(HEAD)]
        for row in panel(data,name):
            yield "| "+" | ".join(row)+" |"
        yield ""
    yield from [HISTORY,"","| "+" | ".join(GRADES)+" |","|"+"---|"*len(GRADES)]
    for row in compare_rows(data):
        yield "| "+" | ".join(row)+" |"
    yield from ["",LIMIT,"",ACK,""]
