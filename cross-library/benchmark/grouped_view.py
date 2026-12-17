"""Compare widths within each client capture and keep interval-only evidence explicit."""
from collections import defaultdict
from html import escape
from math import ceil
from statistics import median

import grouped_replay as ev

ROOT="#/groups/rows/"
FILES=("group-windows.csv","group-reads.csv","group-order.csv","group-storage.csv")
METHOD=("Windows IPv4 loopback. One Coaptic load process and one async Coaptic server. Each window follows "
        "32 warmups and at least one second idle with 800 complete CON reads at a nominal 400 reads/s. "
        "The client uses spin polling. Within a group two or four reads share a due time on "
        "distinct local sockets. All groups in a window target one server. Protected groups share an "
        "association. The client verifies bodies. No independent per-read wire record accompanies this timing.")
SCALE=("Compare widths within one row. A serial release comes every 2.5 ms. The same offered rate gives "
       "groups of two a 5 ms period and groups of four a 10 ms period. Client capacity, dispatch pattern "
       "and group period all change with width. The configured device and service profiles differ. "
       "No capacity limit, saturation point or cross-library ranking follows.")
RATE=("Serial, two-wide and four-wide windows schedule the last start at 1,997.5, 1,995 and 1,990 ms. "
      "The observed rate divides 800 by elapsed time through the last completion. The missing final interval "
      "varies with width. Higher rates on this measure alone do not establish higher throughput.")
ORDER=("Within each capture, service p99 rose in all 16 adjacent comparisons of four-wide against serial. "
       "Scheduled p99 also rose in all 16 such comparisons with the instrumented client. The two-wide "
       "comparisons went both ways. Widths two and four belong to different profiles.")
NOISE=("Each arm has four windows across ABBA and BAAB for a given setting. A denotes serial and B denotes grouped. "
       "Cells show the median and full range of the four window p99 values. Each p99 uses the nearest rank. "
       "The order export retains both adjacent contrasts and repeated-arm differences per order. "
       "The four windows do not support a population confidence interval or a causal attribution.")
PAIRING=("The first client saved aggregate start delays and individual service times. Its late finish count "
         "is bounded between 1 and 165 across 51,200 reads. All possible misses were serial. Record 45 accounts "
         "for 1 to 161 possible late finishes. No dispatch index or individual delay is imputed. "
         "The later client paired delay and service by read. Its timing allocation grew from 6,400 to 19,200 B "
         "and pending call metadata from 288 to 352 B. The server executable stayed the same. "
         "There is no isolated estimate of instrumentation time.")
LATE=("Every measured read started after its due time. One start per capture was at least a full period late. "
      "In the later 51,200 reads, three finishes from two releases reached the next group boundary. One had already "
      "started a full period late. A fixed 2.5 ms reference would count 28 finishes, zero serial, 12 at width two "
      "and 16 at width four. That sensitivity "
      "check does not change the original criterion. No service reached its group period or the one-second deadline. "
      "Two completions in record 123 (later window 59) were logged out of dispatch order.")
LIMIT=("This is a historical load diagnostic. There is no declared practical improvement margin. "
       "Each capture has 56 of 64 windows below 20 CPU ticks on each side. The exports retain raw ticks "
       "and cycles per completed read. CPU time per read is blank below this resolution floor. RSS, private bytes and peak "
       "working set overlap. App storage includes the adapter and scratch. Blank resource entries are unknown. "
       "Reported storage components may overlap. Do not add them.")
UNITS=("Table durations are in microseconds. A finish one full group period after the due time "
       "already counts as late. Service excludes dispatch delay. Scheduled duration includes it. "
       "Each late count covers 3,200 reads in that arm and row. The last two tables repeat the same late "
       "finishes. They are counted once. Record numbers refer to the trial finder and window export.")


def title(sp):
    return f'{sp["profile"]} · {sp["size"]:,} B · {sp["security"]}'


def late(r):
    return str(r["late"]) if r["late"] is not None else f'{r["late_low"]}–{r["late_high"]} possible'


def revisions(event):
    if not event["pointer"].startswith(ROOT):
        return {}
    return dict(client=[ev.CORE,event["base_suite"]],server=[ev.CORE,ev.ORIGINAL])


def trials(data,entry):
    for i,r in enumerate(data["rows"]):
        sp=r["case"]
        key=r["run"]
        source=data["inputs"][key]
        mode=ev.LABELS[key]
        profile=title(sp)+f' · width {sp["width"]}'
        actual=(f'{r["verified"]} verified. Service p99 {r["service"]["p99"]/1000:,.1f} µs. '
                f'Starts ≥ one period late {r["starts_at_least_one_period_late"]}. Late finishes {late(r)}.')
        if r["scheduled"]:
            actual+=f' Scheduled p99 {r["scheduled"]["p99"]/1000:,.1f} µs.'
        refs=["7252/4.7","7252/5.8.1"]
        if sp["size"]>1024:
            refs.append("7959/2.4")
        if sp["security"]=="oscore":
            refs.append("8613/8.4")
        item=entry(mode,"GROUP-"+str(sp["size"])+"-"+sp["security"],"pair","coaptic","coaptic",
                   profile,r["comparison_verdict"],actual,ROOT+str(i),suite=source["runner"],base_suite=source["client_build"],
                   core=ev.CORE,refs=refs,obligation=METHOD+" Fixed order, no randomized seed.",
                   sample=f'Record {i} · {sp["order"]} · slot {sp["slot"]} · {r["period_ns"]/1e6:g} ms period',
                   expected="Verify all reads within one second of dispatch. Count starts and finishes ≥ one period from due.",
                   oracle="group_control.verify · native_diagnostic.paired_completions where available",
                   limits=LIMIT+" "+SCALE+" "+PAIRING,
                   evidence=r["origin"]+" · canonical SHA-256 "+r["receipt"]+" · group-reads.csv")
        item.update(identities=f'Client build {source["client_build"]} · image {source["client"]} · '
                    f'server build {source["server_build"]} · image {source["server"]}')
        yield item


def windows(data):
    for i,row in enumerate(data["rows"]):
        src=data["inputs"][row["run"]]
        out=dict(record=i,pointer=ROOT+str(i),**row["case"])
        for key in ("runner","core","client_build","server_build","client","server"):
            out["source_"+key]=src[key]
        for k,v in row.items():
            if k not in ("case","stream","ledger","client_storage","service","scheduled","dispatch",
                         "phases","client","server"):
                out[k]=" ".join(map(str,v)) if isinstance(v,list) else v
        for section in ("client","server","phases","service","scheduled","dispatch"):
            values=row[section]
            if values is None:
                values=dict.fromkeys(row["service"])
            for key,value in values.items():
                unit="_ns" if section in ("service","scheduled","dispatch") else "_s" if section=="phases" else ""
                out[section+"_"+key+unit]=value
        yield out


def storage(data):
    for i,r in enumerate(data["rows"]):
        for side,key in (("server","ledger"),("client","client_storage")):
            for field,value in r[key].items():
                if side=="client" or field.endswith("_bytes") or field in ("calls","associations","routes","deferred","dedup",
                        "security_requests","populated_routes","observe","rx_body_slots","tx_body_slots","rx_slots","tx_slots"):
                    yield dict(record=i,endpoint=side,field=field,value=value,known=value is not None,
                               pointer=f"{ROOT}{i}/{key}/{field}")


def exports(data,csv_text):
    tables=(windows(data),ev.samples(data),ev.contrasts(data),storage(data))
    return {name:csv_text(list(body)) for name,body in zip(FILES,tables,strict=True)}


def summary(data,run,metric):
    by=defaultdict(lambda:defaultdict(list))
    for row in data["rows"]:
        if row["run"]==run:
            by[title(row["case"])][row["case"]["width"]].append(row)
    for name,groups in by.items():
        width=max(groups)
        serial,group=groups[1],groups[width]
        def values(rows):
            return [r[metric]["p99"]/1000 for r in rows]
        def total(rows):
            if run==ev.NEW:
                return str(sum(r["late"] for r in rows))
            return "–".join(str(sum(r[k] for r in rows)) for k in ("late_low","late_high"))
        yield name,width,values(serial),values(group),total(serial),total(group)


def band(x):
    return f"{median(x):,.1f} [{min(x):,.1f}–{max(x):,.1f}]"


PANELS={(ev.OLD,"service"):"Original client · service p99",
        (ev.NEW,"service"):"Instrumented client · service p99",
        (ev.NEW,"scheduled"):"Instrumented client · scheduled p99"}


def panels(data):
    for (run,metric),caption in PANELS.items():
        label="Late bounds" if run==ev.OLD else "Late finishes"
        yield caption,["Profile · body · security","Group width","Serial µs","Grouped µs",
                       label+" · serial",label+" · grouped"],list(summary(data,run,metric))


def late_rows(data):
    for s in ev.samples(data):
        if s["late"]:
            i=s["record"]
            r=data["rows"][i]
            yield [str(i),title(r["case"]),str(s["dispatch"]),str(s["lane"]),
                   *[f'{n/1000:,.1f}' for n in (s["delay_ns"],s["service_ns"],
                      s["finish_from_due_ns"],r["period_ns"],s["finish_from_due_ns"]-r["period_ns"])]]


LATE_HEAD=["Record","Setting","Dispatch","Lane","Delay µs","Service µs","Scheduled µs","Period µs","Over µs"]


def arm_detail(data,run,metric,name,width):
    records=[]
    for i,r in enumerate(data["rows"]):
        if r["run"]==run and title(r["case"])==name and r["case"]["width"]==width:
            sp=r["case"]
            records.append(f'<li>Record {i} · {sp["order"]} slot {sp["slot"]} · '
                           f'{r[metric]["p99"]/1000:,.1f} µs · late finishes {late(r)}</li>')
    return f'<details><summary>Window records<span class="sr"> · {escape(name)} · width {width} · {PANELS[run,metric]}</span></summary><ul>'+"".join(records)+'</ul></details>'


def render(data,table):
    sections=list(panels(data))
    maximum=ceil(max(max(*a,*b) for _,_,rows in sections for _,_,a,b,_,_ in rows)/500)*500
    def bar(values):
        return (band(values)+f'<meter aria-hidden="true" min="0" max="{maximum}" value="{median(values)}" '
                'style="width:11rem;display:block"></meter>')
    out=['<section id="group-width"><h2>Concurrent reads at a fixed offered rate</h2>',
         "<p>"+" · ".join(f'<a href="{f}">{f}</a>' for f in FILES)+"</p>",
         *[f"<p>{escape(s)}</p>" for s in (METHOD,SCALE,RATE,PAIRING,LATE)],
         table(LATE_HEAD,list(late_rows(data)),"Three late reads · instrumented client · zero-based indices"),
         f"<p>{escape(ORDER)}</p><p>{escape(NOISE)}</p><p>{escape(UNITS)} Bars show medians from zero to {maximum:,} µs.</p>"]
    for (name,headers,rows),(run,metric) in zip(sections,PANELS,strict=True):
        out.append(table(headers,[[escape(label),str(width),
                                   bar(a)+arm_detail(data,run,metric,label,1),
                                   bar(b)+arm_detail(data,run,metric,label,width),lo,hi]
                                  for label,width,a,b,lo,hi in rows],name))
    return "".join(out)+f"<p>{escape(LIMIT)}</p></section>"


def markdown(data):
    out=["","## Concurrent reads at a fixed offered rate","",
         " · ".join(f"[{f}]({f})" for f in FILES),"",METHOD,"",SCALE,"",RATE,"",PAIRING,"",LATE,""]
    def table(headers,rows):
        out.extend(["| "+" | ".join(headers)+" |","|"+"---|"*len(headers)])
        out.extend("| "+" | ".join(row)+" |" for row in rows)
        out.append("")
    table(LATE_HEAD,late_rows(data))
    out.extend([ORDER,"",NOISE,"",UNITS,""])
    for name,headers,rows in panels(data):
        out.extend(["### "+name,""])
        table(headers,([label,str(width),band(a),band(b),lo,hi] for label,width,a,b,lo,hi in rows))
    return out+[LIMIT,""]
