"""Display the historical overlapping client cohorts without adding repeat observations."""
from html import escape

import client_lifetime as life


FILES=("client-periods.csv","client-slots.csv","client-samples.csv")
WORK=("Each of the ten existing Historical R-SOAK client trials used one native client for 30 minutes. "
      "Each 30 s period scheduled 20 small GETs, a four-read burst, one deliberately discarded "
      "request and two recovery reads. All 16,200 results matched their independent 16-byte challenges, "
      "including 600 retries and 1,200 recovery reads. The trial grade also depends on timing and memory.")
RULE=("The frozen service budget was 100 ms or 6 s for the loss case, measured from dispatch to the "
      "reported application result. The gap between first receipt and retry had to be at least 1.9 s. "
      "Maximum dispatch slip was 1 s. Absolute steady p95 change between the first and last ten "
      "periods had to stay within 5 ms, even for a decrease. Sampled private growth after the "
      "first end sample had to stay within 8 MiB. These are profile limits, not RFC timing verdicts.")
OWNERS=("The first run probed socket ownership once, about 271 s after origin. Its aiocoap process "
        "readings belonged to the launcher. Those readings are omitted and the trial retains NOT TESTED. "
        "The second run checked the worker against the UDP port in each period. Its aiocoap counters "
        "describe that worker. Missing counters are shown as dashes. The two runs used the same "
        "client binaries with different challenge seeds and overlapping windows. The sample span runs "
        "from the first before reading to the final reading. The process CPU unit is 15.625 ms. "
        "Four native clients recorded between 1 and 15 units each in run 1 and between 55 and 119 "
        "each in run 2. No CPU, memory or latency ranking.")
RESULT=("Both Go trials exceeded the retry and absolute drift limits. Steady p95 decreased in run 1 "
        "and increased in run 2. All 29 late services were already over budget when the reference "
        "observed the retry. All were in odd periods, numbering from one. No other client missed "
        "this limit. Six late operations in run 2 started after the first nominal window ended. "
        "The gap to recovery is the time from the result of the retried read to dispatch of the next GET. "
        "There is no minimum quiet-time rule in the client profile. Read times include adapter "
        "communication and scheduling on the shared Windows host.")
SOURCE=("Source reading · The v3.6.0 Go client uses a periodic expiration check with a four-second "
        "sleep by default. The soak adapter leaves that setting unchanged. The measured pattern is "
        "consistent with that cadence. The receipts do not record expiration checks or timer draws. "
        "The odd-period split is retrospective. It changes no threshold or grade.")
SCOPE=("The intervals below run from a retry arrival to the next period’s retry arrival. They are "
       "distinct from the first-request to retry gap. Each row contains 59 intervals rounded "
       "individually to the nearest second. Both Go series fall in the 28 and 32 second columns.")


def periods(doc):
    for j,run,name,v,t,ptr,more in life.joined(doc):
        for i,(p,m) in enumerate(zip(v["periods"],t["metrics"]["epochs"],strict=True)):
            yield dict(run=j+1,client=name,trial_grade=t["status"],epoch=i+1,
                       retry_service_ns=m["retry_ns"],
                       **{k:m[k] for k in ("steady_p95_ns","max_burst_ns","retry_gap_ns","max_recovery_ns")},
                       worker_end_private_bytes=m.get("end_private"),resource_excluded=v["resource_excluded"],
                       run_probe_ns=run["probe_ns"],period_owner_check_ns=p["owner_check_ns"],
                       worker_image=v["image"],launch_image=v["launch_image"],suite=run["suite"],
                       record_sha256=run["sha256"],epoch_sha256=p["sha256"],trial=ptr,
                       pointer=f"{more}/periods/{i}",evidence=t["observations"]+"/"+str(i))


def samples(doc):
    for j,run,name,v,t,ptr,more in life.joined(doc):
        if v["resource_excluded"]:
            continue
        def record(p,at,i,key):
            return dict(run=j+1,client=name,epoch=i,position=at,offset_ns=p["at"],private_bytes=p["private"],
                        rss_bytes=p["rss"],peak_working_set_bytes=p["peak_wset"],cpu_seconds=p["cpu_seconds"],
                        ownership="once" if j==0 else "every period",trial=ptr,pointer=more+key)
        for i,period in enumerate(v["periods"]):
            for phase,p in period["samples"].items():
                yield record(p,phase,i+1,f"/periods/{i}/samples/{phase}")
        yield record(v["final"],"final",None,"/final")


def positions(doc):
    for j,run,name,v,t,ptr,more in life.joined(doc):
        previous=None
        for r in life.rows(name,v):
            repeat=r["retry_received_ns"]
            interval=repeat-previous if repeat is not None and previous is not None else None
            if repeat is not None:
                previous=repeat
            p=f'{more}/periods/{r["epoch"]-1}/timing/{(r["n"]-1)%27}'
            yield dict(run=j+1,client=name,**r,since_previous_retry_ns=interval,pointer=p)


def exports(doc,csv_text):
    return {name:csv_text(list(records(doc))) for name,records in zip(FILES,(periods,positions,samples),strict=True)}


def ms(value):
    return f"{value/1e6:,.3f}"


def summaries(doc):
    all_rows=list(life.joined(doc))
    for j,run in enumerate(doc["client_lifetime"]["runs"]):
        stats=[(v,t["metrics"]) for k,_,_,v,t,_,_ in all_rows if j==k]
        rows=[["Trial grade",*[v["status"] for v,m in stats]],
              ["Late loss-case services (of 60)",*[str(m["faults"]["retry_late"]) for v,m in stats]],
              ["Max retry service (ms)",*[ms(m["retry_max_ns"]) for v,m in stats]],
              ["Min observed retry gap (ms)",*[ms(m["retry_min_gap_ns"]) for v,m in stats]],
              ["Steady p95 first (ms)",*[ms(m["first_p95_ns"]) for v,m in stats]],
              ["Steady p95 last (ms)",*[ms(m["last_p95_ns"]) for v,m in stats]],
              ["Steady change (ms)",*[ms(m["drift_ns"]) for v,m in stats]],
              ["Burst p95 (ms)",*[ms(m["burst_p95_ns"]) for v,m in stats]],
              ["Recovery p95 (ms)",*[ms(m["recovery_p95_ns"]) for v,m in stats]],
              ["Late outside other window",*[str(v["contrast"]["late_outside_other_window"]) for v,m in stats]],
              ["Min gap to recovery (ms)",*[ms(v["contrast"]["min_recovery_gap_ns"]) for v,m in stats]],
              ["Sampled process CPU Δ (s)",*[str(m.get("cpu_seconds","—")) for v,m in stats]],
              ["CPU units",*[str(v["contrast"].get("cpu_units","—")) for v,m in stats]],
              ["Sample span (s)",*[f'{v["contrast"]["counter_span_ns"]/1e9:.6f}' if not v["resource_excluded"]
                                   else "—" for v,m in stats]],
              ["Peak private growth (KiB)",*[f'{m["peak_private_growth"]/1024:,.1f}' if not v["resource_excluded"]
                                            else "—" for v,m in stats]]]
        yield f'Run {j+1} · {run["suite"][:8]} · unprotected IPv4 loopback',["Client measure",*life.PEERS],rows
    intervals=[]
    for j,_,name,v,_,_,_ in all_rows:
        c=v["contrast"]
        bins=c["retry_intervals_s"]
        life.require(set(bins)<=set("28 29 30 31 32".split()) and sum(bins.values())==59,
                     "unreported retry intervals")
        intervals.append([f"{name} · {j+1}",*[str(bins.get(str(k),0)) for k in range(28,33)],
                          str(c["late_odd"]),str(c["late_even"])])
    yield ("Spacing of retry arrivals and count of late services",
           ["Client · run","28 s","29 s","30 s","31 s","32 s","Late odd / 30","Late even / 30"],intervals)


def notes(doc):
    seconds=doc["client_lifetime"]["nominal_overlap_ns"]/1e9
    return [WORK,RULE,OWNERS,f"The nominal 1,800 s windows overlap by {seconds:,.3f} s. "
            "Keep runs separate. The timing exports use each run’s own clock origin for event timestamps. In the CSVs, "
            "retry_received_ns is the arrival offset, retry_service_ns covers dispatch to result, and "
            "retry_gap_ns is the gap between the two arrivals. The run_probe_ns field repeats a "
            "single ownership check across periods. The harness samples send_ns just before sending "
            "the ACK and end_ns when it receives the native result.",
            RESULT,SOURCE]


def render(doc,table):
    parts=['<section id="long-clients"><h2>Long-running clients</h2>',
           "<p>"+" · ".join(f'<a href="{f}">{f}</a>' for f in FILES)+"</p>"]
    parts.extend("<p>"+escape(line)+"</p>" for line in notes(doc))
    for i,(title,head,rows) in enumerate(summaries(doc)):
        if i==2:
            parts.append("<p>"+escape(SCOPE)+"</p>")
        parts.append(table(head,rows,title))
    for j,run in enumerate(doc["client_lifetime"]["runs"]):
        rows=[]
        for i in range(60):
            values=[run["clients"][k]["periods"][i]["timing"][24] for k in life.PEERS]
            cells=[]
            for start,_,_,_,end in values:
                value=ms(end-start)
                cells.append("<strong>"+value+" · late</strong>" if end-start>life.POLICY["retry_ns"] else value)
            rows.append([str(i+1),*cells])
        title=f"Run {j+1} · Retry service in ms · limit 6,000"
        parts.append("<details><summary>"+title+"</summary>"+table(["Period",*life.PEERS],rows,title)+"</details>")
    return "".join(parts)+"</section>"


def markdown(doc):
    lines=["","## Long-running clients",""," · ".join(f"[{f}]({f})" for f in FILES),""]
    for note in notes(doc):
        lines.extend([note,""])
    for i,(title,head,rows) in enumerate(summaries(doc)):
        if i==2:
            lines.extend([SCOPE,""])
        lines.extend(["### "+title,"","| "+" | ".join(head)+" |","|"+"---|"*len(head)])
        lines.extend("| "+" | ".join(r)+" |" for r in rows)
        lines.append("")
    return lines
