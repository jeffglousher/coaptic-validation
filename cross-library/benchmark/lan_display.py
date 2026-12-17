"""Show the historical PC-to-ESP32 campaigns without comparing unlike clocks."""
from html import escape

import physical_lan as lan


SCOPE = ("One Windows PC and one ESP32 running the ESP-IDF port of libcoap 4.3.5~8 on the same "
         "unprotected IPv4 Ethernet LAN. Only C served requests. A and B were management controls. "
         "Both trials reference the same firmware and share a run identifier. The identifier cannot "
         "distinguish deployments. This private replay supplies no new acquisition, cloud, routed, reverse "
         "endpoint, protected CoAP, Bluetooth throughput or current product qualification evidence.")
CLOCK = ("The direct client used aiocoap only as a codec. Its clock includes encoding, socket I/O, "
         "verification and any final ACK. Direct large replies carry a fixture ETag. The Coaptic client "
         "used a loopback relay and requested 1 ms waits. Its large replies omit ETag. Both transfer a "
         "static 2,000 B body in 1,024 B and 976 B blocks. The direct client asks for Block2 from the "
         "start. The relayed client follows the server’s first block. These clocks and requests differ. "
         "No ranking or attribution to a library.")
COUNTS = ("Each path ran three serial bursts eight seconds apart. The 96 direct reads exclude six "
          "identity checks. The 72 relayed reads include 24 identity checks. Terminal counts measure "
          "handler calls. The direct 150 GETs plus 72 separate response callbacks account for 222 calls. "
          "The relayed trial had 96 GETs and 96 calls. Empty ACKs carry no useful body.")
SOURCE = ("The source at 612d0792 increments handler_calls before async dispatch in server_get. "
          "The relay source matches ee5d7ae9. Compared with a61dbdfb, direct replay additionally checks "
          "the fixture’s encoded Block2 option. Seeds come from the first request of each direct trace. "
          "The relay checks the actual token and MID sequence. The direct socket and relay’s LAN socket used connected UDP. "
          "The server bound a UDP endpoint and filtered the remote address. "
          "Sanitized traces cannot independently prove addresses or physically attest the image. "
          "Firmware identity and packet values stay in the restricted source archive.")
TAIL = ("Each series contains 24 reads, eight per burst. Median uses both middle values. "
        "Nearest-rank p95 is observation 23 of 24 in sorted order. Neither p95 nor the maximum "
        "establishes a latency bound. No independent replication or CPU comparison.")
PROBES = ("Encrypted management RTT is distinct from CoAP latency. The original nominal 30 s "
          "interval included 12 probes per direct monitor and 474 per relay monitor. One of those "
          "474 per monitor began after the host received CLEANUP. Between READY and CLEANUP receipts "
          "there were 473 whole probes per relay monitor. Six fell inside bursts and 467 outside. "
          "The original 994 outside bursts include time beyond both receipts. C also had one probe "
          "crossing readiness. Host log receipts cannot establish exact device uptime. The direct "
          "cadence cannot isolate bursts. The relayed monitor sampled about every 64 ms against a 50 ms "
          "target. Each scanner snapshot covered A, B and C together. All showed activity at those "
          "instants. Do not add snapshot counts across proxies. No causal inference.")
REBOOTS = ("Each phase contains 40 encrypted management attempts. C timed out on attempts 5–8 and "
           "replied again on attempt 9. A and B replied throughout these samples. Ordinal spacing hides "
           "reconnect delays and scheduler catch-up. The archived procedure in README.md identifies "
           "the recorded timestamps as attempt starts. Their gaps appear in lan-reboots.csv. No outage duration "
           "can be inferred. The separate deployment identity failure in each trial is outside these "
           "series. The procedure describes post-window identity probes. Each archive retains three "
           "timeout labels without packet or timing evidence for those probes. Both trials report "
           "restoration to proxy-only service.")
MEMORY = ("C reported 8-bit heap and task stack readings separately. The heap minimum at cleanup and "
          "minimum free stack reflect the device workload. Neither is library-only memory. Do not add them.")
PATHS = ("Direct socket","Coaptic via relay")


def label(r):
    return f'{r["path"]} · {r["mode"]}'


def observation(item,r):
    return (f'{r["count"]} checked bodies of {r["body"]} B. Median {r["median_ms"]:.3f} ms, '
            f'p95 {r["p95_ms"]:.3f} ms, maximum {r["max_ms"]:.3f} ms. '
            f'{item["handler_calls"]} handler calls across the trial. No peer refusals.')


def trials(items,entry):
    for i,item in enumerate(items):
        client=lan.CODEC if i==0 else "coaptic"
        client_build=item["client_build"]+(" · "+item["binary_sha256"] if i else "")
        images={client:client_build,"libcoap":item["server_build"]+" · "+item["server_source"]+
                " · "+item["package"]+" · "+item["image_pointer"]}
        source=item["evidence"]+" · section SHA256 "+item["section_sha256"]+" · archive "+item["archive_sha256"]
        for j,r in enumerate(item["reads"]):
            refs=["RFC 7252 §4.2","RFC 7252 §5.3.2","RFC 7252 §5.2.1" if r["mode"]=="piggyback" else "RFC 7252 §5.2.2"]
            if r["path"]=="large":
                refs.append("RFC 7959 §2.4")
            yield entry(lan.LABEL,item["id"],"pair",client,"libcoap",PATHS[i]+" · "+label(r),item["status"],
                        observation(item,r),f"#/lan/{i}/reads/{j}",suite=item["suite"],collector=item["source"],
                        core=item["core"],refs=refs,obligation=item["applicability"]+" "+item["procedure"],
                        expected=item["requirement"]+" Trial target · "+item["expected"],oracle=item["oracle"],
                        evidence=source+" · lan-reads.csv · lan-groups.csv · "+lan.SERVER_PATH,
                        limits=item["limits"]+" "+item["timing"]+" "+SCOPE+" "+SOURCE+" "+TAIL,
                        images=images,stimulus="Ethernet · unprotected CON GET",sample="Three bursts of eight per series")
        yield entry(lan.MONITOR,item["id"],"monitor","Encrypted device-info","","Burst RTT · "+PATHS[i],
                    item["proxy_status"],PROBES+" "+REBOOTS,f"#/lan/{i}/monitoring",
                    collector=item["source"],refs="Management observation only",obligation=item["recovery"],
                    expected="Separate management probes inside and outside verified packet bursts.",
                    oracle="lan_view.monitoring and physical_lan.monitoring",evidence=source+" · lan-monitor.csv · lan-reboots.csv",
                    limits=SCOPE+" "+item["limits"],sample="A, B and C")


def distribution(item,r):
    # One lane per burst. The complete timing list is the accessible alternative.
    samples=list(lan.selected(item,r))
    parts=['<svg width="242" height="64" viewBox="0 0 242 64" aria-hidden="true">']
    for t in range(0,21,5):
        x=12+11*t
        parts.append(f'<path stroke="#9aaeb3" d="M{x} 0v44"/>'
                     f'<text x="{x}" y="59" text-anchor="middle" font-size="12">{t}</text>')
    for s in samples:
        ms=s["elapsed_ns"]/1e6
        lan.require(0<ms<=20,"expand fixed LAN plot axis")
        parts.append(f'<circle cx="{12+11*ms:.3f}" cy="{7+15*(s["burst"]-1)}" r="3.2" '
                     'fill="#005969" fill-opacity="0.66"/>')
    parts.append('</svg><details><summary>24 readings in ms<span class="sr"> · '+
                 escape(item["id"]+" · "+label(r))+'</span></summary><ol>')
    for n in (1,2,3):
        times=", ".join(f'{s["elapsed_ns"]/1e6:.6f}' for s in samples if s["burst"]==n)
        parts.append(f'<li>Burst {n} · {times}</li>')
    return "".join(parts)+"</ol></details>"


def timeline(m,phase):
    values=m["reboots"][phase]["rtts_ns"]
    symbols=["×" if v is None else "·" for v in values]
    text=" ".join("".join(symbols[i:i+10]) for i in range(0,40,10))
    failures=", ".join(str(i+1) for i,v in enumerate(values) if v is None)
    return (f'<code aria-hidden="true" style="white-space:nowrap">{text}</code><small>'+
            ("Timeout on "+failures if failures else "All 40 replied")+"</small>")


PHASES = ("The monitor CSV covers all four stable phases. Its 3,096 during-phase observations are "
          "analyzed above. The other 1,608 observations include baseline, idle and recovery checks. "
          "Phase duration and probe spacing differ. The counts describe encrypted management calls.")


def tables(items,html):
    for i,item in enumerate(items):
        rows=[]
        for j,r in enumerate(item["reads"]):
            cells=[label(r),str(r["body"]),str(r["count"]),*(f'{r[k]:.3f}' for k in ("median_ms","p95_ms","max_ms"))]
            pointer=f"#/lan/{i}/reads/{j}"
            if html:
                cells.extend([distribution(item,r),f'<a href="matrix.json{pointer}">{pointer}</a>'])
            else:
                cells.append(pointer)
            rows.append(cells)
        yield (PATHS[i]+" · "+item["id"]+" · "+item["status"]+" for verified reads",
               ["Path · reply","Body B","Reads","Median ms","p95 ms","Max ms"]+
               (["Elapsed ms · bursts 1–3"] if html else [])+["Matrix pointer"],rows)
    rows=[]
    for i,item in enumerate(items):
        for m,original in zip(item["monitoring"],item["nominal_monitoring"],strict=True):
            burst=f'{m["burst"]} / {m["burst_ms"]:.3f}' if i else "Unresolved"
            rest=f'{m["background"]} / {m["background_ms"]:.3f}' if i else "Unresolved"
            rows.append([PATHS[i]+" · "+m["proxy"],f'{m["probes"]} / {m["during_ms"]:.3f}',
                         str(original["in_service"]),f'{m["between"]} / {m["between_ms"]:.3f}',str(original["crossing"]),
                         burst,rest,f'{m["receipt_scans"]} / {m["scans"]}',f'{m["spacing_ms"]:.3f}'])
    yield ("Management samples and median RTT · direct burst analysis NOT TESTED · relayed PARTIAL",
           ["Path · proxy","Full n / ms","Nominal n","Between receipts n / ms","Crossing readiness n","In bursts n / ms",
            "Between receipts away from bursts n / ms","Between receipts / total scans","Median spacing ms"],rows)
    rows=[]
    for i,item in enumerate(items):
        for m in item["monitoring"]:
            row=[PATHS[i]+" · "+m["proxy"]]
            for phase in ("before","idle","after"):
                v=m["other_phases"][phase]
                row.append(f'{len(v["rtts_ns"])} / {v["median_ms"]:.3f} / {v["spacing_ms"]:.3f}')
            rows.append(row)
    yield ("Other phases · samples / median RTT ms / median spacing ms",
           ["Path · proxy","Before deployment","Idle","After restoration"],rows)
    rows=[]
    for i,item in enumerate(items):
        for m in item["monitoring"]:
            row=[PATHS[i]+" · "+m["proxy"]]
            for phase in ("deploy","restore"):
                failed=[str(j+1) for j,r in enumerate(m["reboots"][phase]["rtts_ns"]) if r is None]
                row.append(timeline(m,phase) if html else (", ".join(failed) or "All 40 replied"))
            rows.append(row)
    yield ("Reboot probes · "+("× timeout, · response, ten attempts per group" if html else "timeout ordinals"),
           ["Path · proxy","Deployment","Restoration"],rows)
    yield ("Server readings · proxy C",["Path","Heap ready B","Heap minimum B","Stack reserved B","Stack minimum free B","Refusals"],
           [[PATHS[i]]+[str(item["resources"][k]) for k in ("heap_ready","heap_min","stack_reserved","stack_free","refused")]
            for i,item in enumerate(items)])


FILES=("lan-reads.csv","lan-groups.csv","lan-monitor.csv","lan-reboots.csv")
NOTES=(None,None,PROBES,PHASES,REBOOTS,MEMORY)


def render(items,table):
    parts=['<section id="lan"><h2>Physical Ethernet LAN · private archive</h2>',
           "<p>"+escape(SCOPE)+"</p><p>"+escape(CLOCK)+"</p><p>"+escape(COUNTS)+"</p>",
           '<p>'+" · ".join(f'<a href="{f}">{f}</a>' for f in FILES)+'</p>',
           '<p>'+escape(TAIL)+' In each plot, rows show successive bursts. Dots can overlap. '
           'Expand a series for all values in acquisition order.</p>']
    for (title,head,rows),note in zip(tables(items,True),NOTES,strict=True):
        if note:
            parts.append('<p>'+escape(note)+'</p>')
        parts.append(table(head,rows,title))
    parts.append("<details><summary>Source, clocks and replay limits</summary><p>"+escape(SOURCE)+"</p>")
    for item in items:
        parts.append("<h3>"+item["id"]+"</h3><p>"+escape(item["timing"]+" "+item["procedure"]+" "+item["recovery"])+
                     "</p><p>"+escape(item["oracle"]+" · "+item["evidence"])+"</p>")
    return "".join(parts)+"</details></section>"


def markdown(items):
    lines=["","## Physical Ethernet LAN · private archive","",SCOPE,"",CLOCK,"",COUNTS,"",TAIL,"",
           " · ".join(f"[{f}]({f})" for f in FILES),""]
    for (title,head,rows),note in zip(tables(items,False),NOTES,strict=True):
        if note:
            lines.extend([note,""])
        lines.extend(["### "+title,"","| "+" | ".join(head)+" |","|"+"---|"*len(head)])
        lines.extend("| "+" | ".join(r)+" |" for r in rows)
        lines.append("")
    return lines+[SOURCE,"",*(item["id"]+" · "+item["oracle"]+" · "+item["evidence"] for item in items),""]
