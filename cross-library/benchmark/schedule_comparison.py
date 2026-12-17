"""Cross-index common obligations by case, role and endpoints without pooling outcomes."""
from collections import Counter,defaultdict
from html import escape

from host_attempts import CLEAN, INITIAL, PREBUILT, ORDER, binding, key, repeats, review
from replay import require
import scope_gate as gate


FAMILIES={
    "P-BLOCK1":("Atomic uploads","Clean atomic","Terminal PUT"),
    "P-REQUEST-TAG":("Atomic uploads","Clean atomic","Overlapping clients"),
    "P-EXT-TOKEN":("Token boundaries","Token directions","Adapter recheck"),
    "P-OBSERVE":("Observe clients","Observe client repeat","Observe servers","Observe server repeat"),
    "R-CAPACITY":("Observe capacity",),
}
GAPS=("NOT TESTED","BLOCKED")
# Includes both ends of each link, the sample, profile, verdict and receipt.
RELATED_SEAL="0681a40ef42801012fc9d9d72a008a2c710a6edee969d768073412d21cab4160"
BLAME="Go client set M=1 in the second Block2 request. Server behavior remains ungraded."
FILES=("obligations.csv","related-slots.csv","host-packets.csv")
SCOPE=("The 30-case catalog defines 370 positions across five libraries. Each position keeps its case, "
       "role and direction. A local derivation uses the named role’s inputs. It exercises no network "
       "endpoint. Each run is separate. The historical register also includes other profiles and "
       "revisions. No approved exclusions or automatic credit transfer. In Find a trial and trials.csv, "
       "use Initial attempt for Initial, Five stacks for Prebuilt retry and Clean rebuild for Clean.")
REPEATS=("The initial run hit 25 Windows log locks, all with aiocoap serving. In the next attempt "
         "those positions recorded 23 passes and two Go client failures. The prebuilt retry and "
         "clean run agree on all 370 statuses and loss flags. That agreement includes 172 untested "
         "and four blocked positions. In all ten clean failures the "+BLAME+" "
         "Five stopped before the intended drop. The other five had no drop scheduled.")
TRACE=("The original 25 interrupted positions stay BLOCKED. Their 488 datagrams show 22 complete "
       "fixture exchanges and two invalid Block2 requests. The remaining server trace yields the "
       "correct 1,024 bytes from 16 blocks, but its original assembly digest is missing. Of seven "
       "planned drops in that set, six have supporting relay evidence and one was never reached. "
       "These are offline diagnostics only.")
COPY=("Each attempt has 190 nonempty packet lists. All 570 differ when socket ports are included. "
      "The overlap check compares direction and packet bytes at the same position, ignoring ports. "
      "Within each run there are 171 distinct sequences without ports. Seven groups of three "
      "positions and five groups of two share sequences. Matching elapsed milliseconds can arise "
      "from clock resolution. Neither different ports nor "
      "different durations prove independent execution. Vector checks and untested positions have no packets.")
RELATED=("The 238 links cover 45 open clean positions in five case families. They share the case, "
         "library and role. Versions, settings and guarantees can differ. Some links point to repeats, "
         "diagnostics or missing work. Four positions have both passing and failing related rows. No "
         "linked result changes a common grade. Use related-slots.csv to inspect each profile and source.")
HISTORY=("The historical register attaches 136 further trials to 95 of the original 370 positions. "
         "The summary discards NOT TESTED if another status exists. FAIL takes precedence, "
         "a single remaining status stands, and other mixtures count as PARTIAL. In 58 positions "
         "only supplemental trials passed and the original was untested. Four historical positions "
         "have both a pass and a failure. Three have a pass and a partial without a failure. "
         "Its 90 untested positions exclude nine partial and two unimplemented positions, which "
         "remain unresolved. The 113 additional profiles are outside this denominator. The older "
         "Go continuation tests reached five intended drops by continuing past an invalid M bit. "
         "Those observations leave the clean loss gaps open.")


def target(r):
    return r["case"],r["role"],r["client"] or r["server"],""


def companion(events):
    found=defaultdict(list)
    for e in events:
        if e["role"] not in ("client","server") or e["campaign"] not in FAMILIES.get(e["case"],()):
            continue
        require(e[e["role"]] in gate.VERSIONS and not (e["client"] and e["server"]),"ambiguous role link")
        found[target(e)].append(e)
    return found


def mixed(rows):
    return {"PASS","FAIL"}<={e["verdict"] for e in rows}


def label(slot):
    case,role,actor,server=slot
    if case=="S-OSCORE-KAT":
        return actor+" · "+role+" derivation inputs"
    return actor+" → "+server if server else actor+" · "+role


def compare(doc,events):
    history=doc["historical"]
    require(gate.seal(history["rows"])==gate.TRIALS,"historical schedule changed")
    runs=doc["common"]
    packets=doc["host_packets"]
    binding(doc)
    review(packets,runs)
    original={key(r):(i,r) for i,r in enumerate(history["rows"]) if r["scheduled"]}
    expected={s[:4] for s in gate.population() if s[-1]}
    require(set(original)==expected,"incomplete historical roster")
    phases={name:{key(r):r for r in runs[name]["rows"]} for name in ORDER}
    locked={r["index"]:r for r in packets[INITIAL] if "finding" in r}
    extra=companion(events)
    rows=[]
    for slot,current in phases[CLEAN].items():
        h,record=original[slot]
        initial=phases[INITIAL][slot]
        retry=phases[PREBUILT][slot]
        require(record["trials"][0]["profile"]=="Common archive" and
                sum(t["profile"]=="Common archive" for t in record["trials"])==1,"ambiguous reference")
        require(current==retry and all(phases[name][slot]["index"]==current["index"] for name in ORDER),
                "unexpected result or index drift")
        diagnostic=locked.get(initial["index"])
        if diagnostic:
            require(initial["status"]=="BLOCKED" and current["status"] in ("PASS","FAIL"),
                    "wrong interrupted position")
        links=extra.pop(slot,[])
        if links:
            require(current["status"] in GAPS,"ineligible companion")
        rows.append(dict(slot=slot,history_index=h,record=record,initial=initial,retry=retry,clean=current,
                         diagnostic=diagnostic,links=links))
    require(not extra and len(rows)==370 and sum(bool(r["links"]) for r in rows)==45 and
            sum(len(r["links"]) for r in rows)==238 and sum(mixed(r["links"]) for r in rows)==4,
            "different related profiles or grade conflict")
    require(sum(r["clean"]["status"] in GAPS for r in rows)==176
            and sum(r["clean"]["loss"]=="not reached" for r in rows)==5,"wrong unresolved population")
    verify_links(list(related(rows)))
    return rows


def verify_links(links):
    require(len({r["pointer"] for r in links})==len(links),"duplicate related evidence pointer")
    require(gate.seal(sorted(links,key=lambda r:r["pointer"]))==RELATED_SEAL,
            "changed related trial, receipt or verdict")


def purpose(r):
    c=r["clean"]
    if c["status"] in GAPS:
        return c["reason"]
    if c["loss"]=="not reached":
        return "Client failed before the intended drop. Verify recovery in a separate continuation."
    return ""


def summary(r):
    counts=Counter(v["verdict"] for v in r["links"])
    return ", ".join(f"{n} {status}" for status,n in sorted(counts.items())) or "—"


def pointer(name,r):
    return f'#/common/{name}/rows/{r["index"]}'


def obligations(doc,records):
    h=doc["historical"]
    for x in records:
        c=x["clean"]
        old=x["record"]
        i=x["initial"]
        d=x["diagnostic"] or {}
        t=old["trials"]
        role="derivation" if c["case"]=="S-OSCORE-KAT" else c["role"]
        yield dict(case=c["case"],role=role,scheduled_role=c["role"],actor=c["actor"],
                   server=c["server"],subject=label(x["slot"]),
                   original=t[0]["status"],original_drop=t[0].get("loss_injected",""),
                   historical_summary=old["status"],historical_trials=len(t),historical_pointer="#/historical/rows/"+str(x["history_index"]),
                   archive_suite=h["archive_suite"],archive_core=h["archive_core"],initial=i["status"],initial_drop=i["loss"],
                   initial_diagnostic=d.get("finding"),initial_diagnostic_drop=d.get("fault"),
                   initial_pointer=pointer(INITIAL,i),retry=x["retry"]["status"],retry_drop=x["retry"]["loss"],
                   retry_pointer=pointer(PREBUILT,x["retry"]),prebuilt_suite=doc["host"]["plan"]["suite"],
                   clean_suite=doc["common"][CLEAN]["plan"]["suite"],clean_build_core=doc["common"][CLEAN]["plan"]["core"],
                   clean=c["status"],clean_drop=c["loss"],clean_reason=c["reason"],
                   attribution=BLAME if c["status"]=="FAIL" else "",open_requirement=purpose(x),
                   pointer=pointer(CLEAN,c),related=len(x["links"]),related_outcomes=summary(x),
                   mixed_related=mixed(x["links"]),approved_exclusion=False)


def related(records):
    for x in records:
        for r in x["links"]:
            yield dict(common_pointer=pointer(CLEAN,x["clean"]),position=label(x["slot"]),
                       common_result=x["clean"]["status"],**{k:r[k] for k in
                       ("case","campaign","role","client","server","verdict","suite","coaptic_core","profile",
                        "sample","pointer","evidence")})


def traces(doc):
    for name in ORDER:
        run=doc["common"][name]
        for j,r in enumerate(doc["host_packets"][name]):
            slot=run["rows"][r["index"]]
            yield dict(campaign=name,case=slot["case"],subject=label(key(slot)),status=slot["status"],
                       recorded_loss=slot["loss"],datagrams=slot["datagrams"],elapsed_ms=r["elapsed_ms"],
                       diagnostic=r.get("finding"),diagnostic_loss=r.get("fault"),derived_body_sha256=r.get("derived_body_sha256"),
                       trace_sha256=r["trace_sha256"],wire_sha256=r["wire_sha256"],slot_pointer=pointer(name,slot),
                       source_sha256=doc["links"][name]["sha256"],source=f'results.json#/results/{r["index"]}/observed',
                       pointer=f"#/host_packets/{name}/{j}")


def exports(doc,records,csv_text):
    return {k:csv_text(list(data)) for k,data in zip(FILES,
            (obligations(doc,records),related(records),traces(doc)),strict=True)}


def overlap_table(doc):
    rows=[[a+" → "+b,str(n),str(t)] for a,b,n,t in repeats(doc["host_packets"])]
    return ("Same-position overlap per 190 packet lists",
            ["Attempts","Same direction and bytes","Also same elapsed ms"],rows)


def conflict_table(records):
    rows=[[x["slot"][0],label(x["slot"]),x["clean"]["status"],summary(x)]
          for x in records if mixed(x["links"])]
    return ("Positions with both pass and fail in separate related trials",
            ["Case","Subject","Common clean grade","Separate related rows"],rows)


def interrupted(records):
    rows=[]
    for x in records:
        d=x["diagnostic"]
        if d:
            rows.append([x["slot"][0],label(x["slot"]),str(x["initial"]["datagrams"]),
                         d["finding"],d["fault"] or "—",x["retry"]["status"]])
    return ("25 initial log locks · original grade stays BLOCKED",
            ["Case","Subject","Datagrams","Diagnostic","Diagnostic drop","Prebuilt retry"],rows)


def detail(r):
    initial=r["initial"]
    c=r["clean"]
    h=r["record"]
    context=[h["requirement"],"Initial · "+initial["reason"],
             "Prebuilt retry · "+r["retry"]["reason"],"Clean · "+c["reason"],
             pointer(CLEAN,c),"Historical register · #/historical/rows/"+str(r["history_index"])]
    if c["status"]=="FAIL":
        context.append(BLAME)
    if purpose(r):
        context.append("Still open · "+purpose(r))
    items=[]
    for event in r["links"]:
        note=" · ".join(v for v in (event["campaign"],event["profile"],event["sample"],
                         event["verdict"],event["pointer"]) if v)
        items.append("<li>"+escape(note)+"</li>")
    links=("<p>Separate evidence without grade transfer</p><ul>"+"".join(items)+"</ul>") if items else ""
    text=escape(label(r["slot"]))
    case=escape(c["case"])
    if c["role"]=="pair":
        text=('<span class="sr">client </span>'+escape(c["actor"])+
              ' <span aria-hidden="true">→</span><span class="sr"> to server </span> '+escape(c["server"]))
    return ('<details><summary><span class="sr">'+case+' · </span>'+text+"</summary><div>"+
            "<br>".join(escape(s) for s in context)+links+"</div></details>")


def slot_table(rows,table):
    result=[]
    for r in rows:
        h=r["record"]
        c=r["clean"]
        result.append([detail(r),h["trials"][0]["status"],h["status"],r["initial"]["status"],
                       r["retry"]["status"],c["status"],c["loss"] or "—",summary(r)])
    return table(["Subject","Original","Historical register","Initial","Prebuilt retry","Clean","Clean drop",
                  "Related rows"],result,rows[0]["slot"][0]+" · separate populations")


def render(doc,records,table):
    parts=['<section id="schedule"><h2>Common positions across attempts</h2>',
           "<p>"+escape(SCOPE)+"</p><p>"+escape(REPEATS)+"</p>",
           "<p>"+" · ".join(f'<a href="{f}">{f}</a>' for f in FILES)+"</p>"]
    for note,(caption,headers,rows) in ((TRACE,interrupted(records)),(COPY,overlap_table(doc)),
                                        (RELATED,conflict_table(records))):
        parts.append("<p>"+escape(note)+"</p>")
        parts.append(table(headers,[[escape(c) for c in row] for row in rows],caption))
    parts.extend(["<p>"+escape(HISTORY)+"</p>","<h3>All 370 positions</h3>",
        "<p>Open a workload, then a subject for evidence pointers. Original is the archived common trial. "
        "The historical register can include many trials. Initial, prebuilt retry and clean use "
        "the three later common attempts. Status changes alone do not establish regressions.</p>"])
    by_case=defaultdict(list)
    for r in records:
        by_case[r["slot"][0]].append(r)
    for case,group in by_case.items():
        n=sum(r["clean"]["status"] in GAPS for r in group)
        missed=sum(r["clean"]["loss"]=="not reached" for r in group)
        parts.append(f'<details><summary>{escape(case)} · {len(group)} positions · {n} untested or blocked · '
                     f'{missed} missed drops</summary>'+slot_table(group,table)+"</details>")
    return "".join(parts)+"</section>"


def markdown(doc,records):
    lines=["","## Common positions across attempts","",SCOPE,"",REPEATS,"",HISTORY,"",
           " · ".join(f"[{f}]({f})" for f in FILES),""]
    for note,(title,head,rows) in ((TRACE,interrupted(records)),(COPY,overlap_table(doc)),
                                   (RELATED,conflict_table(records))):
        lines.extend([note,"","### "+title,"","| "+" | ".join(head)+" |","|"+"---|"*len(head)])
        lines.extend("| "+" | ".join(row)+" |" for row in rows)
        lines.append("")
    return lines
