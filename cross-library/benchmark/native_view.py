"""Draw historical directions, fresh trials and nested probe evidence from the same native rows."""
from html import escape
import json

import native_receipts as ev

GO_REV = "4ed141d680a666713373aed252a7d95eb6c555cb"
C_REV = "851533c3cf63d16984d370ce39d586ecb3694971"
MARKERS = ["9177-695-1", "9177-804-1", "9177-809-1", "9177-810-1"]


def pointer(i):
    return f"#/native/rows/{i}"


def direction(row):
    if row["campaign"] == ev.VECTORS:
        return "go-coap package"
    return (row["client"]+" → " if row["client"] else "")+row["server"]


def references(row):
    refs = [("RFC "+v).replace("#section-", " §").replace("#appendix-", " Appendix ") for v in row["refs"]]
    if row["campaign"] in (ev.DIRECT, ev.SETUP) or row["case"].startswith("Q-Block2"):
        refs += MARKERS
    if row["case"] == "Q-Block1 gap":
        refs += ["9177-846-1", "9177-862-1"]
    return " · ".join(refs)


def notes(row):
    data = row["details"]
    extra = []
    if data.get("configuration"):
        extra.append(data["configuration"])
    if data.get("deadline"):
        extra.append(data["deadline"])
    if data.get("retry_gaps_ns"):
        extra.append("Relay retry intervals in ns "+", ".join(map(str, data["retry_gaps_ns"])))
    if "forwarded_payload" in data:
        extra.append(f'{data["forwarded_payload"]:,} representation bytes in '
                     f'{data["content_datagram_bytes"]:,} bytes of forwarded CoAP 2.05 datagrams. '
                     'Excludes request, setup, Empty ACK, UDP and IP bytes.')
    if "response_gap_ns" in data:
        extra.append(f'Last send to report {data["response_gap_ns"]} ns')
    if "drain_ns" in data:
        extra.append(f'ACK preceded return by {data["ack_before_return_ns"]} ns. Drain {data["drain_ns"]} ns.')
    if "fragments" in data:
        extra.append("Parent setup events 0–"+str(data["observed_packets"]-1)+". Response payload indices "+
                     ", ".join(map(str,data["fragments"]))+".")
    if "indices" in data:
        extra.append("Run and pass event indices "+", ".join(map(str, data["indices"])))
    return " ".join(extra)


def evidence(row):
    src = row["source"]
    archive = ("record.json" if "receipt" in src else
               "decompressed JSON" if ".gz#" in row["evidence"] else "LF-normalized JSON")
    labels = {"archive":archive, "plan":"plan.json", "receipt":"trial file"}
    hashes = " · ".join(f"{label} SHA-256 {src[k]}" for k,label in labels.items() if k in src)
    counts = ", ".join(f'{s["operation"]} {len(s["packets"])}' for s in row["operations"])
    if row["campaign"] == ev.SETUP:
        counts = f'{row["details"]["observed_packets"]} parent setup events'
    return " · ".join(v for v in (row["evidence"], counts, hashes) if v)


def trials(doc, entry):
    for i, row in enumerate(doc["rows"]):
        client, server = row["client"], row["server"]
        role = "engine" if row["campaign"] == ev.VECTORS else "pair" if client else "server"
        source = row["source"]
        profile = row["profile"]
        item = entry(row["campaign"], row["case"], role, client or server, server if client else "", profile,
                     row["verdict"], row["actual"], pointer(i), suite=source["suite"],
                     core=source.get("cohort"), base_suite=source.get("fixture_base", ""),
                     refs=references(row), obligation=row["profile"]+". "+row["seed"]+" "+notes(row),
                     expected=row["expected"], oracle=row["oracle"], evidence=evidence(row), limits=row["limits"],
                     stimulus=row["details"].get("loss", ""), images=row["identities"], sample=row["sample"])
        yield item


def export(doc):
    for i, r in enumerate(doc["rows"]):
        s = r["source"]
        yield dict(campaign=r["campaign"], sample=r["sample"], case=r["case"], participant=direction(r),
                   profile=r["profile"], grade=r["verdict"], expected=r["expected"], observed=r["actual"],
                   limits=r["limits"], references=references(r), oracle=r["oracle"], seed=r["seed"],
                   configuration=notes(r), evidence=evidence(r), pointer=pointer(i), suite=s["suite"],
                   coaptic=s.get("cohort","") if "coaptic" in r["identities"] else "",
                   images=json.dumps(r["identities"],sort_keys=True),
                   own_events=sum(len(op["packets"]) for op in r["operations"]),
                   shared_events=r["details"].get("observed_packets",0),
                   parent_pointer=pointer(next(j for j,t in enumerate(doc["rows"]) if t["campaign"] == ev.ACTIVE
                                          and t["source"]["receipt"] == s["receipt"])) if r["campaign"] == ev.SETUP else "",
                   payload_bytes=r["details"].get("forwarded_payload",""),
                   content_datagram_bytes=r["details"].get("content_datagram_bytes",""),
                   parent=r["details"].get("parent",""), ambiguous=bool(r["details"].get("repeated_tokens")
                                                                     or r["details"].get("token_reuse")))


def findings(doc):
    rows = doc["rows"]
    data = [r for r in rows if r["campaign"] == ev.ACTIVE]
    gaps = [v/1e9 for r in data for v in r["details"].get("retry_gaps_ns", [])]
    n = sum(bool(r["details"].get("repeated_tokens")) for r in data)
    return [
        f'{len(data)} scheduled profile matches. Four short uploads reached the handler once each and were '
        'rejected as expected. Thirteen GETs delivered 2,000 bytes each. In each permanent loss trial the relay forwarded '
        '1,744 representation bytes. The Coaptic client timed out against both servers without a complete body.',
        f'{n} Coaptic downloads reused a request token. This limits request attribution. '
        f'The five observed retry intervals span {min(gaps):.3f}–{max(gaps):.3f} s at the relay. '
        'Endpoint timer settings and exponential backoff remain unverified.',
        'In the libcoap self-pair, the setup fragment lacked Size2 and ETag. The subsequent /large transfer '
        'succeeded. Three fresh libcoap processes reproduced both omissions on both fragments. '
        'Fixed probes yielded byte-identical libcoap traffic on distinct sockets. All six fragments from Coaptic carried both options. Each server supplied the first 32 bytes of its own '
        '229-byte directory. This comparison covers the tested resources and images only.',
        'Earlier Go 3.9.2 trials retain a Coaptic server exit with unknown upload effect and a missing final ACK '
        'on the first protected GET to libcoap. The application operations in the latter trial verified. '
        'All 24 separate controls saw the ACK before client return. Its earlier absence remains unexplained.',
    ]


def markdown(doc):
    rows = doc["rows"]
    lines = ["", "## Native Q-Block and OSCORE", "",
             "[Native evidence](native.csv) · [Directional tables](index.html#native)", "",
             "Windows IPv4 loopback. The five setup checks reuse parent transfers. "
             "The 16 package tests cover eight cases twice. Neither group adds endpoint executions. "
             "Compressed sources use the SHA-256 of the decompressed JSON. Direct captures identify "
             "the individual trial, plan and record separately.", ""]
    lines.extend("- "+line for line in findings(doc))
    lines.append("- "+refusal_note(doc))
    lines += ["", "| Population | Matched | Failed |", "|---|---:|---:|"]
    for label in (ev.ACTIVE,ev.SETUP,ev.DIRECT,ev.HISTORY,ev.LONG,ev.VECTORS,ev.CONTROL):
        totals = ev.Counter(r["verdict"] for r in rows if r["campaign"] == label)
        lines.append(f'| {label} | {totals["PASS"]} | {totals["FAIL"]} |')
    return lines+[""]


def refusal_note(doc):
    controls = doc["reviews"]
    n = sum(r["refused"] for r in controls)
    return (f"{n} of {len(controls)} first replies in 12 archived server trials returned 4.02. "
            "The same code rule applies to every implementation. Five diagnostics named the option and two "
            "echoed it. Neither proves a transfer. These checks add no executions.")


def render(doc, table, verdict):
    rows = doc["rows"]
    def cell(i):
        r = rows[i]
        s = r["source"]
        info = [r["expected"], r["actual"], r["limits"], r["seed"], notes(r), references(r), r["oracle"],
                *(k+" "+v for k,v in sorted(r["identities"].items())), "Suite "+s["suite"]]
        if "coaptic" in r["identities"]:
            info.append("Coaptic "+s["cohort"]+" · Rust fixture source "+s["fixture_base"])
        info += [evidence(r), pointer(i)]
        context = " · ".join([r["campaign"],r["sample"],r["case"],direction(r),r["profile"]])
        return verdict(r["verdict"], "\n".join(line for line in info if line), context=context)

    def group(label):
        return [i for i,r in enumerate(rows) if r["campaign"] == label]

    body = ['<section id="native"><h2>Native Q-Block and OSCORE</h2>',
            '<p>Windows IPv4 loopback · <a href="native.csv">Native CSV</a>. Expand a result for the '
            'rule, sample, limits and source. A match covers the named operation only. '
            'The common Go 3.6.0 results remain separate.</p>',
            '<h3>Discovery metadata</h3><p>'+escape(findings(doc)[2])+'</p>']
    fragment_rows = []
    for server in ev.live.STACKS:
        ids = [i for i in group(ev.DIRECT) if rows[i]["server"] == server]
        fragment_rows.append([server]+[cell(i) for i in ids])
    body.append(table(["Server","Cold run 1","Cold run 2","Cold run 3"],fragment_rows,
                      "Two 16-byte discovery fragments checked against the ordinary GET"))
    body.append('<h3>Delivery, loss and timeout</h3><p>'+escape(" ".join(findings(doc)[:2]))+
                '</p><p>Coaptic 1efed8b and stock libcoap 4.3.5. The five discovery grades reuse '
                'the setup portion of the corresponding parent. A dash means no setup probe was observed.</p>')
    setup = {rows[i]["details"]["parent"]:i for i in group(ev.SETUP)}
    attempts = []
    for index, i in enumerate(group(ev.ACTIVE)):
        r = rows[i]
        attempts.append([escape(r["case"]+" · "+r["sample"]),escape(direction(r)),escape(r["profile"]),
                         cell(setup[index]) if index in setup else "—",cell(i),escape(r["actual"])])
    body.append(table(["Operation","Participant","Profile","Setup","Operation result","Observation"],
                      attempts,"19 scheduled operations and five overlapping setup checks"))
    body.append('<h3>Go 3.9.2 direction history</h3><p>'+escape(findings(doc)[3])+
                '</p><p>Each column is a separate run. The revision identifies Coaptic only where '
                'it participated. Rows with libcoap repeat the same two images. '
                'Use the trial filters for individual package cases and ACK controls.</p>')
    directions = {}
    for i in group(ev.HISTORY):
        r = rows[i]
        directions.setdefault((direction(r),r["case"]),[]).append(i)
    body.append(table(["Client → server","Workload"]+[f"Run {n+1} · {v}" for n,v in enumerate(ev.CORES)],
                      [[escape(a),escape(b),*map(cell,ids)] for (a,b),ids in directions.items()],
                      "Native 1,024-byte Q-Block and protected small exchanges"))
    for label, title in ((ev.LONG,"64-byte blocks with a separate Go client image"),
                         (ev.VECTORS,"Stock OSCORE package tests, eight cases run twice"),
                         (ev.CONTROL,"Protected initial GET, separate ACK observation window")):
        items = [[escape(rows[i]["sample"]),escape(direction(rows[i])),escape(rows[i]["case"]),cell(i)]
                 for i in group(label)]
        body.append('<details><summary>'+escape(title)+f' · {len(items)} observations</summary>'+
                    table(["Sample","Participant","Operation","Result"],items,title)+'</details>')
    checks = []
    for r in doc["reviews"]:
        context = r["server"]+" · "+r["pointer"]
        details = (r["note"]+" · RFC 7252 §5.4.1 · RFC 9177 §4.3 · 9177-605-1 · "+
                   r["pointer"]+" · Archive SHA-256 "+r["source"]+" · Request SHA-256 "+r["request"]+
                   " · Response datagrams "+", ".join(r["replies"]))
        checks.append([escape(r["server"]),r["option"],escape(r["phase"]),
                       verdict(r["code"],details,context=context),escape(r["attribution"] or "—")])
    body.append('<details><summary>Earlier option refusals · 17 first replies</summary><p>'+
                escape(refusal_note(doc))+'</p>'+table(["Server","Option","Phase","Code","Attribution"],
                checks,"Retrospective response codes. Original effect and transfer grades remain in History.")+
                '</details>')
    body.append('</section>')
    return "".join(body)
