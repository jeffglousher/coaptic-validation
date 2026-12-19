"""Present isolated CoRE Link Format decoder results separately from endpoint trials."""
from html import escape
import json

import link_codec as ev
import link_vectors as spec


LABEL=ev.LABEL
ROOT=ev.ROOT
FILES=("link-codec-cases.csv","link-codec.csv")
PEERS=(*spec.PEERS,*spec.UNTESTED)
VERSIONS={
    "coaptic":"0.0.10",
    "coap-lite":"0.13.3",
    "aiocoap":"0.4.16",
    "go-coap":"3.6.0",
    "libcoap":"4.3.5",
}
BOUNDARY=("Isolated local CoRE Link Format parser probe only. One fresh process per input in declaration "
          "order and then reversed order (66 executions across coaptic, coap-lite and aiocoap). "
          "Results apply only to the isolated decoder module, never to UDP endpoints, coap-rs routing, "
          "EDHOC handshakes or application semantics. go-coap and libcoap remain NOT TESTED because no "
          "comparable Link Format parser entry point was verified in those builds.")
OBSERVED=("coaptic 0.0.10 and coap-lite 0.13.3 passed all 11 inputs in both passes (22/22 each). "
          "aiocoap 0.4.16 passed 9/11 inputs in both passes (18/22 PASS) and failed 2/11 in both passes "
          "(4/22 FAIL): extension-equals returned ParseException (exit 2) and quoted-backslash decoded "
          "two backslashes instead of one (exit 0).")
SOURCE_NOTE=("Source inspection of the pinned aiocoap 0.4.16 vendored link_header.py suggests why: "
             "its TOKEN regex excludes '=' (unlike RFC 6690 §2 ptoken) and quoted-string unescaping "
             "replaces only '\\\"' rather than general backslash escapes. These source observations "
             "explain the two reproducible profile failures without claiming any endpoint defect.")


def peer_identity(data,peer):
    inp=data["inputs"]
    if peer=="aiocoap":
        return f'0.4.16 · wheel {inp["wheel"]} · package {inp["package"]}'
    if peer in data["rust"]:
        ver=VERSIONS[peer]
        return f'{ver} · module {inp["modules"][peer]} · image {data["rust"][peer]["image"]}'
    return f'{VERSIONS[peer]} · no verified Link Format parser entry point'


def describe(row,case):
    if row["exit"]==0 and row["status"]=="PASS":
        return f'Exit 0 · decoded {len(row["actual"])} link(s) matching expected structure.'
    if row["exit"]==2:
        return f'Exit 2 · explicit parser rejection (REJECT) on {case["body"]}.'
    if row["exit"]==0:
        return f'Exit 0 · decoded {json.dumps(row["actual"],ensure_ascii=False)} instead of {json.dumps(case["links"],ensure_ascii=False)}.'
    return f'Exit {row["exit"]} · blocked execution (truncated={row["truncated"]}).'


def trials(data,entry):
    ev.check(data)
    inp=data["inputs"]
    pol=data["policy"]
    cases={c["case"]:c for c in data["cases"]}
    for row in data["jobs"]:
        peer=row["peer"]
        case=cases[row["case"]]
        images={peer:peer_identity(data,peer)}
        yield entry(LABEL,"L-"+row["case"],"codec",peer,"","Isolated Link Format decoder",
                    row["status"],describe(row,case),ROOT+str(row["index"]),
                    suite=inp["suite"],core=inp["coaptic"] if peer=="coaptic" else "",
                    refs=pol["references"],obligation=pol["boundary"]+" "+pol["criteria"],
                    expected=f'{case["purpose"]} Expected {json.dumps(case["links"],ensure_ascii=False)}.',
                    oracle="link_codec.verify and link_vectors.grade",
                    sample=f'Pass {row["repeat"]+1} of 2 · position {row["index"]+1} of {len(data["jobs"])} · fixed order',
                    evidence=f'events.jsonl#{row["index"]} · ticket {row["ticket"]} · stdout {row["stdout_sha256"]} · end {data["receipts"][LABEL]}',
                    limits=pol["limits"]+" "+BOUNDARY,images=images)
    for idx,peer in enumerate(data["open_parsers"]):
        yield entry(LABEL,"L-DISCOVERY-CODEC","codec",peer,"","Isolated Link Format decoder",
                    "NOT TESTED","No comparable Link Format parser entry point verified in this build.",
                    f"#/link_codec/open_parsers/{idx}",suite=inp["suite"],refs=pol["references"],
                    obligation=pol["boundary"],expected=pol["criteria"],
                    oracle="link_codec.verify",sample="Open parser · unscheduled",
                    evidence=f'end.json · {data["receipts"][LABEL]}',
                    limits=BOUNDARY,images={peer:peer_identity(data,peer)})


def case_rows(data):
    ev.check(data)
    cases={c["case"]:c for c in data["cases"]}
    for idx,item in enumerate(data["summary"]["matrix"]):
        cid=item["case"]
        raw=cases[cid]["body"]
        for peer in PEERS:
            cell=item["peers"][peer]
            yield dict(case=cid,peer=peer,version=VERSIONS[peer],verdict=cell["verdict"],
                       consistent=cell["consistent"],pass_count=cell["statuses"].count("PASS"),
                       fail_count=cell["statuses"].count("FAIL"),
                       blocked_count=cell["statuses"].count("BLOCKED"),
                       exits=",".join(str(x) for x in cell["exits"]),
                       positions=",".join(str(x) for x in cell["positions"]),
                       input_sha256=item["sha256"],input_body=raw,purpose=item["purpose"],
                       pointer=f"#/link_codec/summary/matrix/{idx}/peers/{peer}")


def execution_rows(data):
    ev.check(data)
    for row in data["jobs"]:
        yield dict(index=row["index"],repeat=row["repeat"],peer=row["peer"],
                   version=VERSIONS[row["peer"]],case=row["case"],vector=row["vector"],
                   status=row["status"],exit=row["exit"],truncated=row["truncated"],
                   input_sha256=row["sha256"],ticket=row["ticket"],image=row["image"],
                   stdout_sha256=row["stdout_sha256"],stderr_sha256=row["stderr_sha256"],
                   started=row["started"],ended=row["ended"],pointer=ROOT+str(row["index"]))


def exports(data,csv_text):
    return {
        FILES[0]:csv_text(list(case_rows(data))),
        FILES[1]:csv_text(list(execution_rows(data))),
    }


def cell_detail(case_obj,peer,cell):
    if peer in spec.UNTESTED:
        return f'{peer} {VERSIONS[peer]} · open (no comparable Link Format parser entry point verified).'
    lines=[f'{peer} {VERSIONS[peer]} · {case_obj["case"]} · passes {cell["statuses"]} · exits {cell["exits"]}',
           f'Input · {case_obj["body"]}',
           f'Expected · {json.dumps(case_obj["links"],ensure_ascii=False)}']
    if cell["verdict"]!="PASS":
        lines.append(f'Observed · {json.dumps(cell["actual"],ensure_ascii=False)}')
    lines.append(f'Positions · {cell["positions"]}')
    return "\n".join(lines)


def render(data,table,verdict):
    ev.check(data)
    cases={c["case"]:c for c in data["cases"]}
    headers=["Case · purpose",*[f"{p} {VERSIONS[p]}" for p in PEERS]]
    rows=[]
    for item in data["summary"]["matrix"]:
        cid=item["case"]
        case_obj=cases[cid]
        label=f'{escape(cid)}<small>{escape(case_obj["purpose"])}</small>'
        cells=[]
        for peer in PEERS:
            cell=item["peers"][peer]
            cells.append(verdict(cell["verdict"],cell_detail(case_obj,peer,cell),
                                 context=f"{LABEL} · {cid} · {peer}"))
        rows.append([label,*cells])
    links=" · ".join(f'<a href="{f}">{f}</a>' for f in FILES)
    inp=data["inputs"]
    provenance=(f'Suite {inp["suite"][:12]} · Coaptic {inp["coaptic"][:12]} · '
                f'coap-lite {inp["crate"]} · aiocoap {inp["aiocoap"][:12]} · '
                f'end receipt {data["receipts"][LABEL][:12]}.')
    return ('<section id="link-codec"><h2>Isolated CoRE Link Format decoders</h2>'
            f'<p>{links}</p><p>{escape(BOUNDARY)}</p><p>{escape(OBSERVED)}</p>'
            +table(headers,rows,"RFC 9668 Figure 5 and RFC 6690 parser controls · two reversed passes")
            +f'<p>{escape(SOURCE_NOTE)}</p><p>{escape(provenance)}</p></section>')


def markdown(data):
    ev.check(data)
    headers=["Case",*[f"{p} {VERSIONS[p]}" for p in PEERS]]
    yield from ["","## Isolated CoRE Link Format decoders","",
                " · ".join(f"[{f}]({f})" for f in FILES),"",BOUNDARY,"",OBSERVED,"",
                "| "+" | ".join(headers)+" |","|"+"---|"*len(headers)]
    for item in data["summary"]["matrix"]:
        yield "| "+" | ".join([item["case"],*[item["peers"][p]["verdict"] for p in PEERS]])+" |"
    inp=data["inputs"]
    yield from ["",SOURCE_NOTE,"",
                f'Suite `{inp["suite"]}` · Coaptic `{inp["coaptic"]}` · `{inp["crate"]}` · '
                f'aiocoap `{inp["aiocoap"]}` · receipt `{data["receipts"][LABEL]}`.',""]
