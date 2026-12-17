"""Directional, scoped display of CoAP#4 fixture evidence."""
from html import escape

import conditional_evidence as ev
from conditional_capture import RULE,CORE

LABEL = "Conditional exchanges"
CASES = {"20":"Choose text or XML","21":"Validate a cached tag","22":"Reject a stale write","23":"Create only once"}
MARKERS = ["7252-1054-1","7252-1060-1","7252-1302-1","7252-1305-1"]
EXTRA = {"20":[],"21":["7252-3113-1","7252-3143-1"],
         "22":["7252-3200-1","7252-3201-1","7252-3213-1"],
         "23":["7252-3200-1","7252-3201-1","7252-3234-1"]}
FORMATS = "CORE_20 checks available formats under RFC 7252 §5.10.4, lines 3054–3064. The 4.06 branch is untested."
TRANSPORT = "Unprotected UDP. OSCORE and DTLS are build features only."
SCOPE = ("Each verdict covers the fixture exchange and its application readback where scheduled. "
         "Both adapters use the suite’s resource state. The coap-rs pair has no Coaptic endpoint, "
         "but the Rust driver and its first grader use Coaptic types. The byte check is independent.")
GAP = ("CORE_22 repeats CMID4 and CTOK4 for the two PUTs. Both clients changed IDs and ports. "
       "The coap-rs client repeated an empty token. The Coaptic client changed tokens. "
       "Literal alias equivalence, fixed-port behavior, real cache operation, simultaneous writes and user display remain open.")
OBS = ("The original coap-rs self-pair returned text for XML. Its request carried Accept 00 29. "
       "Only the suite’s Accept handler changed for the rerun. The same two-byte value then returned XML. "
       "This failure belongs to the adapter. Neither run measures the benchmark’s coap-rs 0.29.0.")
PADDING = ("The coap-rs adapter supplies padded integers. RFC 7252 §3.2 recommends minimal encoding "
           "and requires receivers to process leading zeroes within the permitted length.")
HISTORY = ("Archived test summaries only. No retained conditional packet log here. "
           "Separate fixture rechecks cannot certify these IDs or transfer results.")
YAML = "The two distinct PUTs share CMID4 and CTOK4 in the YAML. Packet identity remains unverified here."


def describe(row):
    text = []
    for step in row["steps"]:
        response = step["code"]
        parts = [f'{step["method"]} {step["mid"]}']
        if step["accept"] is not None:
            parts.append("Accept "+(step["accept"] or "empty"))
        if step["condition"]:
            parts.append(("If-Match " if step["method"]=="PUT" else "ETag ")+step["condition"])
        if step["absent"]:
            parts.append("If-None-Match")
        if step["sent"]:
            parts.append(step["sent"])
        if step["format"] is not None:
            response += " format "+str(step["format"])
        if step["tag"]:
            response += " ETag "+step["tag"]
        if step["body"]:
            response += " "+step["body"]
        text.append(" · ".join(parts)+" → "+response)
    if row["case"]=="22":
        text.append("CMID4 "+("repeated" if row["repeat_four"] else "changed")+
                    " · CTOK4 "+("repeated" if row["repeat_token_four"] else "changed"))
    return " / ".join(text)


def actual(row):
    if row["status"]=="FAIL":
        return "Adapter failure. Padded Accept 00 29 requested XML. Text returned."
    return {"20":"Text then XML returned.","21":"2.03 on tag match. Changed representation and tag read back.",
            "22":"4.12 for stale write. Concurrent value preserved.",
            "23":"2.01 then 4.12. First value preserved."}[row["case"]]


def positions(n):
    return MARKERS+EXTRA[n]


def pointer(label,i):
    return f"#/conditional/{label}/rows/{i}"


def trials(data,entry):
    for label,run in data.items():
        plan = run["plan"]
        for i,r in enumerate(run["rows"]):
            n = r["case"]
            taps = "Both endpoint taps" if r["copies"]==2 else "Server tap only"
            limits = [RULE["limits"],SCOPE]
            if n=="20":
                limits.append(FORMATS)
            if n=="22":
                limits.append(GAP)
            if r["client"]=="coap-rs":
                limits.append(PADDING)
            yield entry(label,"TD_COAP_CORE_"+n,"pair",r["client"],r["server"],LABEL,
                        r["status"],actual(r)+"\n"+describe(r),pointer(label,i),
                        suite=plan["suite"],core=CORE,refs=["RFC 7252 §5.10.4 lines 3054–3064" if n=="20" else "RFC 7252",*positions(n)],
                        expected=RULE["expected"][n]+" "+RULE["wire"],
                        obligation=" ".join([TRANSPORT,RULE["topology"],RULE["seed"],taps+"."]),
                        oracle="conditional_wire.inspect and Plugtest App readback · base.yml CORE_"+n,
                        evidence=f'PCAP SHA-256 {r["pcap"]} · test binary {run["executable"]} · receipt {run["receipt"]}',
                        limits=" ".join(limits),images={"coaptic":"0.0.10 · build features std and oscore","coap-rs":"0.28.1 · coap-lite 0.13.3"},
                        related=["Plugtest App · TD_COAP_CORE_"+n],sample=f'Run {i+1} of 16 · {len(r["steps"])} exchanges')


def export(data):
    for label,run in data.items():
        for i,r in enumerate(run["rows"]):
            for step in r["steps"]:
                yield dict(campaign=label,suite=run["plan"]["suite"],core=CORE,
                           transport="Unprotected UDP",inventory_index=run["plan"]["cases"].index(run["execution"][i])+1,
                           execution_index=i+1,client=r["client"],server=r["server"],case="CORE_"+r["case"],workflow=r["status"],
                           copies=r["copies"],named_distinct=r["named_distinct"],repeat_four=r["repeat_four"],
                           repeat_token_four=r["repeat_token_four"],
                           **{k:" ".join(map(str,v)) if isinstance(v,list) else v for k,v in step.items()},
                           receipt=run["receipt"],pcap=r["pcap"],executable=run["executable"],
                           pointer=pointer(label,i)+"/steps/"+str(step["index"]-1))


def lines(data):
    groups = {k:{(r["case"],r["client"],r["server"]):(i,r) for i,r in enumerate(run["rows"])}
              for k,run in data.items()}
    for case,client,server in ev.ORDER:
        yield case,client+" → "+server,[(k,*groups[k][case,client,server]) for k in ev.FOLDERS]


def totals(data):
    return " · ".join(f'{k} {sum(r["status"]=="PASS" for r in run["rows"])}/{len(run["rows"])} passed'
                      for k,run in data.items())


def render(data,table,verdict):
    grid=[]
    for n,direction,group in lines(data):
        cells = []
        for label,i,r in group:
            detail = " ".join([TRANSPORT,actual(r),FORMATS if n=="20" else "",RULE["expected"][n],describe(r),
                               f'{r["ports"]} client ports. {r["copies"]} tap(s).',
                               " ".join(positions(n)),pointer(label,i),"PCAP SHA-256",r["pcap"]])
            cells.append(verdict(r["status"],detail,context=f"CORE_{n} {direction} {label}"))
        grid.append([f'CORE_{n}<small>{CASES[n]}</small>',escape(direction),*cells])
    return ('<section id="conditional"><h2>Conditional exchanges · four loopback directions</h2>'
            '<p>CoAP#4 App controls with Coaptic 0.0.10 and coap-rs 0.28.1. All 16 planned cells ran in each batch. '
            'Each batch has 60 exchanges. Dual taps count once.</p>'
            f'<p>{escape(totals(data))}.</p><p>{escape(OBS)}</p><p>{escape(PADDING)}</p>'
            f'<p>{escape(TRANSPORT)} {escape(SCOPE)}</p><p>{escape(FORMATS)}</p><p>{escape(GAP)}</p>'
            '<p>The inventory lists Coaptic first. Each run started with a mixed pair. The exchange file shows both orders. '
            'A tied timestamp is inconclusive at capture precision.</p>'
            '<p>Open a verdict for the steps. IDs are decimal. Accept and tag bytes are hexadecimal. '
            'The <a href="conditional.csv">exchange data</a> include both messages and relative tap times in microseconds. '
            'Use the <a href="#trials">trial filters</a> for source and build identities.</p>'+
            table(["Workflow","Client → server",*[f"{k} · {ev.REVS[k][:12]}" for k in ev.FOLDERS]],grid,
                  "Fixture checks by source revision · original failure preserved")+'</section>')


def markdown(data):
    rows = ["","## Conditional exchanges on loopback","",totals(data)+".","",TRANSPORT,"",FORMATS,"",OBS,"",PADDING,"",SCOPE,"",GAP,"",
            "| Workflow | Client → server | Original | Adapter fix | Grader recheck | Timing recheck |","|---|---|---|---|---|---|"]
    for n,direction,group in lines(data):
        rows.append(f"| CORE_{n} | {direction} | "+" | ".join(r["status"] for _,_,r in group)+" |")
    return rows+["","All 16 cells ran per batch. [Exchange data](conditional.csv) · [Fixture details](index.html#conditional)"]
