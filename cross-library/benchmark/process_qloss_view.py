"""Expose the loss schedule, wire edits, effects and original receipts per transfer."""
from html import escape

import process_qloss as loss
from replay import require

GROUP="Q-Block loss history"
POST=["9177-498-1","9177-499-1","9177-527-1","9177-537-1","9177-807-1","9177-808-1"]
GET=["9177-695-1","9177-809-1","9177-810-1"]
GAP=["9177-715-1","9177-720-1","9177-795-1"]
BOTH=["9177-470-1","9177-804-1","9177-914-1"]
MARKERS=POST+GET+GAP+BOTH
STEPS=dict(missing="Missing block",recovery="First recovery",partial_refusal="Continued loss",
           fresh_recovery="Fresh client recovery")
INTRO=("The 16 entries contain 36 loss schedules on Windows loopback. In the ten sets of three, the "
       "initial and fresh clients recovered after one loss each. The intervening client timed out under "
       "continued loss. Within each set only the server kept its port. Every schedule dropped block number 1.")
EFFECT=("The four Q-Block1 workflows retained counter reads before and after each POST. "
        "They count accepted bodies and handler calls. No change was visible after any timeout. "
        "The GETs of the counters ran outside the relay. No counter datagrams or independent handler "
        "instrumentation were saved.")
REWRITE=("In every Q-Block2 transfer the client requested 1,024-byte blocks. The relay requested 256 "
         "from the server by changing SZX from 6 to 4 in the first GET for /large. No other packet was "
         "edited. This rules out a claim of direct negotiation between the peers.")
SINGLE=("Six IPv4 traces contain all 2,000 bytes after selective repair but lack a client result. "
        "The runner checked the result and kept only the trace and summary. Application delivery remains open.")
REUSE=("In ten NON traces, including two timeouts, Coaptic reused the first token for the missing-block GET. "
       "A block appeared after each selective request. Its token alone cannot distinguish the two GETs. "
       "The relay forwarded eight of those repairs. Four have client receipts and four lack them. "
       "It dropped both remaining repairs. Both libcoap client schedules changed tokens and lack client receipts.")
TIMING=("The observed time between identical CONs is the relay retry interval. For NON traffic the gap "
        "interval runs from the last initial payload to the selective request. Neither interval determines "
        "the endpoint timer settings. The POST fixture used 1.95–4 s. The GET windows are retrospective "
        "checks of the saved traces, 1.95–4 s for CON and 3.95–5 s for NON. These are local consistency "
        "checks with no performance or RFC timing verdict.")
SCOPE=("Unprotected UDP on Windows loopback. These are local recovery contracts. A fresh client uses "
       "new sockets. No persistent-client recovery, full congestion test or performance ranking follows.")
DISCOVERY=("Each of the two libcoap client traces starts with 19 discovery messages (38 total). "
           "In each trace those messages cover a separate 229-byte "
           "link document and are excluded from the transfer byte count.")


def parts(data):
    for t in data["qloss"]:
        row=data["rows"][t["process"]]
        p=data["manifest"]["cases"][row["schedule"]]
        b=data["builds"][t["archive"]]
        for j,c in enumerate(t["cases"]):
            source=row["pointer"]+"/evidence"
            if c["mode"]!="missing":
                source+="/schedules/"+c["mode"]
            yield t,row,p,b,c,source,row["linked"]+f"/cases/{j}"


def kind(fn,server):
    if fn==loss.UPLOAD:
        return "CON Q-Block1"
    if fn==loss.CON:
        return "CON Q-Block2"
    return "CON GET → Empty ACK → NON Q-Block2" if server=="coaptic" else "NON Q-Block2"


def observed(fn,c):
    post=fn==loss.UPLOAD
    timing="CON retry" if fn in (loss.UPLOAD,loss.CON) else "NON gap request"
    outcome=(f'{c["forwarded_body_bytes"]:,} body bytes forwarded. {c["drops"]} '
             f'{"drops" if c["drops"]>1 else "drop"}. {timing} after {c["delay_ns"]:,} ns.')
    if c["etag"]:
        outcome+=" ETag "+c["etag"]+"."
    if c["tag"]:
        outcome+=" Request-Tag "+c["tag"]+"."
    if fn in (loss.SINGLE,loss.NON):
        outcome+=(" Distinct GET tokens." if c["discovery"] else " Repeated GET token. Request attribution ambiguous.")
    if c["discovery"]:
        outcome+=" Discovery first."
    if c["result"] is None:
        return outcome+" No retained client receipt."
    if c["mode"]=="partial_refusal":
        outcome+=" Client timed out."
    else:
        outcome+=" Client received "+("2.01." if post else "2.05 and the full body.")
    if post:
        counts=[bytes.fromhex(c[k]["payload_hex"]).decode() for k in ("before","after")]
        outcome+=" Accepted:calls "+" → ".join(counts)+"."
    return outcome+f' Host call {c["result"]["host_total_ns"]:,} ns.'


def expected(fn,c):
    post=fn==loss.UPLOAD
    con=fn in (loss.UPLOAD,loss.CON)
    start=("POST 1,024 then 976 bytes with one Request-Tag and Size1 of 2,000. " if post else
           "GET with relay SZX 6 → 4. Check all response blocks against one ETag and Size2 of 2,000. ")
    start+="Check bytes against index modulo 251. Drop block number 1. "
    start+=("Original POST retry window 1.95–4 s. " if post else
            "Retrospective CON retry window 1.95–4 s. " if con else
            "Retrospective NON gap window 3.95–5 s. ")
    start+=("Match an identical CON retry and ACKs for forwarded CONs. " if con else
            "Request just that block with M clear after the initial NON payloads. ")
    if c["mode"]=="partial_refusal":
        return start+"Drop the repair too. Require timeout error and at least 6 s host time."+(
            " Keep accepted and call counts at 1:1." if post else "")
    return start+("Require 2.01 and both counters to rise by one." if post else "Verify 2.05 and full body at client.")


def trials(data,entry):
    for t,row,p,b,c,source,pointer in parts(data):
        fn=loss.PLAN[t["name"]]
        post=fn==loss.UPLOAD
        con=fn in (loss.UPLOAD,loss.CON)
        profile=p["address_family"]+" UDP · "+kind(fn,p["server"])+" · "+STEPS[c["mode"]]
        refs=["RFC 9177 §§4.3, 4.6, 6, 7.1" if post else "RFC 9177 §§4.4, 4.6, 6, 7",*BOTH]
        refs+=POST if post else GET
        if not con:
            refs+=GAP
        limits=[SCOPE,EFFECT if post else REWRITE,TIMING]
        if not con:
            limits.append(REUSE)
        if fn==loss.SINGLE:
            limits.append(SINGLE)
        if c["discovery"]:
            limits.append(DISCOVERY)
        yield entry(GROUP,"POST /upload" if post else "GET /large","pair",p["client"],p["server"],
                    profile,"PARTIAL" if fn==loss.SINGLE else "PASS",observed(fn,c),pointer,
                    suite=b["build"],collector=b["suite"],core=b["core"],refs=refs,
                    obligation=f'Local loss contract · {c["budget_ms"]:,} ms client budget',
                    expected=expected(fn,c),oracle="process_qloss.campaign",limits=" ".join(limits),
                    evidence=f'Archive {loss.cap.methods.old.ARCHIVE} · {source} · case SHA-256 {row["sha256"]} · '
                             f'run.py blob {loss.RUN_BLOBS[t["archive"]]}',
                    stimulus="injected",sample=f'Entry {t["process"]+1} · {t["archive"]}',
                    images=loss.cap.relay.peer_ids(b))


def export(data):
    for t,row,p,b,c,source,pointer in parts(data):
        base=source+("/proof" if c["result"] else "")+"/trace/"
        for j,e in enumerate(c["events"]):
            yield dict(entry=t["process"]+1,archive=t["archive"],family=p["address_family"],client=p["client"],
                       server=p["server"],operation=kind(loss.PLAN[t["name"]],p["server"]),
                       schedule=c["mode"],budget_ms=c["budget_ms"],event=j+1,step=e["step"],
                       direction=e["direction"],action=e["action"],delta_ns=e["ns"],packet_hex=e["wire"],
                       forwarded_hex=e["relay"] if e["action"]=="forward" else "",rewritten=e["relay"]!=e["wire"],
                       gap_request_token=("distinct" if c["discovery"] else "reused")
                       if loss.PLAN[t["name"]] in (loss.SINGLE,loss.NON) else "",
                       client_event=c["result"]["event"] if c["result"] else "absent",
                       client_image=b["executables"][p["client"]],server_image=b["executables"][p["server"]],
                       runner=b["suite"],evidence_sha256=row["sha256"],source=base+str(j),pointer=pointer+f"/events/{j}")


def packet(e):
    change=("" if e["relay"]==e["wire"] else '<br>Forwarded <code>'+e["relay"]+'</code>')
    return (f'<li>+{e["ns"]:,} ns · {e["direction"]} · {e["step"]} · {e["action"]} · '
            f'<code>{e["wire"]}</code>{change}</li>')


def render(data,table):
    rows=[]
    for t,row,p,b,c,source,pointer in parts(data):
        fn=loss.PLAN[t["name"]]
        label=f'{t["process"]+1} · {STEPS[c["mode"]]}'
        peer=p["client"]+" → "+p["server"]
        grade="PARTIAL" if fn==loss.SINGLE else "PASS"
        rows.append([label+"<small>"+p["address_family"]+"</small>",
                     peer+"<small>"+kind(fn,p["server"])+"</small>",grade+" · "+escape(observed(fn,c)),
                     '<details><summary>Packets<span class="sr"> '+label+'</span></summary><ol>'+
                     "".join(packet(e) for e in c["events"])+'</ol><small>'+pointer+'</small></details>'])
    require(len(rows)==36,"incomplete Q-Block history")
    return ('<section id="qloss-history"><h2>Historical Q-Block loss</h2>'+
            "".join("<p>"+escape(s)+"</p>" for s in (INTRO,REWRITE,EFFECT,SINGLE,DISCOVERY,REUSE,TIMING,SCOPE))+
            '<p><a href="qloss.csv">Original and forwarded packets</a> · '
            '<a href="#marker-9177-498-1">Request-Tag</a> · <a href="#marker-9177-695-1">ETag</a></p>'+
            table(["Entry · schedule","Client → server","Local outcome","Trace"],rows,
                  "Loss and recovery · offsets from the first packet, including discovery")+'</section>')


def markdown():
    return ["","### Historical Q-Block loss","",INTRO,"",REWRITE,"",EFFECT,"",SINGLE,"",DISCOVERY,"",REUSE,"",TIMING,"",SCOPE,"",
            "[Original and forwarded packets](qloss.csv) · [Inspect the traces](index.html#qloss-history)",""]
