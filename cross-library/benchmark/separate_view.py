"""Describe separate CON receipts without assigning fixture behavior to a native server."""
from html import escape

from process_separate import IPV6,methods,relay
from replay import require

GROUP="Separate response history"
MARKERS=["7252-1153-1","7252-1846-1","7252-1862-1","7252-1951-1","7252-1958-1","7252-2224-1"]
MODE={"direct":"Direct delivery","loss":"First CON response dropped","permanent":"Both CON responses dropped",
      "fresh":"Fresh client after timeout"}
LIMITS=("A forwarded ACK does not show when a client or server processed it. "
        "The traces end before we could verify that each ACK stopped all later retries. "
        "A single retry cannot establish the backoff policy. A timeout error and host duration do not measure the precise expiry instant.")
FIXTURE=("When coap-rs is the responder, the standalone suite listener handles separate responses. "
         "Look under fixture for the Coaptic client against that listener. No native coap-rs server credit.")
PLUG=("CORE_09 calls for Content-Format. The CORE_11 description requires a nonempty token and does not "
      "specify that option, although the suite catalog selects format 0. The two libcoap server responses "
      "omit the option. The archived C handler added the body alone. RFC 7252 §5.5.1 describes a quality "
      "expectation. CORE_16 includes dropped responses, but these histories do not exercise the lost request ACK "
      "branch. No Plugtest grade transfers.")
OUTCOMES=("18 schedule entries contain 22 traces and 100 relay events. All 16 IPv4 exchanges retain relay "
          "evidence only. Six IPv6 fixture schedules include client outcomes, two for each of recovery after "
          "one drop, timeout during sustained loss and fresh-client success. Four other entries have only the "
          "Python sender’s ACK message ID and payload summary.")
REPEAT=("In both IPv4 loss runs with coap-rs as client, the relay saw an identical GET after forwarding "
        "the first Empty ACK. Coaptic answered with another Empty ACK. Whether the client received the "
        "first ACK in time remains unknown.")


def parts(data):
    for i,t in enumerate(data["separate"]):
        r=data["rows"][t["process"]]
        p=data["manifest"]["cases"][r["schedule"]]
        b=data["builds"][t["archive"]]
        for j,c in enumerate(t["cases"]):
            source=r["pointer"]+"/evidence"
            if t["name"]==IPV6:
                source+="/schedules/"+c["mode"]
            yield t,p,b,c,source,r["linked"]+f"/cases/{j}"


def observed(c):
    t=c["events"]
    fmt="absent" if c["content_format"] is None else "0"
    suffix=("" if not c["repeated_get"] else " Repeated GET and Empty ACK before the response retry.")
    if c["response_retry_ns"] is not None:
        suffix+=f' Identical response retry after {c["response_retry_ns"]:,} ns.'
    if c["receipt"] is None:
        suffix+=" No client receipt."
    elif c["mode"]=="permanent":
        suffix+=" Client timed out."
    else:
        suffix+=" Client returned the exact body."
    outcome="Initial Empty ACK forwarded. Both CON responses dropped" if c["mode"]=="permanent" else "Final Empty ACK matched"
    return (f'{outcome}. {len(t)} datagrams. {c["token_bytes"]} token bytes. Content-Format {fmt}.'+suffix)


def expected(mode,v6):
    start="Empty ACK for GET, then CON 2.05 with the original token, new MID and separate-payload. "
    if v6:
        start+="Require one text/plain Content-Format. "
    if mode=="permanent":
        return start+"Drop both attempts. No response ACK. Require a timeout event and at least 6 s of host time."
    return start+("Drop the first CON, match the retransmission. " if mode=="loss" else "")+(
        "Require the matching Empty ACK and application delivery.")


def trials(data,entry):
    for t,p,b,c,source,pointer in parts(data):
        client,server=p["client"],p["server"]
        fixture=server=="coap-rs"
        v6=t["name"]==IPV6
        mode=c["mode"]
        profile=("IPv6" if v6 else "IPv4")+" UDP · "+MODE[mode]
        sample=f'Entry {t["process"]+1} · {t["archive"]} · {client} → '+("standalone " if fixture else "")+server
        refs=["RFC 7252 §§4.2, 5.2.2, 5.3.2, 5.5.1",*MARKERS]
        related=["TD_COAP_CORE_09"]+(["TD_COAP_CORE_11"] if c["token_bytes"] else [])
        if mode in ("loss","permanent"):
            related.append("TD_COAP_CORE_16")
        limits=[LIMITS]
        if fixture:
            limits.append(FIXTURE)
        if not v6:
            limits.append("No retained application receipt."+(" Fresh-client recovery is a flag only." if mode=="loss" else ""))
        if c["content_format"] is None:
            limits.append(PLUG)
        if c["repeated_get"]:
            limits.append(REPEAT)
        row=data["rows"][t["process"]]
        yield entry(GROUP,"GET /separate","fixture" if fixture else "pair",client,server,
                    profile,"PASS" if v6 else "PARTIAL",observed(c),pointer,
                    suite=b["build"],collector=b["suite"],core=b["core"],refs=refs,related=related,
                    obligation="Unprotected Windows loopback · "+MODE[mode],expected=expected(mode,v6),
                    oracle="process_separate."+("ipv6" if v6 else "ipv4"),limits=" ".join(limits),
                    evidence=f'Archive {methods.old.ARCHIVE} · {source} · case evidence SHA-256 {row["sha256"]}',
                    stimulus="injected" if mode in ("loss","permanent") else "",sample=sample,images=relay.peer_ids(b))


def export(data):
    for t,p,b,c,source,pointer in parts(data):
        base=source+("/proof" if t["name"]==IPV6 else "")+"/trace/"
        for j,event in enumerate(c["events"]):
            yield dict(entry=t["process"]+1,archive=t["archive"],name=t["name"],client=p["client"],
                       responder=p["server"],standalone_listener=p["server"]=="coap-rs",family=p["address_family"],
                       schedule=c["mode"],event=j+1,step=event["step"],action=event["action"],direction=event["direction"],
                       delta_ns=event["ns"],packet_hex=event["wire"],token_bytes=c["token_bytes"],
                       response_content_format="absent" if c["content_format"] is None else c["content_format"],
                       repeated_get=c["repeated_get"],receipt="absent" if not c["receipt"] else c["receipt"]["event"],
                       client_image=b["executables"][p["client"]],responder_image=b["executables"][p["server"]],
                       runner=b["suite"],source=base+str(j),pointer=pointer+f"/events/{j}")


def render(data,table):
    rows=[]
    for t,p,b,c,source,pointer in parts(data):
        target=("standalone " if p["server"]=="coap-rs" else "")+p["server"]
        label=f'{t["process"]+1} · {MODE[c["mode"]]}'
        detail="".join(f'<li>+{e["ns"]:,} ns · {e["step"]} · {e["action"]} · <code>{e["wire"]}</code></li>'
                       for e in c["events"])
        rows.append([label,p["client"]+" → "+target+"<small>"+p["address_family"]+"</small>",
                     ("PASS" if t["name"]==IPV6 else "PARTIAL")+" · "+escape(observed(c)),
                     '<details><summary>Packets<span class="sr"> '+label+'</span></summary><ol>'+detail+
                     '</ol><small>'+pointer+'</small></details>'])
    require(len(rows)==22,"unmatched separate workflows")
    return ('<section id="separate-history"><h2>Historical separate responses</h2>'+
            "".join("<p>"+s+"</p>" for s in (OUTCOMES,FIXTURE,REPEAT,LIMITS,PLUG))+
            '<p><a href="separate.csv">Relay events</a> · <a href="#marker-7252-1862-1">Empty ACK</a> · '
            '<a href="#marker-7252-2224-1">Content-Format</a></p>'+
            table(["Entry · schedule","Client → responder","Workflow · observation","Trace"],rows,
                  "GET /separate · times relative to the request · dropped packets included")+'</section>')


def markdown():
    return ["","### Historical separate responses","",OUTCOMES,"",FIXTURE,"",REPEAT,"",LIMITS,"",PLUG,"",
            "[All relay events](separate.csv) · [Inspect the traces](index.html#separate-history)",""]
