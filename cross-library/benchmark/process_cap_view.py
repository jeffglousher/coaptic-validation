"""Show the silent datagram cap separately from network path MTU and native resource limits."""
from html import escape

import process_cap as cap
from replay import require

GROUP="Relay datagram cap history"
MARKERS=["7252-1333-1","7252-1335-1","7252-1336-1","7959-684-1"]
MODE=dict(baseline="Uncapped baseline",control="Small control under cap",
          refusal="Oversize reply under cap",recovery="Fresh client after cap removal")
SCOPE=("Each Windows loopback run uses one libcoap server and a fresh Coaptic client and relay per step. "
       "The cap applies to the complete CoAP datagram. No IP overhead is included. Recovery requires removing "
       "the cap. These results cannot establish path MTU discovery, adaptive resizing, endpoint capacity or "
       "recovery by the original client.")
OBS=("The small GET succeeded under the 256-byte cap. All nine 1,048-byte responses to the large GET "
     "were dropped. The client timed out in all four trials as expected. The second IPv6 run made three "
     "attempts. Each other run made two. Both uncapped steps returned all 2,000 bytes in each run.")
TAGS=("The relay saw identical GET retries and changing ETags on the dropped replies. Each delivered "
      "Block2 transfer used one ETag throughout. RFC 7252 §4.5 permits relaxed duplicate handling for "
      "idempotent requests. The traces cannot show how often the server invoked its handler.")
TIME=("The 6,500 ms client budget excludes host overhead. A timeout has only a host duration. "
      "The recorded relay intervals do not measure library latency or prove a retransmission algorithm.")


def parts(data):
    for t in data["cap"]:
        row=data["rows"][t["process"]]
        p=data["manifest"]["cases"][row["schedule"]]
        b=data["builds"][t["archive"]]
        for j,c in enumerate(t["cases"]):
            yield t,row,p,b,c,row["pointer"]+"/evidence/schedules/"+c["mode"],row["linked"]+f"/cases/{j}"


def observed(c):
    proof=c["proof"]
    if not proof["complete"]:
        intervals=", ".join(f"{x:,}" for x in c["retries_ns"])
        detail=(f'{proof["requests"]} identical GETs. {proof["drops"]} dropped replies of '
                f'{proof["response_wire_lengths"][0]:,} bytes. Retry intervals in ns {intervals}. Client timed out.')
    else:
        detail=(f'2.05 with {proof["delivered_bytes"]:,} bytes verified at the relay and client. '
                f'{proof["requests"]} GETs. No drops.')
    if c["etags"]:
        detail+=" ETags in order "+" → ".join(c["etags"])+"."
    return detail+f' Host call {c["result"]["host_total_ns"]:,} ns.'


def trials(data,entry):
    for t,row,p,b,c,source,pointer in parts(data):
        mode=c["mode"]
        small=mode=="control"
        refuse=mode=="refusal"
        expected=("Forward 2.05 and deliver core-test-payload under the 256-byte cap." if small else
                  "Drop every first-block reply over 256 bytes. Observe an identical GET retry after "
                  "1.95 to 4 s and a timeout error with at least 6.5 s host time." if refuse else
                  "Deliver 2.05 in two Block2 responses of 1,024 and 976 body bytes with a stable ETag.")
        if not small:
            expected+=" Check body bytes against index modulo 251 and Size2 against 2,000."
        profile=p["address_family"]+" UDP · "+MODE[mode]
        refs=["RFC 7252 §§4.2, 4.5, 5.3.2"]+([] if small else ["RFC 7959 §2.4"]+
              (MARKERS[:3] if refuse else MARKERS[3:]))
        yield entry(GROUP,"GET /test" if small else "GET /large","pair",p["client"],p["server"],
                    profile,"PASS",observed(c),pointer,suite=b["build"],collector=b["suite"],core=b["core"],
                    refs=refs,obligation="Local relay contract · "+MODE[mode],expected=expected,
                    oracle="process_cap.campaign",limits=SCOPE+(" "+TIME+" "+TAGS if refuse else ""),
                    evidence=f'Archive {cap.methods.old.ARCHIVE} · {source} · case SHA-256 {row["sha256"]} · '
                             f'relay_cap.py blob {cap.RUNNER_BLOB}',
                    stimulus="injected" if refuse else "",sample=f'Entry {t["process"]+1} · {t["archive"]}',
                    images=cap.relay.peer_ids(b))


def export(data):
    for t,row,p,b,c,source,pointer in parts(data):
        for j,e in enumerate(c["events"]):
            yield dict(entry=t["process"]+1,archive=t["archive"],family=p["address_family"],client=p["client"],
                       server=p["server"],schedule=c["mode"],budget_ms=c["budget_ms"],
                       cap_bytes=c["proof"]["cap_bytes"],event=j+1,direction=e["direction"],action=e["action"],
                       delta_ns=e["ns"],wire_bytes=e["length"],packet_hex=e["wire"],
                       forwarded_hex=e["wire"] if e["action"]=="forward" else "",
                       reply_etag=c["etags"][j//2] if j%2 and c["etags"] else "",
                       client_event=c["result"]["event"],host_total_ns=c["result"]["host_total_ns"],
                       client_image=b["executables"][p["client"]],server_image=b["executables"][p["server"]],
                       runner=b["suite"],evidence_sha256=row["sha256"],source=source+f"/trace/{j}",
                       pointer=pointer+f"/events/{j}")


def render(data,table):
    rows=[]
    for t,row,p,b,c,source,pointer in parts(data):
        label=f'{t["process"]+1} · {MODE[c["mode"]]}'
        detail="".join(f'<li>+{e["ns"]:,} ns · {e["direction"]} · {e["action"]} · '
                       f'{e["length"]:,} bytes · <code>{e["wire"]}</code></li>' for e in c["events"])
        rows.append([label+"<small>"+p["address_family"]+"</small>",escape(observed(c)),
                     '<details><summary>Packets<span class="sr"> '+label+'</span></summary><ol>'+detail+
                     '</ol><small>'+pointer+'</small></details>'])
    require(len(rows)==16,"incomplete cap history")
    return ('<section id="cap-history"><h2>Historical relay datagram cap</h2>'+
            "".join("<p>"+escape(s)+"</p>" for s in (SCOPE,OBS,TAGS,TIME))+
            '<p><a href="cap.csv">Relay traffic and drops</a> · '
            '<a href="#marker-7252-1336-1">Idempotent requests</a></p>'+
            table(["Entry · schedule","Observation","Trace"],rows,
                  "Coaptic → libcoap · all 16 local contracts met · times relative to first request")+'</section>')


def markdown():
    return ["","### Historical relay datagram cap","",SCOPE,"",OBS,"",TAGS,"",TIME,"",
            "[Relay traffic and drops](cap.csv) · [Inspect the traces](index.html#cap-history)",""]
