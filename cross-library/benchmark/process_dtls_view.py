"""Separate the protected record evidence from the runner's application claims."""
from html import escape

import process_dtls as dtls
from replay import require

GROUP="DTLS process history"
MARKERS=["6347-519-1","6347-821-1","6347-903-1","6347-912-1","6347-929-1","7252-3901-1","7252-3959-1"]
CONTROL=["6347-670-1","6347-758-1","6347-760-1","6347-766-1"]
SCOPE=("The 28 PSK workflows are partial. The relay saw 956 attempts on Windows loopback. "
       "934 carried opaque application records both ways. The 22 wrong-key controls have a client error "
       "and no application records. Only the runner identifies which input it used. There is no independent "
       "authentication check, plaintext, successful client receipt or effect readback in these entries.")
PROFILE=("Coaptic and coap-rs use the same vendored webrtc-dtls 0.12.0 tree. The libcoap build reports "
         "mbedTLS 3.6.7. All clients offered both suites. The 634 attempts between Rust fixtures selected "
         "PSK AES-128-CCM-8. The 322 involving libcoap selected PSK AES-128-GCM. Selection includes failed "
         "attempts and does not demonstrate interoperability with every offered suite.")
VERSIONS=("All 956 attempts carry FEFD in HelloVerifyRequest and FEFD in ServerHello. "
          "The two fields are reported separately. Version agreement remains ungraded under reported erratum 4103.")
TLS="Scoped TLS 1.2 references"
INTERPRET=("RFC 5246 describes bad_record_mac as a fatal record error and decrypt_error as a handshake error. "
           "RFC 5487 assigns 00A8 to PSK AES-128-GCM with SHA-256. Apply the DTLS rule on discarding invalid "
           "records separately. The alert alone cannot identify a failing cryptographic step.")
EXTERNAL=(("RFC 5487 §2 (GCM)","https://www.rfc-editor.org/rfc/rfc5487.html#section-2"),
          ("RFC 5246 §7.2 (Alerts)","https://www.rfc-editor.org/rfc/rfc5246.html#section-7.2"))
ALERT=("Each negative control has a server Alert at epoch zero, fatal bad_record_mac (02 14). "
       "The historical DTLS_02 description asks for decrypt_error and CCM-8. Fourteen controls selected "
       "CCM-8 and eight selected GCM. These related workflows do not reproduce the exact Plugtest. "
       "An alert name discrepancy alone cannot establish an RFC failure.")
SHORT=("After the server alert the relay saw an epoch-one client Alert record with a two-byte fragment "
       "on all 16 Rust-client controls. This is shorter than the protected record overhead for either suite. "
       "Its contents and protection remain unresolved. The six C-client controls have no such record.")
TIME=("The C fixture reports “request timed out” on any incomplete exchange after the wait loop. "
      "Both a time limit and a negative I/O return can end that loop. All six such host calls were under "
      "13 ms against a 1,500 ms budget. The records cannot establish the cause or deadline expiry.")
METHOD=("Attempts follow the original sequential schedule. IPv4 kept a single relay port visible to the server. "
        "IPv6 used a new relay each time. Neither case demonstrates live association replacement. "
        "An Alert record by itself cannot establish clean shutdown.")
LIMIT=("Only DTLS 1.2 record structure is checked. No successful client receipts, decryption, "
       "independent authentication or effect counts. Loopback only. No timing or conformance ranking.")
NAMES={dtls.CHURN:"Counter churn",dtls.CLEAN:"Counter and terminal records",dtls.REUSE:"Relay endpoint reuse",
       dtls.IP6:"IPv6 service"}
EXPECTED={
    dtls.CHURN:"140 POSTs to /counter then GET returning 140. Preserve the same server-visible relay endpoint.",
    dtls.CLEAN:"140 POSTs to /counter then GET returning 140. Also check a client Alert record per attempt.",
    dtls.REUSE:"Three authenticated GETs, a failed wrong-key attempt and a final authenticated GET from the same relay.",
    dtls.IP6:"Fresh IPv6 relays for GET /test, 4.04 for /missing, 2,000 bytes for /large, a wrong-key control and another GET /test.",
}


def backend(name):
    return dtls.C if name=="libcoap" else dtls.RUST


def parts(data):
    for t in data["dtls"]["workflows"]:
        row=data["rows"][t["process"]]
        p=data["manifest"]["cases"][row["schedule"]]
        b=data["builds"][t["archive"]]
        yield t,row,p,b,dtls.PLAN[t["name"]]


def observation(t):
    attempts=t["attempts"]
    traffic=sum(bool(a["application_lengths"]) for a in attempts)
    details=(f'{len(attempts)} attempts. {t["packets"]:,} datagrams. {t["records"]:,} records. '
             f'{traffic} attempts with application records.')
    if t["error"]:
        error=t["error"]
        details+=f' Relay saw fatal bad_record_mac on attempt four. Client error “{error["message"]}”.'
        details+=f' Host call {error["host_total_ns"]:,} ns.'
        if attempts[3]["short_client_alert"]:
            details+=" Short client Alert followed."
    else:
        details+=" Counter value unverified."
    return details


def trials(data,entry):
    for t,row,p,b,fn in parts(data):
        client,server=p["client"],p["server"]
        suite=t["attempts"][0]["suite"]
        shared="Shared backend" if backend(client)==backend(server) else "Different backends"
        profile=p["address_family"]+" DTLS 1.2 · "+dtls.SUITES[suite]+" · "+shared
        refs=["RFC 6347 §§4.1, 4.2.1","RFC 7252 §9.1.3.1",*MARKERS,
              "RFC 6655 §4" if suite=="c0a8" else "RFC 5487 §2"]
        limits=LIMIT+" "+METHOD
        related=[]
        if t["error"]:
            refs+=["RFC 5246 §7.2","RFC 6347 §4.1.2.7",*CONTROL]
            related=["TD_COAP_DTLS_01","TD_COAP_DTLS_02"]
            limits+=" "+ALERT+" "+(TIME if client=="libcoap" else SHORT)
        refs+=["RFC 5246 §§4.3, 7.4.1.2","EID 4750","EID 4507"]
        if t["error"]:
            refs+=["RFC 5246 §§6.2.3.3, 7.2.2"]
            limits+=" "+INTERPRET
        expected=EXPECTED[fn]+" Observe the same client offer on cookie retry and a selection from that offer."
        ids=dtls.cap.relay.peer_ids(b)
        for name in (client,server):
            if name!="libcoap" and dtls.TREE not in ids[name]:
                ids[name]+=" · "+dtls.RUST+" tree "+dtls.TREE
        yield entry(GROUP,NAMES[fn],"pair",client,server,profile,"PARTIAL",observation(t),row["linked"],
                    suite=b["build"] if "coaptic" in (client,server) else b["controls"],
                    collector=b["suite"],core=b["core"],refs=refs,related=related,
                    obligation="Windows loopback · PSK process schedule",expected=expected,oracle="process_dtls.campaign",
                    limits=limits,evidence=f'Archive {dtls.cap.methods.old.ARCHIVE} · {row["pointer"]}/evidence · '
                    f'SHA-256 {row["sha256"]}',sample=f'Entry {t["process"]+1} · {t["archive"]}',images=ids)


def export(data):
    for t,row,p,b,fn in parts(data):
        for j,a in enumerate(t["attempts"]):
            trace="/traces/"+str(j) if fn==dtls.IP6 else "/trace"
            source=row["pointer"]+"/evidence"+trace
            error=t["error"] if a["alert_0214"] else None
            yield dict(entry=t["process"]+1,archive=t["archive"],client=p["client"],server=p["server"],
                       client_backend=backend(p["client"]),server_backend=backend(p["server"]),
                       family=p["address_family"],workflow=NAMES[fn],attempt=j+1,scheduled=a["step"],
                       selected=dtls.SUITES[a["suite"]],suite_hex=a["suite"],offered_suite_count=a["offered_suite_count"],
                       hello_verify_version=a["hello_verify_version"],server_hello_version=a["server_hello_version"],
                       offered_both=True,packets=a["count"],records=a["records"],
                       opaque_application_lengths=" ".join(map(str,a["application_lengths"])),
                       server_epoch0_alert="fatal bad_record_mac" if error else "",
                       short_client_alert=a["short_client_alert"],client_error=error["message"] if error else "",
                       error_host_total_ns=error["host_total_ns"] if error else "",
                       offset_ns=a["start_ns"],span_ns=a["span_ns"],verdict="PARTIAL",
                       runner=b["suite"],source=source,first_index=a["first"],trace_sha256=a["digest"],
                       pointer=row["linked"]+f"/attempts/{j}")


def render(data,table):
    rows=[]
    for t,row,p,b,fn in parts(data):
        label=f'{t["process"]+1} · {NAMES[fn]}'
        items=[]
        for j,a in enumerate(t["attempts"]):
            lens=", ".join(map(str,a["application_lengths"])) or "none"
            items.append(f'<li>{a["step"]} · +{a["start_ns"]:,} ns · {a["count"]} datagrams · '
                         f'{a["records"]} records · application lengths {lens} · {a["span_ns"]:,} ns span</li>')
        peer=p["client"]+" → "+p["server"]
        profile=dtls.SUITES[t["attempts"][0]["suite"]]
        rows.append([label+"<small>"+p["address_family"]+"</small>",
                     peer+"<small>"+profile+"</small><small>"+backend(p["client"])+" → "+backend(p["server"])+"</small>",
                     "PARTIAL · "+escape(observation(t)),
                     '<details><summary>Attempts<span class="sr"> '+label+'</span></summary><ol>'+
                     "".join(items)+'</ol><small>'+row["linked"]+'</small></details>'])
    require(len(rows)==28,"missing DTLS report rows")
    return ('<section id="dtls-history"><h2>Historical DTLS 1.2 process attempts</h2>'+
            "".join("<p>"+escape(s)+"</p>" for s in (SCOPE,PROFILE,VERSIONS,METHOD,ALERT,SHORT,TIME))+
            '<p>'+escape(INTERPRET)+'</p>'+
            dtls.tls_references.html(data["dtls"]["references"],table)+
            '<p>'+TLS+' · '+" · ".join(f'<a href="{url}">{label}</a>' for label,url in EXTERNAL)+'</p>'+
            '<p><a href="dtls.csv">All 956 attempts</a> · <a href="#marker-7252-3959-1">PSK mode</a> · '
            '<a href="#marker-6347-760-1">Alert policy</a></p>'+
            table(["Entry · workflow","Client → server","Record evidence","Schedule"],rows,
                  "Times at the relay relative to the first datagram · operations from the runner · lengths in bytes")+'</section>')


def markdown():
    return ["","### Historical DTLS 1.2 process attempts","",SCOPE,"",PROFILE,"",VERSIONS,"",METHOD,"",ALERT,"",SHORT,"",TIME,"",
            INTERPRET,"",dtls.tls_references.SCOPE,"",
            "[Nine TLS passages](tls-passages.csv) · [22 errata](tls-errata.csv) · [Reader notes](index.html#tls-references)","",
            TLS+" · "+" · ".join(f"[{label}]({url})" for label,url in EXTERNAL),"",
            "[All 956 attempts](dtls.csv) · [Inspect the schedules](index.html#dtls-history)",""]
