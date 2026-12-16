"""Preserve the difference between an application summary and a message observation."""
from html import escape

import process_summaries as source
from process_summaries import old,uploads

GROUP="IPv6 server probe history"
PROTECTED="Protected upload history"
INTRO=("The original IPv4 GET workflows keep 20 server startup records. Their separate serial timing "
       "samples do not reconstruct the missing client responses. The ten IPv6 GET workflows retain a "
       "Python probe, including request and reply bytes, from the declared server port. They do not retain "
       "the declared client's GET, missing-resource, Block2 or recovery receipts.")
LIMIT=("Only a single Python loopback GET is visible. It does not identify the address family the named "
       "client used. No LAN path, native client, recovery or transfer result follows.")
ORDER=("Both runners tested a corrupt body first. The six OSCORE Block1 receipts show 2:3 before the "
       "wrong-key POST. The two OSCORE Q-Block1 receipts show 2:3 after that POST. "
       "No workflow retains both. Each also has one client timeout error.")
CAUTION=("The runner selected the control input. A timeout cannot identify the cause or prove rejection "
         "at the server. The saved counts alone cannot test unchanged state, reconstruction or handler "
         "atomicity. No protected wire evidence survives in these eight entries. Rust servers share the "
         "suite UploadResource. The libcoap server uses a C handler.")
REMAINDER=("Other summary fields include conditional status sequences without response ETags, "
           "a directory string without response headers, a final counter without timing overlap, "
           "and block counts without the original datagrams. For protected Observe the response count "
           "includes all relay traffic from the server, possibly including handshake messages. A body "
           "list cannot verify the notification sequence, cancellation or protection.")


def trials(data,entry):
    for i,r in enumerate(data["rows"]):
        if r["review"] not in (source.PROBE,source.PROTECTED):
            continue
        p=data["manifest"]["cases"][r["schedule"]]
        b=data["builds"][r["archive"]]
        e=r["summary"]
        sample=f'Entry {i+1} · {r["archive"]}'
        evidence=f'Archive {old.ARCHIVE} · {r["pointer"]}/evidence · SHA-256 {r["sha256"]}'
        server=p["server"]
        context=dict(collector=b["suite"],core=b["core"],sample=sample,images=uploads.relay.peer_ids(b),
                     evidence=evidence)
        if r["review"]==source.PROBE:
            opts="No options" if e["format"] is None else "Content-Format 42 and Max-Age 60"
            suite={"coap-rs":b["controls"],"libcoap":b["c_fixture"],"coaptic":b["build"]}[server]
            yield entry(GROUP,"GET /test","server",server,"","IPv6 unprotected UDP · Python","DIAGNOSTIC",
                        f'Matching 2.05 from ::1 at the advertised port. {opts}. {e["request"]} → {e["response"]}.',
                        r["linked"],suite=suite,refs=["RFC 7252 §§4.2, 5.3.2, 5.8.1","7252-1955-1","7252-1956-1"],
                        related=["TD_COAP_CORE_01","TD_COAP_CORE_10"],obligation="Windows loopback reachability",
                        expected="CON GET /test. Piggybacked 2.05 with matching message ID, token and core-test-payload.",
                        oracle="process_summaries.ready",limits=LIMIT,**context)
        else:
            at=e["readback_position"]
            block="Block1" if at=="before" else "Q-Block1"
            yield entry(PROTECTED,"POST /upload","pair",p["client"],server,"IPv4 OSCORE · "+block,
                        "PARTIAL",f'2.05 with 2:3 {at} the wrong-key POST. Client timeout error. '
                        f'Host call {e["wrong_key"]["host_total_ns"]:,} ns.',r["linked"],suite=b["build"],
                        refs="Local fixture · RFC 8613 §4.1.3.4 · "+("RFC 7959 §2.5" if at=="before" else "RFC 9177 §4"),
                        obligation="Windows loopback application workflow",
                        expected="Two successful uploads and a corrupt-body refusal. The wrong-key POST should time out. "
                                 "Read 2:3 both before and after the wrong-key POST.",
                        oracle="process_summaries.protected",limits=CAUTION,**context)


def render():
    return '<h3>Scope of retained fields</h3>'+"".join("<p>"+escape(t)+"</p>" for t in (INTRO,ORDER,CAUTION,REMAINDER))


def markdown():
    return ["","### Scope of retained fields","",INTRO,"",ORDER,"",CAUTION,"",REMAINDER,""]
