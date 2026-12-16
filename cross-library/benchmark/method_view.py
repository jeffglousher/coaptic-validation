"""Describe each historical process workflow once, with step-level supporting evidence."""
from collections import Counter
from html import escape
import json

import historical_methods as ev
import response_view
from replay import require

METHOD = "Method process history"
PATCH = "Patch summaries"
HOST = "Method and overload host tests"
MARKERS = ["8132-379-1","8132-538-1","8132-544-1","8132-580-1"]
TITLES = {"methods-udp":"IPv4 UDP","methods-dtls":"IPv4 PSK DTLS",
          "methods-ipv6-udp":"IPv6 UDP","methods-ipv6-dtls":"IPv6 PSK DTLS",
          "merge-patch":"Merge Patch","json-patch":"JSON Patch"}
SCOPE = ("Windows loopback. Each row is a historical process pair. A PASS here means that the recorded "
         "codes and required bodies match the application model. The self-pair is a control. Coaptic and "
         "coap-rs share the Rust MethodResource application fixture and the webrtc-dtls backend.")
MODEL = ("Start absent with a 64-byte limit. PATCH appends c twice. Repeating iPATCH assigns final twice. "
         "FETCH selects final. Invalid input and two size refusals leave final readable. DELETE removes the value.")
DELETE = ("All 40 final DELETEs returned the fixture’s expected 4.04 after deletion. RFC 7252 §5.8.4 "
          "prefers 2.02 for an absent target. The fixture pass gives no credit for that recommendation.")
LIMIT = ("The order is fixed. Error bodies without expectations are unchecked. No message IDs, request "
         "options, wire-level duplicate check, concurrent reads "
         "or per-step server logs. No inference of atomicity, negotiated cipher, loss recovery or speed.")
SUMMARY = ("The patch summaries record the original runner’s decisions. The same eight case summaries recur byte for byte in both archives. "
           "There are no retained step receipts to verify independently. The reference driver sent the format controls separately from the named client. The independent assessment stays PARTIAL.")
OPEN = ("Open work includes independent pairs without Coaptic, native request formats, caching, concurrent "
        "atomicity, separate messages versus retransmissions, rate-limited endpoints and actual proxy hops. "
        "The local tests give no cross-peer credit. No proxy exercise follows from IPv6 transport.")
LOCAL = ("424 executions of 81 distinct owner and test combinations across six Coaptic profiles. "
         "Selection uses name segments in the owner or test for fetch, patch, ipatch, hop_limit or overload. "
         "36 executions of seven tests match the owner only. The declared contracts add 26 executions "
         "of five tests beyond the name search. No Hop-Limit name matched. These are leads for review only.")


def peer_ids(r):
    labels = {"coaptic":"suite "+r["build"]+" · lock "+r["lock"],
              "coap-rs":"coap 0.28.1 · crate SHA-256 "+ev.RUST_CRATE+" · suite "+r["controls"]+" · lock "+r["control_lock"],
              "libcoap":"source "+ev.C_SOURCE+" · mbedTLS 3.6.7 · C fixture "+r["c_fixture"]}
    return {p:labels[p]+" · image "+image for p,image in r["executables"].items()}


def profile(r):
    return "Windows loopback · "+(TITLES[r["group"]] if r["steps"] else "IPv4 UDP")


def code(value):
    return f"{value//32}.{value%32:02d}"


def outcome(r):
    if not r["steps"]:
        return "Original result "+r["original"]+" · "+json.dumps(r["facts"],sort_keys=True)
    counts = Counter(code(x["code"]) for x in r["steps"])
    details = " · ".join(f"{k} × {v}" for k,v in sorted(counts.items()))
    controls = []
    if r["facts"]["refusal"]:
        controls.append("One extra client error or timeout before the first readback")
    if r["facts"]["probe"]:
        controls.append("Separate IPv6 /test probe")
    if r["facts"]["opaque_traces"]:
        controls.append("30 opaque relay traces")
    return " · ".join([f'{len(r["steps"])} matched process responses',details]+controls)


def trials(data,host,entry):
    for i,r in enumerate(data["cases"]):
        full = bool(r["steps"])
        expected = MODEL if full else ("Replace n with 1, refuse format 42 and delete." if r["group"]=="merge-patch"
                                      else "Replace n with 3 and remove it.")
        yield entry(METHOD if full else PATCH,"/methods" if full else TITLES[r["group"]],"pair",
                    r["client"],r["server"],profile(r),"PASS" if full else "PARTIAL",outcome(r),
                    f"#/methods/cases/{i}",suite=r["build"],collector=r["suite"],core=r["core"],
                    refs=["RFC 8132 §§2–3","7252-2662-1",*MARKERS] if full else ["RFC 8132 §3",*MARKERS[1:]],
                    obligation=SCOPE if full else "Historical /patch application only · repeated summary",
                    expected=expected,oracle="historical_methods.transition · ordered readbacks" if full
                    else "Archived runner summary only",
                    evidence=f'Archive {ev.old.ARCHIVE} · {r["pointer"]} · capture {r["capture"]} · '
                             f'case {r["trace"]} · roster {r["manifest"]} · schedule index {r["coverage_index"]}',
                    limits=LIMIT+" "+DELETE if full else SUMMARY,images=peer_ids(r),sample=r["archive"],
                    related=[HOST,PATCH if full else METHOD])
    rows = response_view.host_trials(data["local"],host,entry,HOST,"methods",[METHOD,PATCH])
    for source,row in zip(data["local"],rows,strict=True):
        how = "test name" if ev.LOCAL_PATTERN.search(row["case"]) else (
              "owner only" if ev.LOCAL_PATTERN.search(source["owner"]) else "contract only")
        row["applicability"] = f"Local {how} match · context only, no clause credit"
        row["sample"] = how
        yield row


def export(data):
    for i,r in enumerate(data["cases"]):
        for s in r["steps"]:
            yield dict(campaign=r["archive"],runner=r["suite"],coaptic=r["core"],suite_build=r["build"],
                       client=r["client"],server=r["server"],profile=profile(r),
                       client_build=peer_ids(r)[r["client"]],server_build=peer_ids(r)[r["server"]],
                       step=s["index"]+1,method=s["method"],request_hex=s["request"],
                       expected_code=code(s["expected_code"]),actual_code=code(s["code"]),
                       check_body=s["expected"] is not None,expected_hex=s["expected"],actual_hex=s["reply"],
                       initial_model_exists=s["before"] is not None,initial_model_hex=s["before"],
                       final_model_exists=s["after"] is not None,final_model_hex=s["after"],
                       response_sha256=s["receipt"],pointer=f'#/methods/cases/{i}/steps/{s["index"]}',
                       source=f'{r["pointer"]}/evidence/steps/{s["index"]}',archive_sha256=ev.old.ARCHIVE)


def step_table(r,table):
    def value(x,absent="absent"):
        return absent if x is None else escape(bytes.fromhex(x).decode("ascii",errors="backslashreplace")) or "empty"
    return table(["Step","Method","Request","Expected","Observed","Model after"],
        [[str(s["index"]+1),s["method"],value(s["request"]),
          code(s["expected_code"])+" · "+value(s["expected"],"any body"),
          code(s["code"])+" · "+value(s["reply"]),value(s["after"])] for s in r["steps"]],
        f'{r["client"]} → {r["server"]} · {TITLES[r["group"]]} · Coaptic {r["core"][:12]} · '
        "ASCII · state is a model checked on readbacks")


def counts(data):
    cases = data["cases"]
    require(Counter((r["archive"],r["name"]) for r in cases)==Counter(
             (k,n) for k in ev.ARCHIVES for n in ev.schedule()),"changed method inventory")
    n = sum(bool(r["steps"]) for r in cases)
    steps = sum(len(r["steps"]) for r in cases)
    required = sum(s["expected"] is not None for r in cases for s in r["steps"])
    require((n,steps,required)==(40,1160,880),"incomplete method history")
    return (f"Together the two archives list all {len(cases)} scheduled entries in this subset. "
            f"{n} workflows matched all {steps:,} codes and {required} required bodies. "
            f"The other {steps-required} error bodies were unconstrained. "
            f"{len(cases)-n} entries have summaries only.")


def render(data,table):
    rows = []
    for i,r in enumerate(data["cases"]):
        full = bool(r["steps"])
        label = TITLES[r["group"]]
        pair = escape(r["client"]+" → "+r["server"])
        digest = r["core"][:12]
        detail = step_table(r,table) if full else '<p>'+SUMMARY+'</p>'
        grade = "PASS" if full else "PARTIAL"
        scope = "application model" if full else "repeated summary"
        rows.append([pair+f'<small>Coaptic {digest}</small>',label,
                 f'<strong data-grade="{grade}">{grade}</strong> · {scope}',
                 f'<details><summary><span class="sr">{pair} · {label} · {digest} · </span>'
                 +escape(outcome(r))+'</summary>'+detail+
                 f'<p>Original result {r["original"]} · runner {r["suite"]} · #/methods/cases/{i}</p></details>'])
    return ('<section id="methods"><h2>Historical method workflows</h2><p>'+counts(data)+'</p><p>'+SCOPE+
        '</p><p>'+MODEL+'</p><p>'+DELETE+' <a href="#marker-7252-2662-1">Review DELETE</a></p><p>'+LIMIT+'</p><p>'+SUMMARY+'</p>'
        '<p><a href="methods.csv">Download process steps</a> · <a href="#marker-8132-538-1">Review atomicity</a></p>'+
        table(["Client → server","Profile or format","Independent result","Review responses"],rows,
              "Windows loopback · fixed order · patch summaries use IPv4 UDP")+
        '<h3>Host tests and open requirements</h3><p>'+LOCAL+'</p><p>'+OPEN+'</p></section>')


def markdown(data):
    return ["","## Historical method workflows","",counts(data),"",SCOPE,"",MODEL,"",DELETE,"",LIMIT,"",SUMMARY,"",LOCAL,"",OPEN,
            "","[Process responses](methods.csv) · [Review cases](index.html#methods)",""]
