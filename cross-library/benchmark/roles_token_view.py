"""Separate token echo, discovery, refusal, delivery and client outcome in every view."""
from collections import Counter
from html import escape
import json

import roles_token_evidence as ev
from roles_token_evidence import BOUNDARY,MATRIX,base,pairs
from replay import require

STACKS = base.server.u.STACKS
NAMES = dict(zip(STACKS,("Coaptic","libcoap","plgd/go-coap","coap-rs","aiocoap"),strict=True))
PROFILES = {"common":"Common server","wide":"32-byte server"}
CONTROLS = {"reference":"Wrong suffix then matching ACK","challenge":"Single matching ACK"}
MARKERS = ["7252-1901-1","7252-1951-1","7252-1955-1","7252-1956-1","8974-204-1"]
PROBE = ["8974-298-1","8974-304-1"]
REFUSAL = ["8974-346-1","8974-349-1","8974-351-1"]
LIMITS = ("Stateful, unprotected IPv4 loopback. No claim about randomness, active-token uniqueness, "
          "security, proxying, production capacity or timing. Socket numbers are per-trial aliases.")
SEPARATE = ("Compare CORE_10 for a nonempty token, CORE_11 for a separate response and CORE_12 for "
            "an empty token. None establishes extended support.")


def length(n):
    return "automatic" if n is None else f"{n} bytes"


def common(run,group,slot,name,actor,other,role,profile,n,trial,grade,actual,expected,oracle,limits,
           images,detail,*,probe=False,seed="",extra=""):
    plan = run["plan"]
    proof = plan["proof"]
    path = "boundary" if group==BOUNDARY else "directions"
    ids = {key:proof["versions"][key]+" · "+image for key,image in images.items()}
    refs = ["7252/5.3.1","7252/5.3.2","8974/2.1","8974/2.2.2",*MARKERS]
    if probe:
        refs.extend(PROBE)
    if role!="client" and n and n>8:
        refs.extend(REFUSAL)
    if role=="server":
        refs.extend(["7252/5.2.3","7252-1958-1"])
    if group==MATRIX and actor=="coap-rs":
        extra+=" Length client source "+plan["client_source"]+" · build "+ev.CLIENT_BUILD+"."
    scope = "Ordinary /test control only. " if n is None or n<=8 else ""
    if probe:
        scope += "Discovery uses a separate 32-byte token. " if group==MATRIX else "32-byte discovery without /test. "
    obligation = ("Conditional on length and role. "+scope+
                  "Client and server credit require separate evidence. "+SEPARATE)
    info = (name+" · "+run["captures"][name]+" · role build "+ev.BUILD+" · builder "+plan["builder"]+
            (" · "+seed if seed else "")+extra)
    return dict(group=group,role=role,actor=actor,other=other,profile=profile,
                case="I-EXT-TOKEN" if role=="pair" else "P-EXT-TOKEN",grade=grade,
                actual=f"{length(n)} · {actual}\n{detail}",pointer=f"#/extensions/{path}/{slot}",
                suite=proof["suite"],core=proof["core"],collector=plan["observer"],images=ids,
                sample=trial+" · "+length(n),refs=refs,related=["CORE_10","CORE_11","CORE_12"],
                expected=expected,oracle=oracle,limits=LIMITS+" "+limits,obligation=obligation,evidence=info)


def expectation(a,b):
    expected = ("Require a matching full-token discovery response, including an error. " if a=="libcoap" else "")
    expected += ("Exact full-token 2.05 ACK and native RESULT 69 with "+
                 ("a 16-byte nonce-bound challenge" if b=="challenge" else "the body qualification")+
                 " by three seconds. Require a clean exit and an observed closing window.")
    if b=="reference":
        expected += " Disregard a wrong token suffix carrying a different body before the correct ACK."
    return expected


def describe(r):
    v = r["result"]
    note = ""
    if r["exit"] and not r["killed"]:
        note = f' Client exited {r["exit"]}.'
        if r["exit"]==101:
            note += " Cause unverified."
    elif r["killed"]:
        note = " Stopped by observer."
    if v["receipt"] and v["status"]!="PASS":
        note += " Application receipt verified separately."
    if v["sent"]==0:
        note += (" No fixture response was injected for this GET." if r["profile"]=="fixture"
                 else " No /test GET reached the recipient.")
    return v["reason"].rstrip(".")+"."+note


def observed(meta):
    """Return the wire length only for a decoded /test GET."""
    r = meta["event"]
    if "tx" in r:
        return None if meta["probe"] else len(base.server.token(bytes.fromhex(r["tx"]))[0])
    for e in r["events"]:
        if "tx" in e:
            tok = base.boundary.decode(bytes.fromhex(e["tx"]))
            if tok is not None:
                return len(tok)
        elif e["side"]=="client":
            packet = bytes.fromhex(e["packet"])
            if pairs.request(r["client"],r["length"],packet)=="get":
                return len(base.server.token(packet)[0])
    return None


def states(meta):
    r,v = meta["event"],meta["result"]
    if "tx" in r:
        reply = "discovery only" if meta["probe"] else "matched" if v["outcome"]=="echo" else v["outcome"]
        return reply,"no client under test"
    if "sent" not in v:
        if not r["events"]:
            return "no GET","local refusal" if v["status"]=="NOT IMPLEMENTED" else "not reached"
        return ("matched" if r["events"][0]["rx"] else "no reply",
                "verified" if v["status"]=="PASS" else "missing or mismatched")
    if not v["sent"]:
        return "not reached","not reached"
    if not v["useful"]:
        return v["response"] or "no reply","no matching service reply"
    return "matched","verified" if v["receipt"] else "missing or mismatched"


def outcome(r):
    v = r["result"]
    body,receipt = states(dict(event=r,result=v))
    first = r["output"]["first"]
    observed_first = "No output observed." if first is None else f"First output at {first} ns."
    probe = "32-byte discovery" if v["probes"] else "Discovery"
    return (f'{probe} · {v["discovery"] or ("no response" if v["probes"] else "not attempted")}. '
            f'GETs · {v["sent"]}. Response · {v["response"] or ("none" if v["sent"] else "not reached")}. '
            f'GET body · {body}. Client receipt · {receipt}. '
            f'Exit · {r["exit"]}. Output · {r["output"]["stdout"].strip() or "none"}. '
            f'Closing traffic · {v["closing"]}. {observed_first} '
            f'Process interval · {r["ns"]} ns. Diagnostics SHA-256 · {r["output"]["stderr"]}.')


def records(data):
    prior = data["boundary"]
    for i,r in enumerate(prior["servers"]):
        a = r["actor"]
        for j,(event,v) in enumerate(zip(r["events"],r["result"]["results"],strict=True)):
            n = v["length"]
            expected = "Return 2.05 with the complete token and body qualification for GET /test."
            if v["discovery"]:
                expected = "Echo the discovery token in a response to GET with only If-None-Match. Errors can show recognition."
            elif r["profile"]=="wide" and n>32:
                expected = "Permanent configured limit. Prefer 4.00 with the full token. A refusal gives no GET credit."
            action = "Discovery" if v["discovery"] else "GET"
            actual = action+" · "+v["outcome"]+". "+v["reason"]+"."
            if j in r["result"]["differences"]:
                actual+=" The retained first-reply reader classified this differently."
            code = v["code"]
            detail = (f'Response code · {code>>5}.{code&31:02}. ' if code is not None else "")+(
                      f'Observed interval · {event["span_ns"]} ns. Closing traffic · {len(event["window"]["extra"])}. '
                      f'Request · {event["tx"]}. Replies · '+(", ".join(x["packet"] for x in event["series"]) or "none"))
            args = common(prior,BOUNDARY,f"servers/{i}/events/{j}",f"server-{i:02}.json",a,"","server",
                          PROFILES[r["profile"]],n,f"{action} {j+1}",v["verdict"],actual,expected,
                          "roles_token_server.check_event and roles_token_server.review",base.server.POLICY["limits"],
                          {a:r["binary"]},detail,probe=v["discovery"],seed=f"Deterministic stimulus {j}")
            yield args,dict(n=n,index=j,profile=r["profile"],probe=v["discovery"],event=event,result=v)
    for i,r in enumerate(prior["clients"]):
        a,n = r["client"],r["length"]
        v = r["result"]
        detail = f'Exit · {r["exit"]}. stdout · {r["stdout"].strip()}. Process and drain · {r["ns"]} ns.'
        args = common(prior,BOUNDARY,f"clients/{i}",f"client-{i:02}.json",a,"","client",
                      "Port-bound challenge",n,f"Client {i+1}",v["status"],v["reason"]+".",
                      "Verify a 16-byte challenge bound to the nonce, both ports and GET. Distinguish typed local refusal.",
                      "token_clients.outcome with roles_token_run.client_result",
                      base.boundary.POLICY["limits"]+" Recomputing the challenge requires private ports before redaction.",
                      {a:r["binary"]},detail,seed="Nonce "+r["nonce"])
        meta = dict(n=n,index=i,profile="boundary",probe=False,event=r,result=v)
        if (size:=observed(meta)) is not None:
            args["actual"]+=f" Observed /test token · {size} bytes."
        yield args,meta
    live = data["directions"]
    for i,r in enumerate(live["rows"]):
        a,b,n = r["client"],r["server"],r["length"]
        v = r["result"]
        native = r["profile"]!="fixture"
        images = {a:r["images"]["client"]}
        if native:
            images[b] = r["images"]["server"]
        expected = expectation(a,b)
        limits = pairs.POLICY["limits"] if b=="reference" else (
            "Observed stdout can lag emission. Fresh processes give no same-session recovery credit.")
        args = common(live,MATRIX,f"rows/{i}",ev.runtime.name(i),a,b if native else "","pair" if native else "client",
                      PROFILES[r["profile"]] if native else CONTROLS[b],n,f"Slot {i:03}",v["status"],describe(r),expected,
                      "roles_token_pairs.verified and roles_token_evidence.diagnostics",limits,
                      images,outcome(r),probe=a=="libcoap",seed=("Nonce " if b=="challenge" else "Trial ID ")+r["nonce"])
        meta = dict(n=n,index=i,profile=r["profile"] if native else b,probe=False,event=r,result=v)
        if (size:=observed(meta)) is not None:
            args["actual"]+=f" Observed /test token · {size} bytes."
        yield args,meta


def trials(data,entry):
    for args,_ in records(data):
        yield entry(**args)


def export(data):
    for item,meta in records(data):
        role = item["role"]
        r,v = meta["event"],meta["result"]
        native = item["group"]==MATRIX
        client = role!="server"
        reply,receipt = states(meta)
        yield dict(campaign=item["group"],slot=meta["index"],sample=item["sample"],role=role,
                   actor=item["actor"],server=item["other"] or (item["actor"] if not client else ""),
                   profile=item["profile"],requested_bytes=meta["n"] if meta["n"] is not None else "automatic",
                   observed_test_bytes=observed(meta),discovery_bytes=32 if meta["probe"] or v.get("probes") else "",
                   verdict=item["grade"],observed=item["actual"],expected=item["expected"],
                   discovery=v.get("discovery") if native else v.get("outcome") if meta["probe"] else "",
                   gets=v.get("sent",""),probe_requests=v.get("probes",""),response=v.get("response",v.get("outcome","")),
                   response_code=v.get("code",""),get_reply=reply,client_receipt=receipt,
                   exit=r.get("exit",""),stopped=r.get("killed",""),elapsed_ns=r.get("span_ns",r["ns"]),
                   oracle=item["oracle"],applicability=item["obligation"],limitations=item["limits"],
                   references=" ".join(item["refs"]),suite=item["suite"],collector=item["collector"],
                   images=json.dumps(item["images"],sort_keys=True),evidence=item["evidence"],pointer=item["pointer"])


def coverage(data):
    """Keep automatic controls outside the explicit-length grid."""
    actual = {(r["client"],r["server"],r["profile"],r["length"]):(i,r)
              for i,r in enumerate(data["directions"]["rows"]) if r["profile"]!="fixture"}
    seen = 0
    for client in STACKS:
        for server,profile in base.server.SERVERS:
            if client==server:
                continue
            for n in pairs.prior.LENGTHS+((None,) if client=="aiocoap" else ()):
                key = client,server,profile,n
                test_bytes,probe_bytes = None,None
                if key in actual:
                    i,r = actual[key]
                    result = r["result"]
                    seen += 1
                    test_bytes = observed(dict(event=r))
                    probe_bytes = 32 if result["probes"] else None
                    grade = result["status"]
                    reason = describe(r)
                    reached = result["sent"]>0
                    pointer = f"#/extensions/directions/rows/{i}"
                else:
                    grade = "NOT TESTED"
                    reason = pairs.POLICY["gaps"][client]
                    reached,pointer = False,""
                yield dict(client=client,server=server,profile=PROFILES[profile],
                           requested_bytes=n if n is not None else "automatic",scheduled=key in actual,
                           observed_test_bytes=test_bytes,discovery_bytes=probe_bytes,
                           get_forwarded=reached,verdict=grade,reason=reason,pointer=pointer)
    require(seen==len(actual)==86,"unaccounted token paths")


def highlights(data):
    live = data["directions"]["rows"]
    native = [r for r in live if r["profile"]!="fixture"]
    sent = sum(bool(r["result"]["sent"]) for r in native)
    receipt = sum(r["result"]["receipt"] for r in native)
    tally = Counter(r["result"]["status"] for r in native)
    grid = list(coverage(data))
    blocked = sum(not r["scheduled"] for r in grid)
    extended = Counter(r["verdict"] for r in grid if type(r["requested_bytes"]) is int and r["requested_bytes"]>8)
    passed = Counter(r["length"] if r["length"] in (8,None) else "extended"
                     for r in native if r["result"]["status"]=="PASS")
    return [
        f'{len(native)} native trials across 20 directions. The relay forwarded a /test GET in {sent} trials. '
        f'{receipt} produced an exact client receipt. The full profile had {tally["PASS"]} passes, '
        f'{tally["PARTIAL"]} partial results and {tally["FAIL"]} failures.',
        f'Of {sum(extended.values())} combinations above eight bytes, {extended["PASS"]} passed, '
        f'{extended["FAIL"]} failed, {extended["PARTIAL"]} were partial and {extended["NOT TESTED"]} were unscheduled. '
        f'The other passes used eight bytes ({passed[8]}) or automatic tokens ({passed[None]}).',
        "Of the 24 native trials without a forwarded /test GET, 18 stopped at discovery and six had malformed requests.",
        "One ordinary receipt followed a Reset during discovery. In slot 055 libcoap completed an 8-byte GET "
        "with plgd/go-coap. The 32-byte probe did not establish support. Slot 050 with Coaptic returned "
        "4.00 with the full probe token and completed the ordinary GET.",
        "The coap-rs client timed out at 9 and 12 bytes despite matching replies in six native trials. "
        "At 13 bytes, its first token byte occupied the extension field. The relay withheld 12 datagrams across six native trials, including one retry per trial. "
        "These failures give no result for the intended servers.",
        "Coaptic exited 101 after Resets from the common libcoap and plgd/go-coap servers in eight trials. "
        "Only diagnostic digests remain. The cause is unresolved.",
        "Both 32-byte configurations completed all five lengths in both directions. In separate fixture trials, "
        "libcoap completed every clean challenge and missed all five two-ACK deadlines. "
        "Missing output cannot establish that a wrong token was accepted.",
        f"{blocked} of 140 explicit length combinations lack a usable client setting. "
        "Six automatic-token trials are additional controls. No approval to exclude missing cells."
    ]


def label(item,meta):
    v,r = meta["result"],meta["event"]
    if item["role"]=="server":
        if meta["probe"] and v["code"] is not None:
            return "Recognized"
        if v["code"] is not None:
            return f'{v["code"]>>5}.{v["code"]&31:02}'
        return v["outcome"]
    if item["group"]==BOUNDARY:
        return "Local refusal" if not r["events"] else "Receipt" if item["grade"]=="PASS" else "No receipt"
    if r["exit"]==101:
        return "Reset · exit 101"
    if not v["sent"]:
        return "Withheld" if v["status"]=="FAIL" else "GET not reached"
    if v["receipt"]:
        return "Receipt" if item["grade"]=="PASS" else "Receipt · probe reset"
    if v["useful"]:
        return "No receipt"
    return v["response"] or "No reply"


def render(data,table,verdict):
    items = list(records(data))
    def cell(pair):
        item,m = pair
        route = item["actor"]+" "+item["role"] if not item["other"] else item["actor"]+" client to "+item["other"]+" server"
        context = " · ".join([route,item["profile"],item["sample"]])
        info = [item["actual"],"Expected · "+item["expected"],item["obligation"],item["oracle"],item["limits"],
                "References · "+", ".join(item["refs"]), "Suite · "+item["suite"],"Collector · "+item["collector"]]
        for actor,identity in item["images"].items():
            info.append(actor+" · "+identity)
            if actor=="coaptic":
                info.append("Coaptic · "+item["core"])
        info.extend([item["evidence"],item["pointer"]])
        return verdict(item["grade"],"\n".join(info),context=context)+"<small>"+escape(label(item,m))+"</small>"
    out = ['<section id="extensions"><h2>Token lengths and client completion</h2>',
           '<p><a href="tokens.csv">213 observations</a> · <a href="token-coverage.csv">Directed coverage and gaps</a> · '
           '<a href="#marker-7252-1901-1">Token echo</a> · <a href="#marker-7252-1956-1">Matching</a> · '
           '<a href="#marker-8974-298-1">Discovery</a> · <a href="#marker-8974-351-1">Refusal</a></p>',
           "<p>"+escape(LIMITS)+" Open each verdict for evidence. The profile applies to the server. "
           "Coaptic and libcoap clients use their 32-byte builds throughout.</p>",
           "<ul>"+"".join("<li>"+escape(s)+"</li>" for s in highlights(data))+"</ul>",
           "<h3>Server probes</h3><p>Each column follows one server process in request order. "
           "Only 2.05 with the expected content indicates GET service. Discovery and over-limit refusals "
           "have different criteria. The first and last 8-byte controls check the same session.</p>"]
    for profile,actors in (("common",STACKS),("wide",pairs.WIDE)):
        servers = {(r["actor"],m["index"]):(r,m) for r,m in items if r["role"]=="server" and m["profile"]==profile}
        out.append(table(["Probe · bytes",*[NAMES[a] for a in actors]],
                         [[f'{i+1}. {"Discovery" if i==base.server.DISCOVERY else "GET"} · {n}',
                           *[cell(servers[a,i]) for a in actors]] for i,n in enumerate(base.server.LENGTHS)],
                         PROFILES[profile]+" · sequential UDP probes"))
    out.append("<h3>Client controls</h3><p>A single matching ACK carries a fresh challenge. "
               "The two-ACK fixture first sends a wrong token suffix. It waits at least 25 ms before the correct ACK. "
               "On repeated requests the fixture repeats the response. A trailing 8-byte control uses a fresh client.</p>")
    for profile,title in [("boundary","Earlier port-bound challenge"),("challenge",CONTROLS["challenge"]),
                          ("reference",CONTROLS["reference"])]:
        tests = {(a,n):[cell((r,m)) for r,m in items if r["role"]=="client" and m["profile"]==profile
                        and r["actor"]==a and m["n"]==n] for a in STACKS for n in (*pairs.prior.LENGTHS,None)}
        out.append(table(["Length",*[NAMES[a] for a in STACKS]],
                         [[length(n),*["".join(tests[a,n]) or "Unscheduled" for a in STACKS]]
                          for n in (*pairs.prior.LENGTHS,None)],title+" · individual attempts"))
    out.append("<h3>Native client → server</h3><p>Rows specify the requested length. Columns identify the receiving "
               "server. A scheduled pair can fail before delivery. Self-pairs are outside this cross-library grid. "
               "All six automatic client controls used two bytes on the wire. They stay outside the explicit lengths.</p>")
    for actor,limit in pairs.POLICY["gaps"].items():
        out.append(f'<p><b>{escape(NAMES[actor])}</b> · {escape(limit)}.</p>')
    directions = {m["index"]:(r,m) for r,m in items if r["role"]=="pair"}
    for profile,actors in (("common",STACKS),("wide",pairs.WIDE)):
        grid = []
        for client in STACKS:
            for n in (*pairs.prior.LENGTHS,*((None,) if client=="aiocoap" else ())):
                cells = []
                for server in actors:
                    key = (client,server,profile,n)
                    if client==server:
                        cells.append("Self")
                    elif key in pairs.SLOTS:
                        cells.append(cell(directions[pairs.SLOTS.index(key)]))
                    else:
                        cells.append(verdict("NOT TESTED",pairs.POLICY["gaps"][client],
                                             context=f"{client} to {server} · {profile} · {length(n)}"))
                grid.append([f"{NAMES[client]} · {length(n)}",*cells])
        out.append(table(["Client · token",*[NAMES[a] for a in actors]],grid,
                         PROFILES[profile]+" · each cell is one direction and length"))
    out.append("</section>")
    return "".join(out)


def markdown(data):
    lines = ["","## Token lengths and completion","",LIMITS,"",
             "[Trials](tokens.csv) · [Every directed length and missing prerequisite](token-coverage.csv)","",
             *["- "+s for s in highlights(data)],"",
             "Server results below are independent of client controls. A successful discovery or limit refusal "
             "does not earn GET service credit.","",
             "| Server | Configuration | GETs | Matching 2.05 | Refusals | Resets | No reply | Malformed | Discovery |",
             "|---|---|---:|---:|---:|---:|---:|---:|---|"]
    for row in data["boundary"]["servers"]:
        values = row["result"]["results"]
        c = Counter(v["outcome"] for v in values if not v["discovery"])
        [probe] = [v for v in values if v["discovery"]]
        discovery = "Recognized" if probe["code"] is not None else probe["outcome"]
        fields = [NAMES[row["actor"]],PROFILES[row["profile"]],sum(c.values()),c["echo"],c["refused"],
                  c["reset"],c["timeout"],c["malformed"],discovery]
        lines.append("| "+" | ".join(map(str,fields))+" |")
    lines.extend(["",*[f"- {NAMES[k]} · {v}." for k,v in pairs.POLICY["gaps"].items()]])
    return lines
