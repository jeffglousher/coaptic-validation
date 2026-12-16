"""Report individual historical OSCORE observations without upgrading a product."""
from html import escape

import process_protected as oc
from replay import require

GROUP="OSCORE process history"
REFS=["RFC 8613 §§7.1, 8, C.1","8613-2148-1","8613-2251-1","8613-2277-1","8613-2361-1"]
INNER=["8613-1104-1","8613-1105-1","7959-555-1","9175-738-1","9175-1049-1"]
QREFS=["9177-498-1","9177-804-1"]
ADDITIONAL=["8613-2034-1","8613-2252-1"]
RETRY=("These retrospective archive checks use relay timestamps. The first retry gap must be 1.95–3.25 s. "
       "For retry n, scale that range by 2 to the power n−1. The gap must also match the first observed gap "
       "times that factor within 100 ms plus 25 ms times the factor. These are fixture tolerances. "
       "They establish neither a protocol deadline nor a performance threshold.")
SCOPE=("Two Windows IPv4 UDP loopback runs used the public RFC 8613 C.1 fixture. The 60 observations cover "
       "26 schedule entries. They give no credit for durable state, proxy reassembly or routed operation. "
       "The historical relay mode dtls-reconnect means pass-through with no DTLS in these OSCORE runs. "
       "Repeat fixture inputs are expected. These observations are unranked.")
BLOCK=("All 18 Block1 uploads and 18 Block2 downloads have a complete authenticated 2,000-byte body at "
       "the relay. The first 1,024 bytes and final 976 bytes are checked against the fixture. "
       "Eight loss schedules dropped a protected response. Four dropped only an Empty ACK before "
       "a separate protected response. Only the first eight demonstrate protected response loss.")
DUP=("On each of eight request duplications with a Coaptic server, the relay saw a repeated protected "
     "response. With a libcoap server all four instead have an additional unprotected 4.01. "
     "Neither observation establishes which internal check ran or how many times the application ran.")
Q=("In both permanent-loss schedules, every protected Created was dropped. Both clients timed out. "
   "The upload readbacks still advanced from 3:3 to 4:4. The next wrong-key controls also timed out, "
   "with unchanged 4:4 readbacks. Fresh valid requests then completed with 5:5. Each pair of counts "
   "records accepted bodies first and handler calls second. The upload budgets were 6,500 ms for "
   "permanent reply loss and 700 ms for the wrong-key control. Host time includes process startup.")
STATE=("All six state histories have authenticated readbacks after both attempted writes. "
       "The unprotected control has a 4.01 receipt only. The six counter histories retain a final "
       "value of two without enough receipts to attribute each change.")
LIMIT=("OSCORE, UDP and public fixture only. Historical archive checks do not measure latency or establish general compliance.")
BLOCK_LIMIT=("The warm-up, wrong-key call and later recovery have no packet captures. The timeout receipt cannot "
             "establish why the call stopped.")
Q_LIMIT=("PASS means the specified relay sequence, client outcome and readbacks agree. Count reads have client "
         "receipts without packet captures. A timeout is never counted as a useful completion.")
Q_NAMES=["Initial transfer","First request dropped","First Created dropped","All Created replies dropped",
         "Wrong-key control","Fresh recovery"]
Q_EXPECT=["One complete upload and Created.","Exact request retry, Created and one effect.",
          "Exact separate response retry, client ACK and one effect.","No Created delivered, timeout with a 6,500 ms budget and one effect.",
          "Timeout with a 700 ms budget and no count change.","A new upload, Created and final count 5:5."]


def parts(data):
    for group in data["protected"]:
        row=data["rows"][group["process"]]
        p=data["manifest"]["cases"][row["schedule"]]
        b=data["builds"][row["archive"]]
        for j,case in enumerate(group["cases"]):
            yield group["process"],row,p,b,j,case


def classic(row,p,c):
    upload=row["name"].startswith("oscore-upload-")
    name="Block1 POST" if upload else "Block2 GET"
    c_server=p["server"]=="libcoap"
    expected="Verify two Inner blocks, exact bytes, the control timeout and a subsequent successful read."
    refs=REFS+INNER+["7959-745-1" if upload else "7959-656-1"]
    mode=c["mode"]
    label={"dtls-reconnect":"No injected change","drop-reply":"Drop first reply",
           "duplicate-request":"Duplicate first request"}[mode]
    detail="2.01 Created. Later readback 1:1." if upload else "2.05 Content. Later read returned the full body."
    if upload:
        detail+=" Final Block1 option "+("absent." if c_server else "present.")
    if mode=="drop-reply":
        detail+=(" Empty ACK dropped. Separate protected response forwarded." if c_server else
                 " Protected response dropped. The request and response recurred byte for byte.")
    if mode=="duplicate-request":
        refs+=["8613-2034-1"]
        if c_server:
            detail+=" Additional unprotected 4.01 before client ACK."
        else:
            order=[ev["step"] for ev in c["events"]]
            placement="before" if order.index("again")<order.index("request1") else "after"
            detail+=f" Protected response repeated {placement} the next request."
    detail+=(" Stable Inner Request-Tag and changed Token." if p["client"]=="libcoap" else
             " No Inner Request-Tag. Same Token, distinct request bindings.")
    limits=BLOCK_LIMIT+(" The earlier upload readback is missing." if upload else "")
    actual="Authenticated 2,000 bytes. Wrong-key call reported timeout. "+detail
    return name,label,expected,actual,limits,refs


def describe(row,p,j,c):
    review=row["review"]
    if review==oc.BLOCK:
        return classic(row,p,c)
    if review==oc.Q:
        value=lambda k:str(c[k])+":"+str(c[k])
        detail=("Client timeout." if j in (3,4) else "2.01 Created and client ACK.")
        actual=(f'{detail} Readbacks {value("before")} → {value("after")}. '
                f'{c["body"]:,} distinct upload bytes seen. Created drops {c["drops"]}. '
                f'Request loss retries {c["request_repairs"]}. Response retries {c["response_repairs"]}.')
        if j==4:
            actual+=" Wrong-key fixture only. Unprotected refusal visible."
        if j==5:
            actual+=" Additional final readback 5:5."
        return "Q-Block1 POST",Q_NAMES[j],Q_EXPECT[j],actual,Q_LIMIT,REFS+QREFS+["8613-2252-1"]
    if review==oc.STATE:
        refusal="Unprotected 4.00 visible." if p["server"]=="libcoap" else "No reply in the trace."
        actual=("Protected GET and PUT succeeded. Wrong-key PUT timed out. "+refusal+
                " Unprotected PUT returned 4.01. Both following protected GETs returned alpha.")
        if p["server"]=="libcoap":
            actual+=" One authenticated Echo round on the initial GET."
        return ("State readback","Write controls","Keep the created value after each refused write.",actual,
                "No trace for the unprotected PUT. No persistent-state claim.",REFS+["8613-2252-1"])
    require(review==oc.FAULT,"unknown OSCORE group")
    return ("Counter","Final receipt","Two accepted increments. Control inputs must leave the counter unchanged.",
            "Client timeout and final GET receipt with value 2.",
            "Only receipt and timing checks. The intermediate reads and accepted POST receipts are missing. "
            "Cannot attribute the two increments or infer a mechanism.",["RFC 8613 §7.4","8613-2030-1","8613-2251-1"])


def verdict(row):
    return "PASS" if row["review"]==oc.Q else "PARTIAL"


def trial_pointer(row,j):
    return row["linked"]+f"/cases/{j}"


def source(row,j):
    base=row["pointer"]+"/evidence"
    leaf={oc.BLOCK:"transfers",oc.Q:"schedules"}.get(row["review"])
    return base+(f"/{leaf}/{j}" if leaf else "")


def final_source(row,j):
    return row["pointer"]+"/evidence/final_readback" if row["review"]==oc.Q and j==5 else ""


def budgets(row,c):
    kind=row["review"]
    if kind==oc.STATE:
        return [6000,6000,1500,6000,6000,6000]
    if kind==oc.FAULT:
        return [500,6000]
    if kind==oc.Q:
        return [6000,700 if c["mode"]=="wrong-key" else 6500,6000]+([6000] if "last_readback_ns" in c else [])
    return [6500,500,6000]


def profile(label):
    return "Windows IPv4 loopback · UDP · OSCORE C.1 · "+label


def trials(data,entry):
    for i,row,p,b,j,c in parts(data):
        name,label,expected,actual,limit,refs=describe(row,p,j,c)
        client,server=p["client"],p["server"]
        fault=c["mode"] in ("drop-reply","duplicate-request","drop-request","drop-once","drop-permanent")
        evidence=source(row,j)
        if last:=final_source(row,j):
            evidence+=" · additional final readback "+last
        if c.get("retry_ns"):
            refs+=["7252-1167-1","7252-1196-1"]
            limit+=" "+RETRY
        oracle={oc.Q:"q_transfer",oc.STATE:"state_readback",oc.BLOCK:"classic",oc.FAULT:"counter"}[row["review"]]
        yield entry(GROUP,name,"pair",client,server,profile(label),verdict(row),actual,trial_pointer(row,j),
                    suite=b["build"],collector=b["suite"],core=b["core"],refs=refs,
                    obligation="Retained "+row["name"]+" · "+label,expected=expected,
                    oracle="process_protected."+oracle+(" · aiocoap 0.4.16" if row["review"]!=oc.FAULT else ""),
                    stimulus="injected" if fault else "",images=oc.cap.relay.peer_ids(b),
                    limits=limit+" "+LIMIT,evidence=f'{evidence} · parent evidence SHA-256 {row["sha256"]} · '
                    f'archive {oc.cap.methods.old.ARCHIVE}',sample=f'Entry {i+1} · schedule {j+1} · {row["archive"]}')


def details(row,c):
    kind=row["review"]
    if kind==oc.STATE:
        times=[s["host_ns"] for s in c["steps"]]
        times.insert(4,c["unprotected_host_ns"])
        return ("GET, PUT, control, read, unprotected PUT, read",times,c["steps"])
    if kind==oc.FAULT:
        return ("control, final read",[c["timeout_ns"],c["final_ns"]],[])
    if kind==oc.Q:
        roles="read, upload, read"
        times=list(c["host_ns"])
        if "last_readback_ns" in c:
            roles+=", final read"
            times.append(c["last_readback_ns"])
        return roles,times,[c]
    return "transfer, control, read",c["host_ns"],[c]


def export(data):
    for i,row,p,b,j,c in parts(data):
        name,label,expected,actual,limit,refs=describe(row,p,j,c)
        roles,times,steps=details(row,c)
        events=[ev for s in steps for ev in s["events"]]
        yield dict(entry=i+1,archive=row["archive"],client=p["client"],server=p["server"],workflow=name,
                   transport="UDP",security="OSCORE",profile=profile(label),
                   client_budgets_ms=" ".join(map(str,budgets(row,c))),
                   retry_gaps_ns=" ".join(map(str,c.get("retry_ns",[]))),
                   additional_readback_source=final_source(row,j),
                   schedule=j+1,original_mode=c["mode"],condition=label,verdict=verdict(row),
                   expected=expected,observed=actual,limitations=limit+(" "+RETRY if c.get("retry_ns") else ""),
                   host_call_order=roles,
                   host_totals_ns=" ".join(map(str,times)),
                   checked_packets=len(events),relay_drops=sum(ev["action"]=="drop" for ev in events),
                   relay_duplicates=sum(ev["action"]=="duplicate" for ev in events),
                   first_transfer_ns=c["result_ns"] if row["review"] in (oc.Q,oc.BLOCK) else None,
                   inner_block_bytes=c.get("body",oc.SIZE if row["review"]==oc.BLOCK else None),
                   body_sha256=oc.BODY_DIGEST if row["review"]==oc.BLOCK or c.get("body")==oc.SIZE else "",
                   trace_sha256=" ".join(s["trace_sha256"] for s in steps),
                   runner=b["suite"],core=b["core"],build_suite=b["build"],
                   source=source(row,j),parent_sha256=row["sha256"],pointer=trial_pointer(row,j))


def render(data,table):
    output=[]
    for i,row,p,b,j,c in parts(data):
        name,label,expected,actual,limit,refs=describe(row,p,j,c)
        roles,times,steps=details(row,c)
        marker=f"{i+1}.{j+1}"
        detail=(f'<details><summary>Evidence<span class="sr"> {marker}</span></summary>'
                f'<p>Expected · {escape(expected)}</p><p>{escape(limit)}</p>'
                f'<p>Host calls · {roles}. Totals in ns · '+", ".join(map(str,times))+".</p>")
        detail+="<p>Client budgets in ms, same order · "+", ".join(map(str,budgets(row,c)))+".</p>"
        if c.get("retry_ns"):
            detail+="<p>Retry gaps in ns · "+", ".join(map(str,c["retry_ns"]))+".</p>"
        if last:=final_source(row,j):
            detail+="<small>Additional final readback · "+escape(last)+"</small>"
        for n,step in enumerate(steps):
            title=("GET /test","PUT /methods","Wrong-key PUT","First read","Second read")[n] if row["review"]==oc.STATE else "Transfer"
            detail+="<p>"+title+" · relay offsets in ns</p><ol>"
            for ev in step["events"]:
                what=ev.get("step",ev["direction"])
                detail+=f'<li>+{ev["ns"]:,} · {what} · {ev["action"]} · {ev["length"]} bytes</li>'
            detail+="</ol>"
        detail+='<small>'+trial_pointer(row,j)+'</small></details>'
        output.append([marker+" · "+name+"<small>"+p["client"]+" → "+p["server"]+"</small>",
                       label,verdict(row)+" · "+escape(actual),detail])
    require(len(output)==60,"wrong protected history count")
    return ('<section id="protected-history"><h2>OSCORE transfers and state</h2>'+
            "".join("<p>"+escape(s)+"</p>" for s in (SCOPE,BLOCK,DUP,Q,Q_LIMIT,RETRY,STATE))+
            '<p><a href="protected.csv">60 observations</a> · <a href="#marker-8613-1105-1">Inner blocks</a> · '
            '<a href="#marker-8613-2034-1">Duplicate requests</a> · '
            '<a href="#marker-8613-2252-1">Decryption errors</a></p>'+
            table(["Entry.schedule · direction","Condition","Observation","Evidence"],output,
                  "Archived OSCORE · relay offsets restart per trace · host calls include process overhead")+'</section>')


def markdown():
    return ["","### OSCORE transfers and state","",SCOPE,"",BLOCK,"",DUP,"",Q,"",Q_LIMIT,"",RETRY,"",STATE,"",
            "[60 observations](protected.csv) · [Schedules and host calls](index.html#protected-history)",""]
