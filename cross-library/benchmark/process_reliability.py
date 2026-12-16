"""Review the original process reliability slice, keeping the three different requests separate."""
from collections import Counter
from html import escape
import json

import historical_methods as methods
from replay import require

MODES = ("drop-reply","duplicate-request","blackhole","restart")
ACTIONS = {
    "drop-reply": (("request","forward"),("response","drop"),("request","forward"),("response","forward")),
    "duplicate-request": (("request","duplicate"),("response","forward"),("response","forward")),
    "blackhole": (("request","drop"),),
}
TAGS = {"coaptic":8,"coap-rs":0,"libcoap":1}
EXPECTED = {"POST":(2,b"\xb7counter"),"GET":(1,b"\xb4test"),"PUT":(3,b"\xb7methods\x11\x2a\xffonce")}
GROUP = "Process reliability history"
SCOPE = ("The POST counter and idempotent PUT are different workloads. The counter is the only check for "
         "a repeated non-idempotent effect. A PUT readback cannot count executions. GET timeouts show "
         "bounded waiting only. No ranking or transfer of a server result to the other workloads.")


def plan():
    rows = {}
    for client,server in methods.DIRECTIONS:
        name = client if server=="coaptic" else client+"->"+server
        for mode in MODES:
            rows[f"reliability:{name}->{mode}"] = client,server,mode
    return rows


def process_time(event,budget_ms):
    # Consistency check for these archived measurements. Process startup and
    # scheduling can extend a general subprocess call past its wait budget.
    total = event["host_total_ns"]
    require(type(total) is int and 0<total<=(budget_ms+4000)*1_000_000
            and type(event["host_total_us"]) in (int,float)
            and event["host_total_us"]==total/1000,"inconsistent process timing")


def response(event,client,code,body,budget_ms=6000,*,echo_retries=0):
    methods.receipt_metadata(event,client,echo_retries=echo_retries)
    process_time(event,budget_ms)
    fields = {"clock","code","elapsed_ns","elapsed_us","event","exit_code","host_total_ns",
              "host_total_us","payload_hex","schema"}
    require(set(event) in (fields,fields|{"echo_retries"}) and type(event["elapsed_us"]) in (int,float)
            and event["elapsed_us"]==event["elapsed_ns"]/1000,"inconsistent response fields")
    require(event["schema"]=="coaptic-peer/2" and event["event"]=="response"
            and type(event["exit_code"]) is int and event["exit_code"]==0
            and type(event["code"]) is int and event["code"]==code and event["payload_hex"]==body.hex()
            and type(event["elapsed_ns"]) is type(event["host_total_ns"]) is int
            and 0<event["elapsed_ns"]<=event["host_total_ns"],"different client receipt")


def unpack(trace,mode,client,operation):
    require(tuple((r["direction"],r["action"]) for r in trace)==ACTIONS[mode],"different impairment schedule")
    first = trace[0]
    sent = bytes.fromhex(first["hex"])
    length = TAGS[client]
    code,body = EXPECTED[operation]
    require(len(sent)>=4+length and sent[:2]==bytes([64+length,code]),"wrong type, token length or method")
    # The historical C peer also adds option 292 with a four-byte Request-Tag.
    payload = sent[4+length:]
    if client=="libcoap":
        require(payload[:-4]==body+b"\xe4\x00\x0c","different C fixture request or tag")
    else:
        require(payload==body,"wrong fixture request")
    src,dst = first["source"],first["destination"]
    back,front = first["relay"],trace[1]["relay"] if len(trace)>1 else None
    sockets = [src,dst,back]+([front] if front else [])
    require(all(len(x)==2 and x[0]=="127.0.0.1" and type(x[1]) is int and 0<x[1]<=65535 for x in sockets)
            and len({x[1] for x in sockets})==len(sockets),"wrong loopback topology")
    prev,events = 0,[]
    for r in trace:
        time = r["time_ns"]
        raw = bytes.fromhex(r["hex"])
        require(type(time) is int and time>prev and r["forwarded_hex"]==r["hex"]==raw.hex(),"wrong bytes or time")
        prev = time
        if r["direction"]=="request":
            require(raw==sent and (r["source"],r["destination"],r["relay"])==(src,dst,back),"changed repeat")
        else:
            require((r["source"],r["destination"],r["relay"])==(dst,src,front) and
                    len(raw)==4+length and raw[0]==96+length and raw[2:]==sent[2:4+length],
                    "different ACK or socket")
        events.append(dict(ns=time-first["time_ns"],direction=r["direction"],action=r["action"],
                           packet=r["hex"],code=raw[1]))
    return events


def audit(evidence,client,server,mode):
    if mode=="restart":
        require(set(evidence)=={"port","note"} and type(evidence["port"]) is int and 0<evidence["port"]<=65535
                and evidence["note"]=="fresh in-memory fixture after process restart; no durability claim",
                "missing restart note")
        return dict(operation="restart",events=[],outcome="PARTIAL",legacy=evidence["note"],
                    observed="Only a port and a note remain. No before and after receipts.")
    operation = "GET" if mode=="blackhole" else ("POST" if server=="coaptic" else "PUT")
    legacy = "single POST effect" if server=="coaptic" else "idempotent PUT state"
    require(evidence["effect_oracle"]==legacy,"changed runner declaration")
    events = unpack(evidence["trace"],mode,client,operation)
    final = evidence["result"]
    check = evidence["readback"]
    replies = [r for r in events if r["direction"]=="response"]
    if operation=="GET":
        process_time(final,500)
        require(set(final)=={"schema","event","message","exit_code","host_total_ns","host_total_us"}
                and final["event"]=="error" and final["schema"]=="coaptic-peer/2" and
                type(final["exit_code"]) is int and final["exit_code"]==1
                and final["message"] in ("request timed out","deadline has elapsed") and
                type(final["host_total_ns"]) is int and final["host_total_ns"]>=500_000_000 and
                check is None,"missing GET timeout")
        observed = "Dropped GET and client timeout. No mutation or readback. Disregard the original effect label."
    else:
        visible = [r["code"] for r in replies if r["action"]=="forward"]
        require(visible and all(r["code"] in ((68,) if operation=="POST" else (65,68)) for r in replies),
                "unexpected ACK outcome")
        response(final,client,visible[0],b"",6500)
        available = next(r["ns"] for r in replies if r["action"]=="forward")
        require(available<=final["elapsed_ns"],"receipt before forwarded reply")
        response(check,client,69,b"1" if operation=="POST" else b"once")
        observed = ("The counter readback returned 1 after the repeated POST." if operation=="POST" else
                    "The PUT readback returned ‘once’. Execution count unknown.")
    return dict(operation=operation,events=events,legacy=legacy,observed=observed,outcome="PASS",
                received=final.get("code"),host_ns=final["host_total_ns"],readback=check and check["payload_hex"],
                result=methods.old.digest(final),read=methods.old.digest(check) if check else None)


MARKERS = ["7252-1333-1","7252-1335-1","7252-1336-1"]
RESTART = "The original restart scenario checked service on a reused port and a fresh counter. Missing receipts prevent replay."
TIMEOUT = ("The runner attached the server's write label even in the GET scenario. Only the GET, drop and "
           "client timeout are supported. The 500 ms client setting is a fixture limit, not an RFC retransmission budget.")
INSTANCE = ("Two campaigns, five fixed directions and four cases per direction. Each relay retained the "
            "original message and action. Forwarded bytes in a drop entry are the prepared buffer only. "
            "A duplicate action sends two copies. The direct readback retains the process response, without a wire trace.")


def replay_case(archive,name,item,slot,control,seen):
    client,server,mode = plan()[name]
    require(item["name"]==name and item["passed"] is True and slot["case"]==name and slot["status"]=="passed",
            "unmatched reliability schedule")
    data = audit(item["evidence"],client,server,mode)
    if data["events"]:
        for digest in (data["result"],data["read"],methods.old.digest(item["evidence"]["trace"])):
            if digest is not None:
                require(digest not in seen,"shared reliability receipt")
                seen.add(digest)
    return dict(data,archive=archive,name=name,mode=mode,client=client,server=server,
                original=slot["status"],evidence=methods.old.digest(item["evidence"]),**control)


def basis(r):
    return {"POST":"Counter must read 1 after the repeated POST. In these captures both ACKs must carry 2.04.",
            "PUT":"The final value must be the literal once. ACKs may indicate creation or replacement.",
            "GET":"One dropped GET and a bounded timeout. No write or readback.",
            "restart":RESTART}[r["operation"]]


def claim(r):
    if not r["events"]:
        return RESTART
    if r["operation"]=="GET":
        return TIMEOUT
    return SCOPE+" The model permits both 2.01 and 2.04 on a repeated idempotent PUT."


def saw(r):
    result = r["observed"]
    if r["events"]:
        path = " → ".join(f'{x["direction"]} {x["code"]//32}.{x["code"]%32:02d} {x["action"]}' for x in r["events"])
        result += " "+path+f' · host process {r["host_ns"]} ns'
    return result


def trials(data,entry):
    for i,r in enumerate(data):
        dropped = r["mode"]=="blackhole"
        client = r["client"]
        suite = ({"libcoap":r["c_fixture"],"coap-rs":r["controls"],"coaptic":r["build"]}[client]
                 if dropped else r["build"])
        context = (" The intended server "+r["server"]+" saw no request through the relay." if dropped else "")
        yield entry(GROUP,r["mode"],"client" if dropped else "pair",client,"" if dropped else r["server"],
                    "IPv4 UDP · "+r["operation"],r["outcome"],saw(r)+context,
                    f"#/process/reliability/{i}",suite=suite,collector=r["suite"],
                    core=r["core"],refs=["RFC 7252 §4.5",*MARKERS] if r["operation"] in ("POST","PUT") else "Local fixture",
                    obligation="Unprotected Windows loopback. "+("Client timeout only." if dropped else r["mode"]),expected=basis(r),oracle="process_reliability.audit",
                    evidence=f'Archive {methods.old.ARCHIVE} · {r["pointer"]} · evidence SHA-256 {r["evidence"]}',
                    limits=claim(r),stimulus="injected" if r["mode"] in ("drop-reply","blackhole") else "",sample=r["archive"]+(" · "+r["name"] if dropped else ""),
                    images=peer_ids(r))


def peer_ids(r):
    from method_view import peer_ids as details
    return details(r)


def export(data):
    for i,r in enumerate(data):
        for j,x in enumerate(r["events"]):
            yield dict(archive=r["archive"],name=r["name"],client=r["client"],intended_server=r["server"],
                 workload=r["operation"],mode=r["mode"],sequence=j+1,delta_ns=x["ns"],direction=x["direction"],
                 action=x["action"],original_hex=x["packet"],observed_code=f'{x["code"]//32}.{x["code"]%32:02d}',
                 result_code="" if r["received"] is None else f'{r["received"]//32}.{r["received"]%32:02d}',readback_hex=r["readback"],host_elapsed_ns=r["host_ns"],
                 source=r["pointer"]+f"/evidence/trace/{j}",pointer=f"#/process/reliability/{i}/events/{j}",
                 case_evidence=r["evidence"])


def overview(data):
    groups = Counter((r["operation"],r["outcome"]) for r in data)
    require(groups=={("POST","PASS"):12,("PUT","PASS"):8,("GET","PASS"):10,("restart","PARTIAL"):10},
            "unexpected historical reliability populations")
    require(all({x["code"] for x in r["events"] if x["direction"]=="response"}=={65,68}
                for r in data if r["operation"]=="PUT"),"changed repeated PUT responses")
    return ("Of 40 original passes, 30 have relay and client evidence. Twelve POST readbacks returned 1. "
            "Eight PUT readbacks returned the requested bytes, with both 2.01 and 2.04 observed in each trial. "
            "Ten GETs timed out. Ten restart checks are partial.")


def render(data,table):
    rows = []
    for r in data:
        label = (r["client"]+" → relay · intended "+r["server"] if r["operation"]=="GET"
                 else r["client"]+" → "+r["server"])+ " · "+r["archive"]
        detail = "".join(f'<li>+{e["ns"]} ns · {e["direction"]} · {e["action"]} · <code>{e["packet"]}</code></li>'
                         for e in r["events"])
        text = escape(saw(r))
        if detail:
            text = ('<details><summary><span class="sr">'+escape(label+" · "+r["mode"])+' · </span>'+text+
                    '</summary><ol>'+detail+'</ol><p>'+escape(basis(r))+'</p></details>')
        rows.append([escape(label),r["mode"],r["operation"],r["outcome"],text])
    return ('<section id="relay"><h2>Historical loss and repeat checks</h2><p>'+overview(data)+'</p><p>'+INSTANCE+
            '</p><p>'+SCOPE+'</p><p>'+TIMEOUT+'</p><p>'+RESTART+
            '</p><p><a href="relay.csv">Relay events</a> · <a href="#marker-7252-1336-1">Review duplicates</a></p>'+
            table(["Direction · run","Case","Request","Review","Evidence"],rows,
                  "Loopback · process results and times relative to the first datagram")+'</section>')


def markdown(data):
    return ["","## Process loss and repeat checks","",overview(data),"",INSTANCE,"",SCOPE,"",TIMEOUT,"",RESTART,"",
            "[Relay events](relay.csv) · [Inspect all 40 cases](index.html#relay)",""]
