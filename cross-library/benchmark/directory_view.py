"""Recheck each compact server operation and retain all per-request samples."""
from collections import Counter
from hashlib import sha256
from html import escape
import json

import directory_capture as capture
import directory_oracle as rules
import directory_search as searches
import search_capture as probe
from replay import require

LABEL = "Clean discovery"
OBSERVER = "9a947649ea39c692c406f1d246da531738fecb70"
RECORD = "6b6f4437cb78bec8313ad7a206169aec3136be6c66dcf72ca4da647d3f2a5856"
PLAN = "7458d01ac17564c48728ed69a148496a1407739ff2b2eb26c0cc850fff28a2ba"
CLEAN = "4603d230b74573a1564106cc9ccb10ca5fa0cc05ba7e2d31d05a33b3c8d70e63"
SEARCH = "Attribute filters"
RUNNER = "a5e3ea5d7cd7e34c58df67954421563a9eaa31fe"
EXTRA = "b8de12f5a76f56a668e6793bf2c7800c2e0099ef7cb3bf2758bcf639c9124134"
PROPOSAL = "b62a9ec38de54ace989e2c6cd47896bd27d24cc917c2ec7510efdce863c2456e"
SCRUBBED = "dd019b48f36503657d42c692fb20b0154ea138dc809fcfc234ed6baf49bda4c5"
LINKS = {LABEL:RECORD,LABEL+" plan":PLAN,SEARCH:EXTRA,SEARCH+" plan":PROPOSAL}
JOBS = {"directories":(capture,rules,OBSERVER,RECORD,PLAN,CLEAN),
        "search":(probe,searches,RUNNER,EXTRA,PROPOSAL,SCRUBBED)}
BASE = ["7252-1302-1","7252-1901-1","7252-2609-1","6690-580-1"]
REFS = BASE+["6690-625-1","6690-656-1","7252-3597-1","7959-640-1","7959-662-1","7959-687-1","7959-1658-1"]
SCOPE = ("Two orders on new server processes. One reference client socket per transfer. "
         "The grade covers only the unprotected IPv4 loopback application and endpoint together. "
         "UDP 5683, multicast, native clients, parser support, dynamic versions and performance remain open.")
METHOD = ("Baseline and recovery require the full directory. Selected means the exact subset, including an "
          "empty set for a miss. Full means the complete directory came back for a selective query. "
          "Unicast fallback is allowed. All targets cannot distinguish filtering from fallback. "
          "Empty match means the correct zero-link result, a negative control. "
          "Passing a transfer does not prove a server can filter.")
OBS = ("All 68 partial transfers delivered the complete expected selection or full directory without the "
       "requested Block2 option. Both orders agreed. libcoap omitted it for empty bodies in 16 transfers, "
       "Go for all 20 offers of 64 B, and aiocoap in 32 transfers. Absence leaves the block size unspecified "
       "under RFC 7959 §2.2. These partials describe the explicit-option profile.")
# Expected cross-run contrasts for these sealed receipts. Re-derived in check_join.
CONFLICTS = {("aiocoap",q) for q in ("rt=*","if=*","ct=*")}
FILTER = ("The aiocoap server returned all four links for rt=*, if=* and ct=* in both orders. "
          "None had rt or if. Only the directory advertised ct. The six failures concern selection "
          "when compared with the same attribute's other controls. Empty matches are negative controls. "
          "libcoap and aiocoap selected the named href. Coaptic, Go and coap-rs returned the full "
          "directory throughout. Their results demonstrate unicast fallback only. "
          "The earlier six aiocoap rt=* transfers also miss the selection target on retrospective review. "
          "Keep their original four passes and two partials. They add no new observations.")
SOURCE = ("Source observation · aiocoap 0.4.16 resource.py, WKCResource.render_get, lines 257–286. "
          "For rt, if and ct it joins and splits attribute values. Missing values can yield a single "
          "empty string that matches an empty prefix. The sz path iterates the values directly. "
          "The source suggests a mechanism. A wire observation alone cannot establish the cause.")


def digest(obj):
    return sha256(capture.encoded(obj)).hexdigest()


def sanitize(raw,pin):
    """Remove diagnostics and socket identities only after raw validation."""
    data = dict(plan=raw["plan"],freeze=raw["freeze"],record=pin,rows=[],
                started=raw["started"],finished=raw["finished"],begin=raw["begin"],end=raw["end"])
    for item in raw["rows"]:
        def packet(p):
            return {key:p[key] for key in ("at","data","ack")}
        events = [[dict(e,rx=[packet(p) for p in e["rx"]]) for e in group] for group in item["events"]]
        late = [[packet(p) for p in group] for group in item["late"]]
        data["rows"].append(dict(spec=item["spec"],start=item["start"],end=item["end"],
             owner=digest([item["server"],item["final"]]),trace=digest(item),events=events,late=late,
             diagnostic=digest(item["diagnostic"]),results=item["results"]))
    return data


def load(key,folder,proof):
    driver,_,_,pin,_,_ = JOBS[key]
    raw = driver.review(folder,pin)
    require(raw["plan"]["servers"]==proof,"discovery server build mismatch")
    data = sanitize(raw,pin)
    check(key,data)
    return data


def check(key,data):
    driver,profile,collector,pin,plan_pin,clean = JOBS[key]
    plan = data["plan"]
    require(digest(data)==clean and data["record"]==pin and data["freeze"]==plan_pin and
            plan["suite"]==collector and plan["sources"]==driver.hashes() and
            digest(plan["servers"])==capture.pace_replay.PROOF and plan["receipt"]==capture.clean.pins.RECEIPT,
            "different discovery evidence or sources")
    require(capture.encoded(plan["policy"])==capture.encoded(profile.POLICY) and
            plan["schedule"]==profile.schedule(),"changed directory policy")
    capture.envelope(data)
    for spec,row in zip(profile.schedule(),data["rows"],strict=True):
        require(row["spec"]==spec and
                profile.grade(spec,plan["nonce"],row["events"],row["late"])==row["results"],
                "changed discovery schedule or outcomes")


def size(offer):
    return "No proposal" if offer is None else f"Block2 {offer} B"


def records(key,data):
    plan = data["plan"]
    proof = plan["servers"]
    for index,row in enumerate(data["rows"]):
        spec = row["spec"]
        who = spec["actor"]
        version = proof["versions"][who]+" · "+proof["images"][who]
        if who=="aiocoap":
            version += " · package "+proof["package"]
        for pos,outcome in enumerate(row["results"]):
            path = f"#/{key}/rows/{index}"
            yield dict(**outcome,job=key,actor=who,turn=spec["turn"],position=pos+1,image=version,
                       base=path,trace=row["trace"],pointer=f"{path}/results/{pos}",
                       events=row["events"][pos],late=row["late"][pos])


def expected(r):
    if r["job"]=="search":
        if not r["query"]:
            return "Unfiltered GET · 2.05 · same complete compact directory before and after the queries."
        selection = (r["target"][0]+" alone" if r["target"] else "zero bytes" if r["target"]==[] else "unresolved")
        return (f'GET /.well-known/core?{r["query"]} · 2.05 · {selection} when filtering. '
                "A consistently unfiltered directory on this attribute demonstrates fallback only.")
    target = {"all":"entire directory","none":"zero bytes or entire directory",
              "one":"</nested/test> alone or entire directory"}[rules.QUERIES[r["case"]][1]]
    uri = "/.well-known/core"+("?"+r["query"] if r["query"] else "")
    return f'GET {uri} · {size(r["offer"])} · 2.05 · {target}. '+rules.POLICY["expected"]


def wire_summary(r):
    messages = []
    for i,e in enumerate(r["events"],1):
        lines = [f'{i}. Request {e["tx"]}']
        for p in e["rx"]:
            lines.append(f'Response {p["data"]} at +{p["at"]-e["sent"]} ns'+
                         (" · ACK "+p["ack"] if p["ack"] else ""))
        if not e["rx"]:
            lines.append("No reply")
        messages.extend(lines)
    for p in r["late"]:
        messages.append("Late datagram "+p["data"])
    return "\n".join(messages)


def describe(r):
    text = f'{r["reason"]} · {r["mode"]} · {size(r["offer"])} · order {r["turn"]}.'
    if r["mixed"]:
        text += " This attribute returned mixed modes."
    if r["body"] is not None:
        text += f' Body {len(r["body"])//2} B.'
    if "transport" in r:
        text += f' Wire envelope {r["transport"]} · {r["transport_reason"]}.'
    if r["body"] is not None:
        text += "\nAssembled · "+(bytes.fromhex(r["body"]).decode("ascii",errors="replace") or "zero bytes")
    text += "\nResponse Block2 sizes in bytes · "+", ".join(str(b["size"] or "absent") for b in r["blocks"])
    if r["estimate_errors"]:
        text += "\nSize2 minus final length in bytes · "+str(r["estimate_errors"])
    return text+"\n"+wire_summary(r)


def references(r):
    refs = ["RFC 6690 §4",*BASE]
    if r["query"]:
        refs.extend(["RFC 6690 §4.1","6690-625-1"])
        if r["mode"]=="Full":
            refs.append("6690-656-1")
    if searches.SELF in (r["links"] or []):
        refs.append("7252-3597-1")
    if r["offer"] is not None:
        refs.extend(["RFC 7959 §§2.2, 2.4","7959-662-1"])
    if any(b["size"] for b in r["blocks"]):
        refs.append("7959-640-1")
    if len(r["blocks"])>1:
        refs.append("7959-687-1")
    if r["estimate_errors"]:
        refs.extend(["RFC 7959 §4","7959-1658-1"])
    return refs


def trials(key,data,entry):
    search = key=='search'
    label = SEARCH if search else LABEL
    policy = data["plan"]["policy"]
    plan = data["plan"]
    proof = plan["servers"]
    for r in records(key,data):
        actor = r["actor"]
        sample = f'Order {r["turn"]} · transfer {r["position"]} of {len(plan["schedule"][0]["order"])} · nonce {plan["nonce"]}'
        if retrospective(r):
            sample += " · Filter recheck failed"
        case = "ATTR-"+r["case"] if search else "DIR-"+r["case"].upper()
        yield entry(label,case,"server",actor,"","Attribute matching" if search else "Compact discovery · "+size(r["offer"]),
            r["verdict"],describe(r),r["pointer"],suite=proof["suite"],collector=plan['suite'],core=proof["core"],
            sample=sample,
            images={actor:r["image"]},refs=references(r),
            obligation=SCOPE+" "+(policy["select"] if search else METHOD),expected=expected(r),oracle=policy["oracle"],
            evidence=f'{r["base"]}/events/{r["position"]-1} · trace {r["trace"]} · record {data["record"]}',
            limits=limits(r))


def export(key,data):
    for r in records(key,data):
        for i,e in enumerate(r["events"]):
            part = r["blocks"][i] if i<len(r["blocks"]) else {}
            yield dict(server=r["actor"],order=r["turn"],position=r["position"],case=r["case"],
                query=r["query"],initial_offer=size(r["offer"]),transfer_verdict=r["verdict"],filter_recheck=retrospective(r),
                transport=r.get("transport",""),reason=r["reason"],mode=r["mode"],mixed_attribute=r["mixed"],expected=expected(r),
                exchange=i+1,block_bytes=part.get("size"),more=part.get("more"),size2=part.get("size2"),
                size2_error=(part["size2"]-len(r["body"])//2
                             if part.get("size2") is not None and r["body"] is not None else ""),
                assembled_text=bytes.fromhex(r["body"]).decode("ascii") if r["body"] else "",
                assembled_hex=r["body"],start_ns=e["start"],sent_ns=e["sent"],end_ns=e["end"],
                tx=e["tx"],rx=json.dumps(e["rx"],sort_keys=True),
                late_at_pass_end=json.dumps(r["late"],sort_keys=True) if i==len(r["events"])-1 else "",
                version_image=r["image"],observer=data["plan"]["suite"],suite=data["plan"]["servers"]["suite"],
                record=data["record"],trace=r["trace"],transfer_pointer=r["pointer"],
                exchange_pointer=f'{r["base"]}/events/{r["position"]-1}/{i}')



def contradictions(data):
    return {(r["actor"],r["query"]) for r in records("search",data) if r["mixed"] and r["mode"]=="Full"}


def retrospective(r):
    # Apply the same rule across both passes and all peers. Only contradictions
    # repeated in both supplemental orders are carried into the sensitivity check.
    if r["job"]=="directories" and r["mode"]=="Full" and (r["actor"],r["query"]) in CONFLICTS:
        return "FAIL on attribute selection · retrospective only. See Attribute filters for the same query."
    return ""


def check_join(first,second):
    check("directories",first)
    check("search",second)
    require(first["end"]<second["begin"] and first["plan"]["servers"]==second["plan"]["servers"]
            and first["plan"]["nonce"]!=second["plan"]["nonce"],"search run reused or overlapping")
    all_rows = [*records("directories",first),*records("search",second)]
    require(len({r["pointer"] for r in all_rows})==len(all_rows)==480,"wrong search coverage")
    tx = [e["tx"] for r in all_rows for e in r["events"]]
    require(len(set(tx))==len(tx)==570,"copied or missing exchange")
    require(contradictions(second)==CONFLICTS and
            all({r["turn"] for r in records("search",second) if (r["actor"],r["query"])==pair and
                 r["mixed"] and r["mode"]=="Full" and r["verdict"]=="FAIL"}=={1,2} for pair in CONFLICTS),
            "changed search contrasts")
    require(Counter(r["verdict"] for r in all_rows if retrospective(r))=={"PASS":4,"PARTIAL":2},
            "different scope of filter recheck")


def limits(r):
    if r["job"]=="search":
        return searches.POLICY["limit"]
    return " ".join(x for x in [rules.POLICY["limits"],rules.POLICY["estimates"],retrospective(r)] if x)


def totals(key,data):
    rows = list(records(key,data))
    counts = Counter(r["verdict"] for r in rows)
    exchanges = sum(len(r["events"]) for r in rows)
    scheduled = sum(len(spec["order"]) for spec in JOBS[key][1].schedule())
    return (f'{scheduled} scheduled transfers · {len(rows)} observed · {exchanges} exchanges · '
            f'{counts["PASS"]} pass · {counts["FAIL"]} fail · {counts["PARTIAL"]} partial.')


def matrix(key,data):
    groups = {}
    for r in records(key,data):
        groups.setdefault((r["case"],r["offer"],r["actor"]),[]).append(r)
    for offer in (rules.PREFS if key=="directories" else [None]):
        names = list(rules.QUERIES) if key=="directories" else ["start",*searches.QUERIES,"recovery"]
        for name in names:
            label = (rules.QUERIES[name][0] or name)+" · "+size(offer) if key=="directories" else name
            cells = [groups[name,offer,actor] for actor in rules.SERVERS]
            require(all([r["turn"] for r in g]==[1,2] for g in cells),"missing reversed order")
            yield label,cells


def cell(r,data,verdict):
    plan = data["plan"]
    proof = plan["servers"]
    campaign = SEARCH if r["job"]=="search" else LABEL
    name = r["query"] or r["case"]
    flag = " · Filter recheck failed" if retrospective(r) else ""
    context = f'{campaign} · {r["actor"]} · {name} · {size(r["offer"])} · order {r["turn"]} · {r["mode"]}{flag}'
    detail = "\n".join([expected(r),describe(r),limits(r),SCOPE,
        searches.POLICY["select"] if r["job"]=="search" else METHOD,plan["policy"]["oracle"],
        " · ".join(references(r)),
        f'Suite {proof["suite"]} · collector {plan["suite"]} · nonce {plan["nonce"]}',
        r["image"]+(" · Coaptic "+proof["core"] if r["actor"]=="coaptic" else ""),
        f'Transfer {r["position"]} · order {r["turn"]} · {r["pointer"]} · record {data["record"]}'])
    return f'<div>{r["turn"]} · {escape(r["mode"])}{flag} '+verdict(r["verdict"],detail,context=context)+"</div>"


def render(first,second,table,verdict):
    parts = ['<section id="directories"><h2>Five-server discovery controls</h2>',
             '<p>'+escape(SCOPE)+'</p><p>'+escape(METHOD)+'</p>',
             '<p><a href="#marker-6690-625-1">Filtering</a> · <a href="#marker-7959-662-1">Block size</a> · '
             '<a href="#trials">Filter observations</a>. Each cell shows orders 1 and 2. Expand each grade for evidence.</p>']
    for key,data,title,comment,filename in [
            ("directories",first,"Directory and Block2",OBS,"directories.csv"),
            ("search",second,"Attribute filters",FILTER,"search.csv")]:
        rows = [[escape(label),*["".join(cell(r,data,verdict) for r in pair) for pair in cells]]
                for label,cells in matrix(key,data)]
        parts.extend([f'<h3>{title}</h3><p>{totals(key,data)}</p><p>{escape(comment)}</p>',
                      f'<p><a href="{filename}">Request and response evidence · {filename}</a></p>',
                      table(["Query or control",*rules.SERVERS],rows,title+" · two orders per server")])
    return "".join(parts)+"<p>"+escape(SOURCE)+"</p></section>"


def markdown(first,second):
    lines = ["","## Five-server discovery controls","",SCOPE,"",METHOD,"",
             "[Interactive evidence](index.html#directories). Each cell shows orders 1 and 2."]
    for key,data,title,comment,filename in [
            ("directories",first,"Directory and Block2",OBS,"directories.csv"),
            ("search",second,"Attribute filters",FILTER,"search.csv")]:
        lines.extend(["","### "+title,"",totals(key,data),"",comment,"",f"[All exchanges]({filename})","",
                      "| Query or control | "+" | ".join(rules.SERVERS)+" |","|---|"+"---|"*5])
        for label,cells in matrix(key,data):
            grades = [" / ".join(r["mode"]+" "+r["verdict"]+(" (filter recheck failed)" if retrospective(r) else "") for r in pair) for pair in cells]
            lines.append("| "+chr(96)+label+chr(96)+" | "+" | ".join(grades)+" |")
    return [*lines,"",SOURCE,""]
