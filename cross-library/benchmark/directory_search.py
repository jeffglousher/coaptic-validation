"""Per-attribute matching controls for the compact RFC 6690 directory."""
import directory_oracle as d
from replay import require
import wire

VALUES = {"href":("/nested/test","/missing"),"rt":("*","x","x*"),"if":("*","x","x*"),"ct":("*","40","4*","4","41"),"sz":("*","1","1*")}
QUERIES = [k+"="+v for k,values in VALUES.items() for v in values]
SELF = '</.well-known/core>;ct=40'
POLICY = dict(id="compact-presence-1",queries=QUERIES,topology=d.POLICY["topology"],
    order="All five servers, then reversed. Reverse the sixteen interior queries too. "
          "Bracket each pass with two unfiltered GETs. No Block2 request.",
    expected="A single piggybacked 2.05 Content ACK with the complete expected selection or whole-directory "
             "unicast fallback. For control reads require all three bare links and optionally the directory "
             "itself with ct=40. Across controls require equal link sets.",
    select="Filtering is optional. For each attribute separately, full delivery alone shows fallback only. "
           "Once a discriminating request returns the exact selection on that attribute in the same pass, "
           "require the other results on that attribute to select exactly for the filtering fixture. "
           "Flag only the contradictory replies. Never transfer this grade to other campaigns. "
           "Empty target matches are negative controls. Require a nonempty target for positive evidence.",
    oracle="directory_search.grade with directory_oracle.answer and discovery.check_discovery",
    limit="A failed filter control concerns this application and server. Full unicast delivery can still "
          "satisfy fallback. No standalone RFC violation, default-port, multicast, parser, client or "
          "hardware claim. Separate responses, unsolicited continuation and incomplete controls stay open.",
    seed="Fresh four-byte nonce. Transfer ordinal on two bytes, then two zero bytes. MID = 0x5400 + ordinal.",
    observations=d.POLICY["observation"],timing={k:d.POLICY[k] for k in (
        "max_wire","max_arrivals","quiet_ns","wait_ns","max_event_ns","max_job_ns","max_bytes")})


def schedule():
    rows = []
    for turn,actors in enumerate((d.SERVERS,d.SERVERS[::-1])):
        for who in actors:
            order = ["",*(QUERIES[::-1] if turn else QUERIES),""]
            rows.append(dict(actor=who,index=len(rows),turn=turn+1,order=order))
    return rows


def request(nonce,spec,pos):
    index = len(spec["order"])*spec["index"]+pos
    raw = d.request(nonce,index,0,spec["order"][pos],None)
    return raw[:2]+(0x5400+index).to_bytes(2,"big")+raw[4:]


def selected(query,links):
    # The only possible advertised parameter in this fixture is ct=40.
    if query=="href=/nested/test":
        return ["</nested/test>"]
    return [SELF] if query in ("ct=*","ct=4*","ct=40") and SELF in links else []


def inspect(tx,events,late):
    require(len(events)==1 and events[0]["tx"]==tx.hex(),"changed request")
    item = events[0]
    packets = [bytes.fromhex(p["data"]) for p in item["rx"]]
    result = dict(body=None,links=None,mode="Unresolved",target=None,mixed=False,blocks=[],estimate_errors=[])
    def outcome(verdict,reason):
        return dict(**result,verdict=verdict,reason=reason)
    if d.inconsistent_ack(events,late):
        return outcome("FAIL","Conflicting acknowledgments")
    if not packets or any(d.separate(raw,tx) for raw in packets):
        return outcome("PARTIAL","Separate exchange or no observed reply")
    if len(packets)!=1:
        return outcome("FAIL","Extra traffic in observation window")
    try:
        part = d.answer(tx,packets[0],0,None,0)
        result["blocks"].append(part)
        if part["more"]:
            return outcome("PARTIAL","Unsolicited continuation outside the single-read profile")
        body = bytes.fromhex(part["body"])
        result["body"] = part["body"]
        if body==d.ONE:
            result["links"] = [d.ONE.decode()]
        elif body in (b"",SELF.encode(),b'</.well-known/core>;ct="40"'):
            result["links"] = [SELF] if body else []
        else:
            result["links"] = d.complete("start",body)[1]
    except wire.Mismatch as exc:
        return outcome("FAIL",str(exc))
    if part["size2"] is not None:
        result["estimate_errors"] = [part["size2"]-len(body)]
        if part["size"] is None:
            return outcome("PARTIAL","Size2 without Block2")
    if late:
        return outcome("PARTIAL","Late traffic on this transfer socket")
    return outcome("PASS","Complete compact response")


def grade(spec,nonce,events,late):
    require(len(spec["order"])==len(events)==len(late)==len(QUERIES)+2,"wrong number of search trials")
    rows = []
    for i,q in enumerate(spec["order"]):
        name = q or ("start" if i==0 else "recovery")
        result = inspect(request(nonce,spec,i),events[i],late[i])
        rows.append(dict(case=name,query=q,offer=None,transport=result["verdict"],
                         transport_reason=result["reason"],**result))
    first,last = rows[0],rows[-1]
    for r in (first,last):
        if r["links"] is not None:
            if len(r["links"])<3:
                r.update(verdict="FAIL",reason="Incomplete search control")
            else:
                r["mode"] = "Baseline" if r is first else "Recovery"
    if first["mode"]=="Baseline" and last["mode"]=="Recovery" and first["links"]!=last["links"]:
        last.update(verdict="FAIL",reason="Directory changed")
    for r in rows[1:-1]:
        if r["links"] is None:
            continue
        if any(b["mode"]=="Unresolved" or b["verdict"]=="FAIL" for b in (first,last)):
            r.update(verdict="PARTIAL",reason="Missing valid controls")
            continue
        if any(b["verdict"]=="PARTIAL" for b in (first,last)) and r["verdict"]=="PASS":
            r.update(verdict="PARTIAL",reason="Control needs transport review")
        r["target"] = selected(r["query"],first["links"])
        if r["links"]==r["target"]:
            r["mode"] = "Selected" if r["target"] else "Empty match"
            if r["verdict"]=="PASS":
                r["reason"] = "Matched advertised attributes" if r["target"] else "Correct empty set. Negative control only"
        elif r["links"]==first["links"]:
            r["mode"] = "Full"
            if r["verdict"]=="PASS":
                r["reason"] = "Whole directory consistent with unicast fallback"
        else:
            r.update(verdict="FAIL",reason="Neither selection nor complete directory")
    for k in VALUES:
        group = [r for r in rows if r["query"].startswith(k+"=") and r["mode"]!="Unresolved"]
        modes = {r["mode"] for r in group}
        if "Full" in modes and modes & {"Selected","Empty match"}:
            for r in group:
                r["mixed"] = True
                if r["mode"]=="Full":
                    r.update(verdict="FAIL",reason="Full response contradicts same-attribute filter controls")
    return rows
