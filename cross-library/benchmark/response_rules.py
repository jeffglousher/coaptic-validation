"""Unicast RFC 7967 controls. Report delivery independently of any suppression claim."""
import directory_oracle as directory
from origin_oracle import code
from replay import require
import wire

MASKS = [0,2,8,10,16,18,24,26]
PATHS = {"test":69,"missing":132}
TYPES = {"CON":wire.CON,"NON":wire.NON}
TIMING = {k:directory.POLICY[k] for k in ("max_arrivals","max_wire","quiet_ns","wait_ns",
                                           "max_event_ns","max_job_ns")}
POLICY = dict(id="response-masks-1",topology="Unprotected IPv4 UDP loopback. Direct origin, no proxy.",
    order="Five fresh servers twice in opposite order. Reverse the eight interior masks. "
          "For each path and message type, omit the option before and after all eight. "
          "Alternate CON and NON with one outstanding send on a new socket. Keep every socket to the final drain.",
    paths=PATHS,masks=MASKS,types=TYPES,
    seed="Four fresh bytes plus the four-byte zero-based request number. MIDs start at 0x4600.",
    expected="GET /test returns 2.05 with qualification and absent, text/plain or octet-stream format. "
             "GET /missing returns 4.04. "
             "A mask including the class permits sending the normal reply or omitting it. "
             "An Empty ACK can establish acknowledgement alone. Never ACK a NON.",
    grade="Grade the selected fixture's observable reply only. A returned masked response can pass delivery. "
          "Silence and Empty ACK alone remain partial. Incomplete controls keep dependent passes partial. "
          "Preserve attributable protocol or fixture conflicts. No inference about the cause of missing replies.",
    scope="GET and explicit default zero are intentional observer inputs. A normal client would "
          "prefer omission of the default and avoid suppressing the requested representation. "
          "Unexpected elective metadata requires review. No diagnostic meaning or cache credit. "
          "No 5.xx origin, application effects, client role, timing, capacity, adoption, group, proxy or OSCORE credit.",
    observation="Wait up to two seconds for first arrival, then 120 ms from that arrival. "
                "At most four arrivals and four late packets per socket. Acknowledge matching separate CON replies. "
                "Incomplete separate traffic and late traffic require review. No retransmission profile.",
    rfc=["7967/1","7967/2","7967/2.1","7967/2.2","7967/3.1","7967/3.2","7252/4.2",
         "7252/4.3","7252/5.2.2","7252/5.2.3","7252/5.3","7252/5.4","7252/5.4.4","7252/5.5.2","7252/5.8.1","7252/5.9.2.5","7252/5.10.6.1"],
    timing=dict(TIMING,max_bytes=8*1024**2),oracle="response_rules.grade")


def schedule():
    out = []
    for turn,servers in enumerate((directory.SERVERS,directory.SERVERS[::-1])):
        order = []
        for step,mask in enumerate([None,*(MASKS[::-1] if turn else MASKS),None]):
            purpose = "baseline" if step == 0 else "recovery" if step == 9 else "probe"
            for path in (list(PATHS)[::-1] if turn else PATHS):
                for kind in TYPES:
                    order.append(dict(path=path,kind=kind,mask=mask,purpose=purpose))
        for actor in servers:
            out.append(dict(actor=actor,turn=turn+1,index=len(out),order=order))
    return out


def request(nonce,spec,i):
    case = spec["order"][i]
    ordinal = 40*spec["index"]+i
    token = bytes.fromhex(nonce)+ordinal.to_bytes(4,"big")
    mask = case["mask"]
    # From Uri-Path 11 to No-Response 258 the delta is 13 + 234.
    option = b"" if mask is None else b"\xd0\xea" if mask == 0 else bytes([0xd1,234,mask])
    return wire.request(case["path"],TYPES[case["kind"]],(0x4600+ordinal).to_bytes(2,"big"),token,option)


def inspect(case,tx,packets,late):
    wanted = PATHS[case["path"]]
    def covers(value):
        return bool((case["mask"] or 0) & (1 << ((value>>5)-1)))
    masked = covers(wanted)
    mid,token = tx[2:4],tx[4:12]
    ack = wire.header(wire.ACK,0,mid)
    frames = packets+late
    empty = frames.count(ack)
    replies,issues,conflicts = [],[],[]
    if case["kind"] == "NON" and any(len(p)>=4 and p[0]>>4==6 and p[2:4]==mid for p in frames):
        conflicts.append("ACK to NON")
    if wire.header(wire.RST,0,mid) in frames:
        conflicts.append("Reset instead of fixture handling")
    for raw in frames:
        if raw == ack:
            continue
        try:
            msg = wire.decode(raw)
        except wire.Mismatch as exc:
            issues.append("Outside reader · "+str(exc))
            continue
        if msg.token != token or msg.code>>5 not in (2,4,5) or (msg.type == wire.ACK and msg.mid != mid):
            issues.append("Unmatched packet")
            continue
        replies.append(msg)
        if msg.type == wire.ACK and empty:
            conflicts.append("Both Empty ACK and piggybacked response")
        if any(n == 258 for n,_ in msg.options):
            conflicts.append("Request-only option returned")
        allowed = {4,12,14,23,28} if wanted==69 else {12,14,23,28}
        if any(n not in allowed for n,_ in msg.options):
            issues.append("Unreviewed response option")
        if msg.code != wanted:
            conflicts.append("Expected "+code(wanted)+", received "+code(msg.code))
        elif msg.block2_fields and msg.block2_fields[:2] != (0,False):
            issues.append("Continuation outside profile")
        elif wanted == 69 and msg.body != b"qualification":
            conflicts.append("Wrong /test representation")
        elif wanted == 69 and any(n==12 and int.from_bytes(v,"big") not in (0,42) for n,v in msg.options):
            issues.append("Unreviewed Content-Format")
        elif wanted == 132 and msg.body and 12 not in dict(msg.options):
            try:
                text = msg.body.decode("utf-8")
            except UnicodeDecodeError:
                conflicts.append("Invalid error diagnostic encoding")
            else:
                if not text.isascii() or not text.isprintable():
                    issues.append("Diagnostic needs Net-Unicode review")
    if empty > 1 or len(replies) > 1:
        issues.append("Repeated traffic")
    if case["kind"]=="CON" and any(r.type!=wire.ACK for r in replies) and not empty:
        issues.append("Separate response without observed ACK")
    if late:
        issues.append("Late traffic")
    if not replies:
        issues.append("Response unobserved")
    observed = " + ".join(["Empty ACK"]*empty+[code(r.code) for r in replies])
    if not observed:
        observed = "Unattributed traffic" if frames else "Silence"
    verdict = "FAIL" if conflicts else "PARTIAL" if issues else "PASS"
    reason = " · ".join(conflicts+issues) or ("Permitted reply despite mask" if masked else "Expected reply")
    actual = [dict(code=code(msg.code),response_class=msg.code>>5,class_masked=covers(msg.code),
                   kind=("CON","NON","ACK")[msg.type],formats=[int.from_bytes(v,"big") for n,v in msg.options if n==12])
              for msg in replies]
    return dict(**case,expected=code(wanted),expected_class_masked=masked,actual=actual,observed=observed,
                verdict=verdict,reason=reason,empty=empty,matched=len(replies),late=len(late))


def grade(spec,nonce,events,late):
    require(len(events)==len(late)==len(spec["order"])==40,"incomplete response pass")
    rows = []
    for i,case in enumerate(spec["order"]):
        tx = request(nonce,spec,i)
        require(len(events[i])==1 and events[i][0]["tx"]==tx.hex(),"wrong request, mask or identity")
        item = events[i][0]
        arrivals = item["rx"]
        cutoff = item["sent"]+TIMING["wait_ns"]
        if arrivals and arrivals[0]["at"]<=cutoff:
            cutoff = arrivals[0]["at"]+TIMING["quiet_ns"]
        timely = [bytes.fromhex(p["data"]) for p in arrivals if p["at"]<=cutoff]
        delayed = [bytes.fromhex(p["data"]) for p in arrivals if p["at"]>cutoff]
        delayed.extend(bytes.fromhex(p["data"]) for p in late[i])
        rows.append(inspect(case,tx,timely,delayed))
    for i,row in enumerate(rows):
        start = i%4
        row["controls"] = [start,36+start]
        if row["purpose"]=="probe" and row["verdict"]=="PASS" and any(
                rows[j]["verdict"]!="PASS" for j in row["controls"]):
            row.update(verdict="PARTIAL",reason=row["reason"]+" · Baseline or recovery incomplete")
    return rows
