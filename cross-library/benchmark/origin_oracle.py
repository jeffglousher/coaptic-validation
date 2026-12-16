"""Wire obligations for origin-server option and message-type controls."""
from replay import require
import wire

PEERS = ("libcoap", "go-coap", "coap-rs", "aiocoap", "coaptic")
NS = 1_000_000_000
TEST = "2.05 with the selected /test representation and matching identity"
REJECT = "Reject without a response. A matching Empty Reset is permitted. Silence alone is inconclusive."
IGNORE = "Never send an ACK or Reset in reply. Silence alone cannot establish receipt."
CASES = {
    "start": ("7252/5.8.1", TEST),
    "elective-con": ("7252/5.4.1", TEST+" despite unsupported elective 65000"),
    "critical-con": ("7252/5.4.1", "4.02 for unsupported critical 65001. Record diagnostic content separately."),
    "plain-non": ("7252/5.2.3", TEST+" in a NON or CON response"),
    "elective-non": ("7252/5.4.1", TEST+" in a NON or CON despite unsupported elective 65000"),
    "critical-non": ("7252/5.4.1", REJECT),
    "empty-non": ("7252/4.3", REJECT),
    "empty-ack": ("7252/4.2", IGNORE),
    "empty-rst": ("7252/4.2", IGNORE),
    "block-control": ("7959/2.4", "GET /large requests SZX 2. Accept the exact first 16, 32 or 64 bytes at matching SZX with M set."),
    "block-seven": ("7959/2.2", "GET /large with UDP Block2 SZX 7 must receive 4.00."),
    "recovery": ("7252/5.8.1", TEST+" after all challenges")
}
POLICY = dict(id="origin-udp-1", topology="IPv4 loopback only. Direct, unprotected non-proxy origin.",
              scope="Application plus native server stack. No transport proxy, client grade or handler inference.",
              stimulus="GET /test with no additional option or experimental 65000/65001. GET /large with Block2. "
                       "Unsolicited Empty NON, ACK and Reset use new message IDs.",
              assumption="No selected fixture defines 65000 or 65001. Review registration before extending the fixture.",
              rule="Use a fresh server and one client socket for each pass. Reverse interior order and actor order. "
                   "Keep all controls. One send per case. Only the reference ACK for a valid CON response is additional.",
              limit="A missing reply is inconclusive. Evaluate visible behavior for one second per input. "
                    "No liveness inference beyond the final GET. A control failure keeps dependent passes provisional.",
              references="RFC 7252 §§4.2, 4.3, 4.4, 5.2, 5.3, 5.4.1, 5.5.2 and 5.8.1. RFC 7959 §§2.2 and 2.4.",
              related="P-GET, P-NON, P-BLOCK2, P-BLOCK2-RECEIVER-M, Q-Block and Location response tests use different stimuli.",
              budget_bytes=2*1024*1024, window_ns=NS, exchange_lifetime_ns=247*NS, max_arrivals=4, max_response=2048,
              seed=0x6A420000, cases={k:list(v) for k,v in CASES.items()})


def schedule():
    names = list(CASES)
    result = []
    for turn, actors in enumerate((PEERS, PEERS[::-1])):
        order = names if not turn else [names[0], *reversed(names[1:-1]), names[-1]]
        for actor in actors:
            result.append(dict(actor=actor, turn=turn, index=len(result), order=order))
    return result


def challenge(index, position):
    seq = index*len(CASES)+position
    case = schedule()[index]["order"][position]
    mid = (0x6700+seq).to_bytes(2, "big")
    token = (POLICY["seed"]+seq).to_bytes(4, "big")
    if case.startswith("empty-"):
        return wire.header({"empty-non":wire.NON, "empty-ack":wire.ACK, "empty-rst":wire.RST}[case], 0, mid)
    if case.startswith("block-"):
        size = 2 if case == "block-control" else 7
        return wire.request("large", mid=mid, token=token, extra_options=wire.block2_option(0, False, size, 11))
    # Uri-Path is 11. Extended deltas encode option number minus 11 and 269.
    extra = {"elective":b"\xe1\xfc\xd0\x01", "critical":b"\xe1\xfc\xd1\x01"}.get(case.split("-")[0], b"")
    return wire.request("test", wire.NON if case.endswith("-non") else wire.CON, mid, token, extra)


def ack_for(raw, token):
    try:
        msg = wire.decode(raw)
    except wire.Mismatch:
        return b""
    if msg.type == wire.CON and msg.code >> 5 in (2,4,5) and token and msg.token == token:
        return wire.header(wire.ACK, 0, msg.mid)
    return b""


def inspect(case, tx, packets):
    """A grade concerns only this frozen exchange and observation window."""
    if not packets:
        return "PARTIAL", "No reply observed. Receipt and processing are unverified."
    mid = tx[2:4]
    token = tx[4:4+(tx[0] & 15)]
    non = tx[0] >> 4 & 3 == wire.NON
    if case in ("empty-ack", "empty-rst"):
        if any(len(b)>=4 and b[0]>>6 == 1 and b[0]>>4 & 3 in (wire.ACK, wire.RST)
               and b[2:4] == mid for b in packets):
            return "FAIL", "ACK or Reset returned with the challenged message ID."
        return "PARTIAL", "Other traffic needs attribution."
    if case in ("critical-non", "empty-non"):
        if packets == [wire.header(wire.RST, 0, mid)]:
            return "PASS", "Matching Empty Reset only."
        if len(packets) > 1 and all(raw == wire.header(wire.RST, 0, mid) for raw in packets):
            return "PARTIAL", "Duplicate Reset traffic needs attribution."
        for raw in packets:
            if raw == wire.header(wire.RST, 0, mid):
                continue
            if len(raw) >= 4 and raw[0]>>6 == 1:
                if raw[2:4] == mid and (raw[0]>>4 & 3) in (wire.ACK, wire.RST):
                    return "FAIL", "Invalid rejection traffic correlated by message ID."
                if token and raw[0]&15 == len(token) and raw[4:8] == token and raw[1]>>5 in (2,4,5):
                    return "FAIL", "Response to rejected NON. "+code(raw[1])
        return "PARTIAL", "Unexpected or duplicate traffic needs attribution."
    if non and any(len(raw) >= 4 and raw[0] >> 4 == 6 and raw[2:4] == mid for raw in packets):
        return "FAIL", "Acknowledgement of a NON request."
    if wire.header(wire.RST, 0, mid) in packets:
        return "FAIL", "Matching Reset instead of the required reply."
    expected = {"block-seven":128, "critical-con":130}.get(case, 69)
    messages = []
    unsupported = None
    for raw in packets:
        try:
            msg = wire.decode(raw)
        except wire.Mismatch as exc:
            unsupported = str(exc)
            continue
        # A later unreadable datagram cannot erase an attributable wrong code.
        if (msg.token == token and msg.code >> 5 in (2, 4, 5) and msg.code != expected
                and (msg.type != wire.ACK or msg.mid == mid)):
            return "FAIL", "Expected "+code(expected)+", observed "+code(msg.code)+"."
        messages.append(msg)
    if unsupported is not None:
        return "PARTIAL", "Response outside the wire reader. "+unsupported
    empty = [m for m in messages if not m.code]
    replies = [m for m in messages if m.code]
    if any(m.type != wire.ACK or m.mid != mid for m in empty) or len(empty)>1:
        return "PARTIAL", "Unmatched or duplicate Empty message."
    if len(replies) != 1:
        return "PARTIAL", "Missing, duplicate or contradictory response."
    msg = replies[0]
    if msg.code >> 5 not in (2,4,5):
        return "PARTIAL", "Unrelated request instead of a response."
    if msg.token != token or (msg.type == wire.ACK and msg.mid != mid):
        return "PARTIAL", "Reply identity is unconfirmed."
    if msg.type == wire.ACK and empty:
        return "FAIL", "Both Empty ACK and piggybacked reply."
    if not non and msg.type != wire.ACK and not empty:
        return "PARTIAL", "Separate response without observed request acknowledgement."
    if expected != 69:
        if msg.block2_fields and msg.block2_fields[:2] != (0, False):
            return "PARTIAL", "Error code observed. A fragment cannot establish a complete diagnostic."
        if msg.body and 12 not in dict(msg.options):
            try:
                diagnostic = msg.body.decode("utf-8")
            except UnicodeDecodeError:
                return "FAIL", "Invalid UTF-8 diagnostic."
            if not diagnostic.isascii() or not diagnostic.isprintable():
                return "PARTIAL", "Correct code. Non-printing or non-ASCII text needs Net-Unicode review."
        return "PASS", code(expected)+f" returned. Payload length {len(msg.body)}. Diagnostic meaning ungraded."
    if case == "block-control":
        if (not msg.block2_fields or msg.block2_fields[:2] != (0, True)
                or msg.block2_fields[2] > 2 or msg.body != wire.LARGE_BODY[:16 << msg.block2_fields[2]]):
            return "FAIL", "Valid Block2 control did not match the frozen fixture."
    elif msg.body != b"qualification" or (msg.block2_fields and msg.block2_fields[:2] != (0, False)):
        return "FAIL", "Wrong /test representation or block metadata."
    return "PASS", "2.05 and exact selected payload."


def code(value):
    return f"{value>>5}.{value&31:02}"

def check_case(spec, pos, event):
    tx = challenge(spec["index"], pos)
    case = spec["order"][pos]
    require(event["case"] == case and event["tx"] == tx.hex(), "missing or displaced challenge")
    require(type(event["start"]) is int and type(event["end"]) is int
            and event["start"] >= 0 and event["end"]-event["start"] >= NS, "short observation")
    require(len(event["rx"]) <= POLICY["max_arrivals"], "capture cap")
    last = event["start"]
    packets = []
    for record in event["rx"]:
        raw = bytes.fromhex(record["data"])
        require(raw.hex() == record["data"] and len(raw) <= POLICY["max_response"]
                and type(record["ns"]) is int and last <= record["ns"] <= event["end"]
                and record["source_match"] is True, "invalid capture")
        require(record["ack"] == ack_for(raw, tx[4:4+(tx[0]&15)]).hex(), "missing or extraneous reference ACK")
        last = record["ns"]
        if last-event["start"] <= NS:
            packets.append(raw)
    grade, reason = inspect(case, tx, packets)
    if grade != "FAIL" and len(packets) != len(event["rx"]):
        return "PARTIAL", "Receive clock outside observation window."
    return grade, reason


def grade(spec, events):
    require(len(events) == len(CASES) and all(a["end"] <= b["start"] for a,b in zip(events,events[1:])),
            "incomplete or overlapping schedule")
    outcomes = {event["case"]:check_case(spec, pos, event) for pos, event in enumerate(events)}
    require(outcomes.keys() == CASES.keys(), "missing control")
    # Server-originated MIDs are directional. Echoes belong to our space.
    # Retain earlier results and attribute illegal reuse to the later message.
    seen = {}
    for event in events:
        for packet in event["rx"]:
            raw = bytes.fromhex(packet["data"])
            if packet["ns"]-event["start"] > NS:
                continue
            if len(raw) < 4 or raw[0] >> 6 != 1 or raw[0] >> 4 & 3 not in (wire.CON, wire.NON):
                continue
            mid = raw[2:4]
            now = packet["ns"]
            if mid in seen:
                then, prior = seen[mid]
                if now-then < POLICY["exchange_lifetime_ns"] and prior != raw:
                    outcomes[event["case"]] = ("FAIL", "Reused server Message ID for different messages within the default exchange lifetime.")
            seen[mid] = now, raw
    result = []
    for pos, case in enumerate(spec["order"]):
        grade, reason = outcomes[case]
        controls = [] if case in ("start", "recovery") else ["start", "recovery"]
        if case.startswith("critical-"):
            controls.append(case.replace("critical","elective"))
        if case in ("critical-non", "elective-non", "empty-non"):
            controls.append("plain-non")
        if case == "block-seven":
            controls.append("block-control")
        missing = [k for k in controls if outcomes[k][0] != "PASS"]
        if missing:
            if grade == "PASS" or case == "block-seven":
                grade = "PARTIAL"
            reason += " Unresolved controls include "+", ".join(missing)+"."
        result.append(dict(case=case, position=pos, verdict=grade, reason=reason,
                           controls=controls, unresolved=missing))
    return result
