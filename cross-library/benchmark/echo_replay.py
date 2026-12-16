"""Reconstruct independently of the live response generator and match application receipts."""
from collections import Counter
from hashlib import sha256
import re

import echo_campaign as live
from location_replay import check_deadline
from replay import require
import wire

# Response code and Echo length in on-wire order. A second stimulus
# exists only after the first retry returned its exact opaque value.
OK = (65,0)
STEPS = {
    "created": [OK], "unauthorized": [(129,0)], "success-echo": [(65,8)],
    "eight": [(129,8),OK], "twelve": [(129,12),OK],
    "thirteen": [(129,13),OK], "forty": [(129,40),OK],
    "twice": [(129,8),(129,40),OK],
}


def raw(value, limit):
    require(isinstance(value,str) and len(value) <= 2*limit
            and re.fullmatch("(?:[a-f0-9]{2})*",value), "noncanonical byte string")
    return bytes.fromhex(value)


def seeds(row, used):
    steps = STEPS[row["case"]]
    lengths = [n for _,n in steps if n]
    require(len(row["values"]) == len(lengths) and len(row["receipts"]) == len(steps),
            "missing planned randomness")
    for n, value in zip(lengths,row["values"],strict=True):
        data = raw(value,40)
        require(len(data) == n and (n == 8 or data[:2] == b"\0\xff"), "wrong opaque value")
    for receipt in row["receipts"]:
        require(len(raw(receipt,16)) == 16, "wrong receipt size")
    for value in row["values"] + row["receipts"]:
        require(value not in used, "reused challenge or application nonce")
        used.add(value)


def request(data, prior, mids):
    if len(data) < 4 or data[0] >> 4 != 4 or data[1] != 2 or (data[0]&15) > 8:
        return "Unexpected message for the scheduled CON POST."
    if data[2:4] in mids:
        return "Repeated request MID after a piggybacked response."
    end = 4+(data[0]&15)
    if data[end:end+7] != b"\xb6create":
        return "Different request path or options."
    rest = data[end+7:]
    if prior is None:
        return "Unexpected initial options or body." if rest else ""
    # Delta from Uri-Path (11) to Echo (252), one byte of extension.
    n = len(prior)
    header = bytes([0xd0+n,228]) if n <= 12 else bytes([0xdd,228,n-13])
    if rest != header+prior:
        return "Follow-up differs from the exact Echo retry profile."
    return ""


def response(event, sent, row, i):
    code, length = STEPS[row["case"]][i]
    token = sent[4:4+(sent[0]&15)]
    try:
        message = wire.decode(raw(event["tx"],256))
    except wire.Mismatch as exc:
        raise ValueError("invalid reference response") from exc
    opts = [(252,bytes.fromhex(row["values"][i]))] if length else []
    body = row["receipts"][i].encode("ascii")
    require((message.type,message.code,message.mid,message.token,message.options,message.body) ==
            (wire.ACK,code,sent[2:4],token,opts,body), "incorrect reference response")
    return code, body


def port(n):
    require(type(n) is int and 0 < n < 65536, "invalid UDP port")


def trace(row):
    port(row["server"])
    require(type(row["pid"]) is int and row["pid"] > 0, "missing process identity")
    end, elapsed = row["ended_ns"], row["elapsed_ns"]
    require(type(end) is int and type(elapsed) is int and 0 < end <= elapsed <= 8_000_000_000
            and type(row["guard"]) is bool and (not row["guard"] or end >= 6_000_000_000),
            "invalid process interval")
    events = row["events"]
    require(isinstance(events,list) and len(events) <= 8
            and (len(events) == 8 or elapsed-end >= 80_000_000), "incomplete receive drain")
    tokens, mids, replies = [], set(), []
    last, issue = 0, ""
    for i, event in enumerate(events):
        port(event["port"])
        require(row["server"] != event["port"] and type(event["rx_ns"]) is int
                and last < event["rx_ns"] <= elapsed, "invalid source or receive time")
        last = event["rx_ns"]
        sent = raw(event["rx"],65535)
        if not issue:
            if last >= end or last >= 6_000_000_000:
                issue = "Traffic during receive drain or after the guard."
            elif event["port"] != events[0]["port"]:
                issue = "Client socket changed during the exchange."
            elif i >= len(STEPS[row["case"]]):
                issue = "Extra client traffic after the final response."
            else:
                prior = bytes.fromhex(row["values"][i-1]) if i else None
                issue = request(sent,prior,mids)
        fields = {"rx","rx_ns","port"}
        if issue:
            require(set(event) == fields, "response after divergence")
            continue
        require(set(event) == fields | {"tx","tx_ns"} and type(event["tx_ns"]) is int
                and last < event["tx_ns"] <= end, "missing or mistimed response")
        last = event["tx_ns"]
        mids.add(sent[2:4])
        tokens.append(sent[4:4+(sent[0]&15)])
        if i == 0 and row["actor"] == "coap-rs":
            require(tokens[0] == bytes.fromhex("3192"), "wrong fixed coap-rs token")
        replies.append(response(event,sent,row,i))
    return replies, len(tokens) != len(set(tokens)), issue


def outcome(row):
    replies, reused, issue = trace(row)
    stdout = raw(row["stdout"],4096)
    require(type(row["exit"]) is int and len(raw(row["stderr"],32)) == 32, "invalid process record")
    direct = None
    if replies:
        code, payload = replies[-1]
        direct = f"RESULT {code} {payload.hex()}".encode()
    def delivered(value):
        return any(stdout == value+end for end in (b"\n", b"\r\n"))
    result = "no result" if delivered(b"NO_RESULT") else "unmatched result"
    if not stdout.strip():
        result = "missing process output"
    elif direct and delivered(direct):
        require(row["events"][len(replies)-1]["tx_ns"] <= row["ended_ns"], "response after process exit")
        result = "2.01 receipt" if code == 65 else "4.01 receipt"
    if not row["guard"]:
        check_deadline(dict(row,elapsed_ns=row["ended_ns"]),result)
    follow = max(len(replies)-1,0)
    if row["guard"] or row["ended_ns"] >= 6_000_000_000 or row["exit"] or row["stderr"] != sha256(b"").hexdigest():
        status, why = "BLOCKED", "Process or diagnostic issue. Inspect the adapter."
    elif result == "missing process output":
        status, why = "BLOCKED", "Adapter did not report a disposition."
    elif issue:
        status, why = "FAIL", issue
    elif result == "no result":
        status, why = "PARTIAL", "No application receipt. Timeout and API errors may look alike."
    elif result == "unmatched result":
        status, why = "FAIL", "Application output does not match the last response."
    elif len(replies) < len(STEPS[row["case"]]):
        status, why = "PARTIAL", "Challenge delivered. No automatic retry for this challenge."
    elif follow:
        status, why = "PASS", "All requested retries carried the exact value and the final payload arrived."
    else:
        status, why = "PASS", "Exact application delivery control."
    observation = (issue or ("No request observed." if not replies else
                   "Exact scheduled requests." if len(replies) == len(STEPS[row["case"]]) else
                   "Waiting for the next retry when the exchange ended."))
    return dict(status=status, reason=why, retries=follow, reused_token=reused, application=result,
                wire=observation,
                replies=len(replies), requests=len(row["events"]),
                late=sum(e["rx_ns"] >= min(row["ended_ns"],6_000_000_000) for e in row["events"]))


def grades(rows):
    require(len(rows) == 80, "incomplete Echo schedule")
    results, controls, used = [], {}, set()
    for case,row in zip(live.schedule(),rows,strict=True):
        require(all(type(row[k]) is type(v) and row[k] == v for k,v in case.items()),
                "reordered or substituted Echo trial")
        seeds(row,used)
        key = row["actor"],row["round"]
        result = outcome(row)
        if case["case"] in live.CONTROLS:
            controls.setdefault(key,[]).append(result["status"])
        elif controls.get(key) != ["PASS","PASS"]:
            result.update(status="BLOCKED",reason="Same-round delivery control missing. "+result["reason"])
        results.append(dict(**case,**result))
    require(Counter((r["actor"],r["case"],r["round"]) for r in results)
            == {(a,n,k):1 for a in live.ACTORS for n in STEPS for k in (1,2)}, "incomplete Echo cross product")
    return results
