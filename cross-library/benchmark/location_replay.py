"""Reconstruct locations, unsupported options, dispositions and delivery independently."""
import argparse
from collections import Counter
from hashlib import sha256
from pathlib import Path
import re

import fresh_sources as src
import location_campaign as live
from replay import require


def binary(text):
    require(re.fullmatch("(?:[a-f0-9]{2})+", text), "noncanonical datagram")
    return bytes.fromhex(text)


def fields(data):
    n, result, pos = 0, [], 0
    while pos < len(data):
        first = data[pos]
        pos += 1
        if first == 255:
            return result, data[pos:]
        high, low = first >> 4, first & 15
        require(high < 15 and low < 13, "wrong response option encoding")
        count = max(0, high-12)
        n += (high if not count else (13 if count == 1 else 269)+int.from_bytes(data[pos:pos+count], "big"))
        pos += count
        require(pos+low <= len(data), "truncated option")
        result.append((n, data[pos:pos+low]))
        pos += low
    raise ValueError("missing challenge")


def check_deadline(row, delivery):
    # client.c emits NO_RESULT on a clean exit only after three seconds
    # of libcoap ticks. Allow 100 ms across the two clocks. Other clients
    # may also return NO_RESULT for an immediate API error.
    if row["actor"] == "libcoap" and row["exit"] == 0 and delivery == "no result":
        require(row["elapsed_ns"] >= 2_900_000_000, "impossible libcoap NO_RESULT interval")


def verify_wire(row):
    sent = binary(row["request"])
    request = live.request(sent)
    require(request.options == [(11, b"create")], "unexpected POST option")
    require(binary(row["empty"]) == b"\x60\x00"+sent[2:4], "wrong Empty ACK")
    response = binary(row["response"])
    token = request.token
    mid = 0x9b00 + row["slot"]
    if int.from_bytes(sent[2:4], "big") == mid:
        mid ^= 0x8000
    expected = bytes([0x40+len(token), 65])+mid.to_bytes(2, "big")+token
    require(response.startswith(expected), "response identity mismatch")
    options, body = fields(response[len(expected):])
    expected = []
    if row["location"] in ("path", "both"):
        expected.append((8, b"x"))
    if row["location"] in ("query", "both"):
        expected.append((20, b"v=1"))
    if row["option"]:
        expected.append((row["option"], b""))
    require(options == expected and body == binary(row["challenge"]) and len(body) == 16,
            "wrong option or challenge")
    require(type(row["elapsed_ns"]) is int and 35_000_000 <= row["elapsed_ns"] <= 7*10**9
            and all(type(row[k]) is int and 0 < row[k] < 65536 for k in ("client_port", "reference_port"))
            and row["client_port"] != row["reference_port"] and type(row["exit"]) is int
            and re.fullmatch("[a-f0-9]{64}", row["stderr"]), "invalid capture metadata")
    # Fewer than eight replies exit through the post-response receive
    # timeout (or the longer harness deadline), following the 35 ms pause.
    if len(row["rx"]) < 8:
        require(row["elapsed_ns"] >= 75_000_000, "impossible Location observation interval")
    ack, reset = b"\x60\x00"+response[2:4], b"\x70\x00"+response[2:4]
    require(isinstance(row["rx"], list) and len(row["rx"]) <= 8, "receiver budget")
    packets = [binary(s) for s in row["rx"]]
    require(all(len(p) <= 2048 for p in packets), "oversized capture")
    matching = [p for p in packets if p[2:4] == response[2:4] and p[0] >> 4 in (6, 7)]
    if any(p not in (ack, reset) for p in matching):
        kind = "Invalid ACK or RST"
    elif ack in matching and reset in matching:
        kind = "ACK and RST with additional traffic"
    elif ack in matching:
        kind = "ACK" if packets == [ack] else "ACK with additional traffic"
    elif reset in matching:
        kind = "RST" if packets == [reset] else "RST with additional traffic"
    else:
        kind = "other" if packets else "silence"
    result = row["stdout"]
    delivery = ("delivered" if result == "RESULT 65 "+body.hex() else
                "no result" if result == "NO_RESULT" else "unknown")
    check_deadline(row, delivery)
    return kind, delivery


def adjudicate(row, controls):
    kind, delivery = verify_wire(row)
    base = row["actor"], row["location"]
    if row["group"] != "accept" and controls.get(base) != "PASS":
        status, reason = "BLOCKED", "Matching valid Location control did not pass."
    elif row["exit"] != 0 or delivery == "unknown" or row["stderr"] != sha256(b"").hexdigest():
        status, reason = "BLOCKED", "Process diagnostic, receipt or exit needs review."
    elif kind == "Invalid ACK or RST":
        status, reason = "FAIL", "The matching ACK or Reset was not Empty."
    elif row["group"] == "accept":
        if (kind, delivery) == ("ACK", "delivered"):
            status, reason = "PASS", "Acknowledged and delivered the exact challenge."
        elif "RST" in kind:
            status, reason = "FAIL", "Reset an acceptance control."
        else:
            status, reason = "PARTIAL", "Incomplete wire and delivery confirmation."
    elif kind.startswith("ACK") or delivery == "delivered":
        status, reason = "FAIL", "Acknowledged or delivered a response requiring rejection."
    elif kind == "RST" and delivery == "no result":
        status, reason = "PASS", "Matching Empty Reset with no delivered challenge."
    else:
        status, reason = "PARTIAL", "No definitive rejection or acceptance."
    if row["option"] == 0:
        controls[base] = status
    return dict(**{k: row[k] for k in ("slot", "actor", "group", "location", "option")},
                status=status, wire=kind, application=delivery, reason=reason)


def grades(rows):
    slots = live.schedule()
    require(len(rows) == len(slots) == 110 and len({r["challenge"] for r in rows}) == 110,
            "missing or duplicate challenge")
    seen, controls, results = set(), {}, []
    for case, row in zip(slots, rows, strict=True):
        require({k: row[k] for k in case} == case and type(row["slot"]) is type(row["option"]) is int,
                "changed Location roster")
        seen.add((row["actor"], row["location"], row["option"]))
        results.append(adjudicate(row, controls))
    require(len(seen) == 110 and Counter(r["group"] for r in results) ==
            {"EID 4949": 60, "critical": 5, "accept": 45}, "incomplete Location control set")
    return results


def review(stage, folder, build, receipt):
    out = folder/"trials"
    require(src.digest(out/"record.json") == receipt, "changed Location evidence")
    doc = src.read(out/"record.json")
    plan = doc["plan"]
    require(plan == src.read(out/"plan.json") and plan["inputs"] == live.identity(stage, folder, build)[2]
            and plan["schedule"] == live.schedule() and plan["policy"] == live.POLICY, "changed Location plan")
    results = grades(doc["rows"])
    for i, row in enumerate(doc["rows"]):
        require(row == src.read(out/f"{i:03}.json"), "different raw observation")
    return dict(plan=plan, rows=results, finished=doc["finished"], receipt=receipt)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", type=Path)
    parser.add_argument("folder", type=Path)
    parser.add_argument("build")
    parser.add_argument("receipt")
    args = parser.parse_args()
    result = review(args.stage.resolve(), args.folder.resolve(), args.build, args.receipt)
    for actor in live.ACTORS:
        print(actor, Counter((r["group"], r["status"]) for r in result["rows"] if r["actor"] == actor))
