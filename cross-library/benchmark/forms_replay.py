"""Grade piggybacked ACK and separate NON responses from raw POST traffic and receipts."""
import argparse
from collections import Counter
from hashlib import sha256
from pathlib import Path
import re

import fresh_sources as src
import location_forms as live
from location_replay import binary, check_deadline, fields
from replay import require


def confirm(row):
    raw = binary(row["request"])
    length = raw[0] & 15
    require(length <= 8 and raw[:2] == bytes([0x40+length, 2])
            and raw[4+length:] == b"\xb6create", "wrong CON POST")
    token, mid = raw[4:4+length], raw[2:4]
    piggy = row["form"] == "ACK"
    times = [row["request_ns"]]
    if piggy:
        require(row["empty"] == "" and row["empty_ns"] is None, "extra ACK")
    else:
        require(binary(row["empty"]) == b"\x60\x00"+mid, "wrong Empty ACK")
        times.append(row["empty_ns"])
        candidate = 0x9700+row["slot"]
        mid = (candidate ^ (0x8000 if int.from_bytes(mid, "big") == candidate else 0)).to_bytes(2, "big")
    header = bytes([(0x60 if piggy else 0x50)+length, 65])+mid+token
    response = binary(row["response"])
    require(response.startswith(header), "wrong response identity")
    actual, body = fields(response[len(header):])
    options = []
    if row["location"] in ("both", "path"):
        options.append((8, b"x"))
    if row["location"] in ("both", "query"):
        options.append((20, b"v=1"))
    if row["option"]:
        options.append((row["option"], b""))
    require(actual == options and body == binary(row["challenge"]) and len(body) == 16,
            "mismatched options or body")
    require(isinstance(row["rx"], list) and len(row["rx"]) <= 8
            and type(row["drained"]) is bool and type(row["exit"]) is int
            and all(type(row[k]) is int and 0 < row[k] <= 65535 for k in ("client_port", "reference_port"))
            and row["client_port"] != row["reference_port"] and re.fullmatch("[a-f0-9]{64}", row["stderr"]),
            "invalid observation metadata")
    times += [row["response_ns"], *[p["at_ns"] for p in row["rx"]], row["elapsed_ns"]]
    require(all(type(n) is int and 0 < n <= 7_000_000_000 for n in times) and times == sorted(times)
            and (piggy or row["response_ns"]-row["empty_ns"] >= 35_000_000)
            and (not row["drained"] or (len(row["rx"]) < 8 and times[-2] < 6_000_000_000
                                        and times[-1]-times[-2] >= 40_000_000)),
            "impossible observation intervals")
    traffic = []
    for packet in row["rx"]:
        data = binary(packet["data"])
        require(len(data) <= 2048, "oversized capture")
        if data[2:4] == mid and data[0] >> 4 == 6:
            # Piggybacking or malformed ACK contents cannot hide a reply.
            traffic.append("ACK")
        elif data[2:4] == mid and data[0] >> 4 == 7:
            traffic.append("RST" if data == b"\x70\x00"+mid else "malformed RST")
        else:
            traffic.append("POST retry" if data == raw else "other")
    receipt = row["stdout"]
    delivery = ("delivered" if receipt in ("RESULT 65 "+body.hex()+"\n", "RESULT 65 "+body.hex()+"\r\n")
                else "no result" if receipt in ("NO_RESULT\n", "NO_RESULT\r\n") else "unknown")
    check_deadline(row, delivery)
    return traffic, delivery


def grade(row, controls):
    traffic, delivery = confirm(row)
    key = row["form"], row["actor"], row["location"]
    accept = row["group"] == "accept"
    if row["option"] and controls.get(key) != "PASS":
        status, reason = "BLOCKED", "Matching valid response control did not pass."
    elif row["exit"] or delivery == "unknown" or row["stderr"] != sha256(b"").hexdigest():
        status, reason = "BLOCKED", "Process diagnostic, exit or application output needs review."
    elif "ACK" in traffic or "malformed RST" in traffic or ("RST" in traffic and row["form"] == "ACK"):
        status, reason = "FAIL", "Sent a prohibited acknowledgement or Reset."
    elif not accept and delivery == "delivered":
        status, reason = "FAIL", "Delivered the exact challenge despite required rejection."
    elif accept and "RST" in traffic:
        status, reason = "FAIL", "Reset an acceptance control."
    elif not row["drained"]:
        status, reason = "PARTIAL", "Observation guard reached."
    elif accept and not traffic and delivery == "delivered":
        status, reason = "PASS", "Exact application delivery with no reply."
    elif not accept and traffic == ["RST"] and delivery == "no result" and row["form"] == "NON":
        status, reason = "PASS", "Matching Empty Reset to NON with no delivered challenge."
    else:
        status, reason = "PARTIAL", "Cannot distinguish a silent rejection from loss, timeout or local error."
    if row["option"] == 0:
        controls[key] = status
    return dict(**{k: row[k] for k in ("slot", "actor", "form", "group", "location", "option")},
                status=status, wire=", ".join(traffic) or "silence", application=delivery, reason=reason)


def grades(rows):
    schedule = live.schedule()
    require(len(rows) == len(schedule) == 220 and len({r["challenge"] for r in rows}) == 220,
            "incomplete or reused challenge")
    results, controls = [], {}
    for row, case in zip(rows, schedule, strict=True):
        require(all(type(row[k]) is type(v) and row[k] == v for k, v in case.items()), "changed test order")
        results.append(grade(row, controls))
    for form in ("ACK", "NON"):
        for actor in live.con.ACTORS:
            subset = [r for r in rows if r["form"] == form and r["actor"] == actor]
            require(len({(r["location"], r["option"]) for r in subset}) == 22
                    and Counter(r["group"] for r in subset) == {"accept": 9, "EID 4949": 12, "critical": 1},
                    "unequal response coverage")
    return results


def review(stage, folder, build, out, digest):
    require(src.digest(out/"record.json") == digest, "changed observations")
    data = src.read(out/"record.json")
    frozen = data["plan"]
    inputs = live.con.identity(stage, folder, build)[2]
    require(frozen == src.read(out/"plan.json") == live.plan(inputs, frozen["observer"])
            and re.fullmatch("[0-9a-f]{40}", frozen["observer"]), "changed plan or identities")
    require({p.name for p in out.iterdir()} == {"plan.json", "record.json", *(f"{i:03}.json" for i in range(220))},
            "unreconciled attempts")
    result = grades(data["rows"])
    for i, row in enumerate(data["rows"]):
        require(row == src.read(out/f"{i:03}.json"), "changed raw observation")
    return dict(raw=data, rows=result)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", type=Path)
    parser.add_argument("folder", type=Path)
    parser.add_argument("build")
    parser.add_argument("output", type=Path)
    parser.add_argument("digest")
    args = parser.parse_args()
    data = review(args.stage.resolve(), args.folder.resolve(), args.build, args.output.resolve(), args.digest)
    for actor in live.con.ACTORS:
        print(actor, Counter((r["form"], r["group"], r["status"]) for r in data["rows"] if r["actor"] == actor))
