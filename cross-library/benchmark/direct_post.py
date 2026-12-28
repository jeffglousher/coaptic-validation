"""Replay direct BLOCK_05 or all six pinned blockwise profiles offline."""
import argparse
import csv
import io
import json
from pathlib import Path
import re
import struct

from observe_block_replay import PCAP, digest, document, packets, require
from plugtest_census import SCENARIOS
import wire


CASE = "TD_COAP_BLOCK_05"
PAIRS = [["coap-rs", "coaptic"], ["coaptic", "coap-rs"], ["coaptic", "coaptic"], ["coap-rs", "coap-rs"]]
ORDERS = ["forward", "reverse"]
BLOCKS = [f"TD_COAP_BLOCK_{n:02d}" for n in range(1, 7)]
GET_SIZES = {BLOCKS[0]: 64, BLOCKS[1]: 1024, BLOCKS[5]: 16}
UPLOADS = {BLOCKS[2]: (3, "large-update"), BLOCKS[3]: (2, "large-create"), CASE: (2, "large-post")}
GAPS = {
    BLOCKS[2]: "The handler received the update. Server indication of the complete resource remains unverified.",
    BLOCKS[3]: "The handler received the creation request. Client display and server indication "
               "of the complete resource remain unverified.",
}
OPTIONAL = "Optional GET at the returned Location-Path and client readback were not exercised."
BLOCK_SCOPE = ("Direct unprotected UDP loopback with synthetic packet framing. Fixture results cover only "
               "the recorded exchanges and available handler calls. Client display, durable resource state, "
               "current products and other topologies remain unverified. No full Plugtest credit.")
DIRECT = [f"TD_COAP_{g}_{i:02d}" for g in ("CORE", "BLOCK", "LINK") for i in SCENARIOS[g]]
EXTENDED = ["TD_COAP_BLOCK_02", CASE]
BODY = bytes(i % 251 for i in range(3000))
SCOPE = ("Direct unprotected UDP loopback. Only BLOCK_05 is replayed. The harness supplies synthetic "
         "packet framing and handler observations. Client receipt, causation, current product behavior and "
         "other scheduled outcomes are outside this check. Keep these profiles separate from hosted grades.")
RULES = {
    "continue_m": "The atomic fixture requires M=1 on the first 2.31 Block1 response.",
    "reposted": "A response retrieval POST repeated the final 976 upload bytes. The fixture requires no payload.",
    "encoding": "The retrieval changed a retained option encoding. This fails literal fixture retention only.",
    "size1": "A retrieval omitted the Size1 option from the final upload. This is a literal Plugtest "
             "option-retention check. It gives no general RFC failure.",
}


def read(path, pin, cap=2**20):
    require(not path.is_symlink() and path.is_file() and path.stat().st_size <= cap, "missing or large input")
    raw = path.read_bytes()
    require(digest(raw) == pin, "changed input")
    return raw


def options(message):
    # RFC 7252 section 3.2. Compare uint values, including leading zeroes,
    # after the wire reader checks each option length and multiplicity.
    return [(k, v.lstrip(b"\0") if k in (12, 23, 27, 60) else v) for k, v in message.options]


def packet_train(raw, start, end, earliest_us=0):
    # PCAP preserves microseconds, whereas the process receipt records nanoseconds.
    require(type(start) is int and type(end) is int and 0 < start < end, "invalid run interval")
    offset = len(PCAP)
    previous = max(start // 1000, earliest_us)
    frames = []
    for frame in packets(raw):
        sec, us, size = struct.unpack_from("<III", raw, offset)
        observed = sec * 1_000_000 + us
        require(previous <= observed <= end // 1000, "packet clock outside ordered run")
        previous = observed
        offset += 16 + size
        frames.append(frame)
    return frames, previous


def decode_upload(data, method):
    """Read a CON PUT or POST without changing the pinned GET acquisition driver."""
    wire.check(len(data) >= 4 and data[0] >> 4 == 4 and data[1] == method, "unexpected upload method")
    length = data[0] & 15
    cursor = 4 + length
    wire.check(length <= 8 and cursor <= len(data), "invalid base token length")
    number, block, body = 0, None, b""
    fields = []
    while cursor < len(data):
        byte = data[cursor]
        cursor += 1
        if byte == 255:
            wire.check(cursor < len(data), "empty payload marker")
            body = data[cursor:]
            break
        delta, cursor = wire.extended(data, cursor, byte >> 4)
        size, cursor = wire.extended(data, cursor, byte & 15)
        number += delta
        wire.check(cursor + size <= len(data), "truncated option")
        value = data[cursor:cursor + size]
        cursor += size
        if number == 27:
            wire.check(delta and size <= 3 and (not value or value[-1] & 7 != 7), "invalid Block1")
        else:
            wire.check_option(number, size, bool(fields) and delta == 0, True)
            if number == 23:
                block = wire.decode_block2(value)
                wire.check(not block[1], "Block2 request must clear M")
        fields.append((number, value))
    return wire.Message(wire.CON, method, data[2:4], data[4:4 + length], fields, body, block)


def exchanges(frames, count, method):
    require(len(frames) == 2 * count, "incomplete or extra exchange")
    client, server, _ = frames[0]
    require(client[:4] == server[:4] == bytes((127, 0, 0, 1)) and client != server, "direct loopback only")
    mids = set()
    pairs = []
    for q, a in zip(frames[::2], frames[1::2], strict=True):
        require(q[:2] == (client, server) and a[:2] == (server, client), "wrong direction or socket")
        request = wire.decode(q[2]) if method == 1 else decode_upload(q[2], method)
        reply = wire.decode(a[2], block1_response=method != 1)
        require(request.type == wire.CON and request.code == method and reply.type == wire.ACK
                and request.mid == reply.mid and request.token == reply.token and request.mid not in mids,
                "request or acknowledgment identity")
        mids.add(request.mid)
        pairs.append((request, reply))

    return pairs


def download(case, frames, length, calls):
    require(calls == [] and (length == 2000 or (case == BLOCKS[1] and length == 3000)), "download profile")
    size = GET_SIZES[case]
    count = (length + size - 1) // size
    pairs = exchanges(frames, count, 1)
    exponent = size.bit_length() - 5
    for i, (request, reply) in enumerate(pairs):
        value = (i << 4) | exponent
        query = [(11, b"large")]
        if i or case != BLOCKS[1]:
            query.append((23, value.to_bytes(2, "big").lstrip(b"\0")))
        require(options(request) == query and not request.body, "wrong GET negotiation or offset")
        response = value | (8 if i + 1 < count else 0)
        require(reply.code == 69 and options(reply) == [(12, b""), (23, response.to_bytes(2, "big").lstrip(b"\0"))]
                and reply.body == BODY[i*size:min((i+1)*size, length)], "changed download slice")
    return dict(issues=[], response_bytes=length, block_size=size, exchanges=count, method="GET",
                negotiation="late" if case == BLOCKS[1] else "early", calls=[])


def transfer(frames, length, calls, case=CASE):
    """Replay exactly the atomic profile. Stateless PUT is outside this fixture."""
    if case in GET_SIZES:
        return download(case, frames, length, calls)
    require(case in UPLOADS and (length == 2000 or (case == CASE and length == 3000)), "upload profile")
    method, resource = UPLOADS[case]
    count = (3 if length == 2000 else 4) if case == CASE else 2
    pairs = exchanges(frames, count, method)
    path = [(11, resource.encode("ascii")), (12, b"")]
    size = [(60, (2000).to_bytes(2, "big"))]
    for i in range(2):
        q = pairs[i][0]
        prefix = path + [(27, bytes([14 if i == 0 else 22]))]
        require(options(q) in (prefix, prefix + size) and q.body == BODY[i*1024:min((i+1)*1024, 2000)],
                "changed Block1 upload")
    ack = pairs[0][1]
    require(ack.code == 95 and not ack.body and options(ack) in ([(27, b"\x06")], [(27, b"\x0e")]),
            "incorrect Continue response")
    more = bool(options(ack)[0][1][0] & 8)
    issues = [] if more else ["continue_m"]
    final_size = pairs[1][0].options[-1][0] == 60
    expected = [dict(path=resource, body=list(BODY[:2000]), continuation=None)]
    if case != CASE:
        create = case == BLOCKS[3]
        final = pairs[1][1]
        location = [(8, b"large-create"), (8, b"ps")] if create else []
        require(final.code == (65 if create else 68) and not final.body
                and options(final) == location + [(27, b"\x16")], "final upload code or location")
        require(json.dumps(calls, sort_keys=True) == json.dumps(expected, sort_keys=True), "handler history")
        return dict(issues=issues, calls=[2000], continue_m=more, final_size1=final_size,
                    response_bytes=0, block_size=1024, exchanges=2, method="POST" if create else "PUT",
                    location=[part.decode("ascii") for _, part in location])
    retrievals = []
    for i, (q, reply) in enumerate(pairs[1:]):
        block = (i << 4) | 6
        m = i + 2 < count
        response = [(12, b""), (23, bytes([block | (8 if m else 0)]))]
        last_upload = response + [(27, b"\x16")]
        require(reply.code == 68 and (options(reply) == last_upload or (i and options(reply) == response))
                and reply.body == BODY[i*1024:min((i+1)*1024, length)], "changed Block2 response")
        if not i:
            continue
        base = path + [(23, bytes([block]))]
        require(options(q) == base or (final_size and options(q) == base + size), "changed retrieval options")
        require(q.body in (b"", BODY[1024:2000]), "unrecognized retrieval body")
        present = options(q) != base
        if final_size and not present and "size1" not in issues:
            issues.append("size1")
        retained = {k: v for k, v in pairs[1][0].options if k != 27}
        if any(v != retained[k] for k, v in q.options if k != 23) and "encoding" not in issues:
            issues.append("encoding")
        if q.body and "reposted" not in issues:
            issues.append("reposted")
        retrievals.append(dict(number=i, more=m, posted=len(q.body), size1=present, reply_block1=options(reply) == last_upload))
        expected.append(dict(path="large-post", body=list(q.body), continuation=i))
    # A cached response can skip an individual dispatch. Every observed
    # handler call must still correspond to a distinct retrieval in order.
    require(type(calls) is list and 1 <= len(calls) <= len(expected), "handler count")
    previous = -1
    for position, call in enumerate(calls):
        require(type(call) is dict, "handler type")
        index = 0 if position == 0 else call.get("continuation")
        require(type(index) is int and previous < index < len(expected)
                and json.dumps(call, sort_keys=True) == json.dumps(expected[index], sort_keys=True),
                "handler history")
        previous = index
    for item in retrievals:
        item["dispatched"] = any(c["continuation"] == item["number"] for c in calls)
    return dict(issues=issues, continue_m=more, final_size1=final_size, retrievals=retrievals,
                format_widths=[len(v) for pair in pairs for msg in pair for k, v in msg.options if k == 12],
                calls=[len(c["body"]) for c in calls], response_bytes=length)


def coverage(case, extended):
    gap = GAPS.get(case, "Client display remains unverified.")
    if case in UPLOADS:
        gap += " Two upload slices leave no middle upload."
    if not extended and case in EXTENDED:
        gap += " First retrieval is final. A non-final retrieval requires the separate 3,000-byte profile."
    return gap


def batch(folder, receipt_pin, order, extended, binary, seen, previous_end, all_blocks=False):
    name = ("intermediate-" if extended else "") + order
    receipt = document(read(folder / (name + ".json"), receipt_pin))
    test = "td_coap_retrievals" if extended else "td_coap_direct"
    require(receipt["image"] == "interop" and receipt["sha256"] == binary
            and receipt["args"] == [test, "--exact", "--ignored", "--test-threads=1", "--nocapture"]
            and type(receipt["rc"]) is int and receipt["rc"] in (0, 101), "wrong test invocation")
    require(type(receipt["start"]) is int and previous_end <= receipt["start"], "overlapping runs")
    read(folder / (name + ".log"), receipt["log"], 2**23)
    root = folder / name
    files = receipt["files"]
    cases = EXTENDED if extended else DIRECT
    roster = [(td, c, s) for td in cases for c, s in PAIRS]
    if order == "reverse":
        roster.reverse()
    names = {"-".join(key) + ".pcap" for key in roster}
    require(not root.is_symlink() and type(files) is dict and files.keys() == names | {"results.json"}
            and {f.name for f in root.iterdir()} == files.keys(), "capture inventory")
    result = document(read(root / "results.json", files["results.json"]))
    length = 3000 if extended else 2000
    require(result["schema"] == "direct-matrix/3" and result["order"] == order
            and result["profile"] == ("intermediate-retrieval" if extended else "direct")
            and result["block_response_bytes"] == length and len(result["rows"]) == len(roster),
            "different direct profile")
    rows = []
    earliest_us = 0
    for key, row in zip(roster, result["rows"], strict=True):
        require((row["id"], row["client"], row["server"]) == key, "changed position")
        filename = "-".join(key) + ".pcap"
        raw = read(root / filename, files[filename])
        if key[0] not in (BLOCKS if all_blocks else [CASE]):
            continue
        # The direct harness runs positions serially, including in reverse order.
        frames, earliest_us = packet_train(raw, receipt["start"], receipt["end"], earliest_us)
        # Ignore record times when checking whether two trials reused one packet sequence.
        sequence = digest(b"".join(a + b + len(p).to_bytes(2, "big") + p for a, b, p in frames))
        require(sequence not in seen and row["dropped_request"] is None, "duplicate or disrupted transfer")
        seen.add(sequence)
        details = transfer(frames, length, row["handler_calls"], key[0])
        if all_blocks:
            if key[0] == CASE:
                details.update(exchanges=len(frames) // 2, method="POST", block_size=1024)
            details.update(case=key[0], profile=result["profile"], harness=row["status"],
                           open_step=coverage(key[0], extended),
                           optional=OPTIONAL if key[0] == BLOCKS[3] else "",
                           upload_payload_bytes=0 if key[0] in GET_SIZES else 2000,
                           retrieval_payload_bytes=sum(r["posted"] for r in details.get("retrievals", [])))
        status = "FAIL" if details["issues"] else "PASS"
        require(row["status"] == status and (status != "FAIL" or receipt["rc"] == 101),
                "replay disagrees with the harness")
        rows.append(dict(order=order, client=key[1], server=key[2], status=status, receipt=receipt_pin,
                         capture=files[filename], **details))
    return rows, receipt["end"]


def audit(root, plan, finish_pin, all_blocks=False):
    folder = root / "measurement"
    require(not folder.is_symlink() and not (root / "build").is_symlink(), "linked evidence folder")
    finish = document(read(folder / "finish.json", finish_pin))
    start = document(read(folder / "start.json", finish["pre"]))
    schedule = document(read(plan, start["schedule"]))
    build = document(read(root / "build/receipt.json", start["build"]))
    config = document(read(root / "build/inputs.json", build["start"]))
    read(root / "run.py", start["runner"])
    binary = build["ids"]["interop"]
    read(root / "interop.exe", binary, 2**27)
    require(config["schedule"] == start["schedule"] and schedule["orders"] == ORDERS
            and schedule["pairs"] == PAIRS and schedule["cases"] == DIRECT, "different build schedule")
    extra = schedule["supplement"]
    require(extra["orders"] == ORDERS and extra["pairs"] == PAIRS and extra["cases"] == EXTENDED
            and extra["bytes"] == 3000 and extra["minimum_response_blocks"] == 3, "different extended profile")
    require(all(re.fullmatch("[0-9a-f]{40}", schedule[k]) for k in ("revision", "tree", "core")), "source identity")
    rows, seen, previous_end = [], set(), 0
    for extended, group in [(False, "proof"), (True, "extended")]:
        for order, pin in zip(ORDERS, finish[group], strict=True):
            block, previous_end = batch(folder, pin, order, extended, binary, seen, previous_end, all_blocks)
            rows.extend(block)
    require(len(rows) == len(seen) == (64 if all_blocks else 16), "incomplete transfer history")
    if all_blocks:
        return dict(schema="direct-blocks/1", scope=BLOCK_SCOPE, criteria=RULES, rows=rows,
                    suite=schedule["revision"], tree=schedule["tree"], library=schedule["core"], interop=binary,
                    plan=start["schedule"], build=start["build"], finish=finish_pin)
    return dict(schema="direct-post/1", scope=SCOPE, criteria=RULES, case=CASE, rows=rows,
                suite=schedule["revision"], tree=schedule["tree"], library=schedule["core"], interop=binary,
                plan=start["schedule"], build=start["build"], finish=finish_pin)


def render(data):
    if data["schema"] == "direct-blocks/1":
        import direct_block_report
        return direct_block_report.render(data)
    lines = ["# Two-way POST replay", "", data["scope"], "",
             "[Record](record.json) / [Individual retrievals](retrievals.csv) / "
             "[RFC 7959 section 2.7](https://www.rfc-editor.org/rfc/rfc7959.html#section-2.7)", "",
             f"Suite `{data['suite']}` and Coaptic `{data['library']}`", ""]
    lines.extend(["Content-Format values are zero. The CSV keeps their widths in wire order. "
                  "[RFC 7252 section 3.2](https://www.rfc-editor.org/rfc/rfc7252.html#section-3.2) "
                  "recommends the shortest encoding and requires acceptance of leading zeros.", ""])
    lines.extend(f"- {name} - {rule}" for name, rule in sorted(data["criteria"].items()))
    lines.extend(["", "| Order | Client | Server | Reply bytes | Handler bytes per call | Result | Differences |",
                  "|---|---|---|---:|---|---|---|"])
    buf = io.StringIO(newline="")
    csv_out = csv.writer(buf)
    fields = ["order", "client", "server", "response_bytes", "status", "continue_m", "final_size1", "format_widths", "capture"]
    more = ["number", "more", "posted", "size1", "reply_block1", "dispatched"]
    csv_out.writerow(fields + more)
    for row in data["rows"]:
        values = [str(row[k]) for k in fields[:4]]
        values.extend([", ".join(map(str, row["calls"])), row["status"], ", ".join(row["issues"])])
        lines.append("| " + " | ".join(values) + " |")
        for q in row["retrievals"]:
            csv_out.writerow([row[k] for k in fields] + [q[k] for k in more])
    return {"record.json": (json.dumps(data, sort_keys=True, indent=2) + "\n").encode(),
            "summary.md": ("\n".join(lines) + "\n").encode(), "retrievals.csv": buf.getvalue().encode()}


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("root", type=Path)
    cli.add_argument("--plan", type=Path, required=True)
    cli.add_argument("--finish-sha256", required=True)
    cli.add_argument("--out", type=Path, required=True)
    cli.add_argument("--verify", action="store_true")
    cli.add_argument("--all-blocks", action="store_true", help="replay the 64 scheduled blockwise transfers")
    args = cli.parse_args()
    try:
        data = audit(args.root, args.plan, args.finish_sha256, args.all_blocks)
        files = render(data)
        if not args.verify:
            args.out.mkdir()
            for name, content in files.items():
                with (args.out / name).open("xb") as stream:
                    stream.write(content)
        require(not args.out.is_symlink() and {p.name for p in args.out.iterdir()} == files.keys(), "output inventory")
        for name, content in files.items():
            path = args.out / name
            require(not path.is_symlink() and path.is_file() and path.stat().st_size == len(content)
                    and path.read_bytes() == content, "changed output")
    except (OSError, TypeError, KeyError, ValueError, wire.Mismatch) as error:
        cli.exit(2, f"Cannot replay the supplied direct evidence ({type(error).__name__}).\n")
    failed = sum(r["status"] == "FAIL" for r in data["rows"])
    label = "blockwise" if args.all_blocks else "BLOCK_05"
    print(f"{failed} of {len(data['rows'])} {label} traces failed this fixture.")
    return int(bool(failed))


if __name__ == "__main__":
    raise SystemExit(main())
