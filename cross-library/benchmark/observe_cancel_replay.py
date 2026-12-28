"""Replay the three hosted OBS_12 directions and the stock server control."""
import argparse
import json
from pathlib import Path
import struct
import zipfile
import zlib

import plugtest_census as census
from observe_block_replay import LIMIT, PCAP, ROOT, digest, packets, read_archive, require
import wire


CASES = (
    ("TD_COAP_OBS_12-coaptic", "coaptic", "coaptic"),
    ("TD_COAP_OBS_12-coap-rs", "coap-rs", "coaptic"),
    ("obs-12-coap-rs-server", "coaptic", "coap-rs"),
    ("obs-12-coap-rs-server-control", "coaptic", "coap-rs"),
)
LOOPBACK = b"\x7f\0\0\1"


def timeline(raw, expected, *, terminal=None):
    """Keep record times from the same frames as the validated datagrams."""
    offset = len(PCAP)
    events = []
    for src, dst, data in packets(raw):
        require(len(events) < expected and src[:4] == dst[:4] == LOOPBACK, "unexpected traffic")
        seconds, micros, size = struct.unpack_from("<III", raw, offset)
        events.append((seconds * 1000000 + micros, src, dst, data))
        offset += 16 + size
    require(len(events) in (expected, terminal), "incomplete capture")
    return events


def publisher(events, *, restart=False):
    """OBS_06 and OBS_12 use an independent PUT client on the stock server tap."""
    if restart:
        starts, notify, replies = (0, 4, 8, 12, 16, 18, 20, 24, 28), (2, 3, 4, 8, 9), (17, 19, 21)
    else:
        starts, notify, replies = (0, 4, 8, 14, 16, 18, 22, 26), (2, 3, 7, 8), (15, 17, 19)
    exchanges = check_puts(events, starts, notify, (2, 4, 6, 8) if restart else (2, 5, 7), 14)
    gaps = [events[j + 1][0] - events[j][0] for j in replies]
    require(min(gaps) >= (1000000 if restart else 950000), "short publisher interval")
    return exchanges, gaps


def check_puts(events, starts, notify, second_values, count):
    """Check complete PUT transactions before extracting the observer route."""
    pub, server = events[0][1:3]
    client = events[2][1]
    require(len({pub, client, server}) == 3, "publisher identity")
    mids = set()
    for n, i in enumerate(starts, 1):
        _, src, dst, data = events[i]
        mid = data[2:4]
        token = bytes([n])
        second = n in second_values
        body = b"obs-1" if second else b"obs-0"
        # CON PUT /obs with text/plain. Keep wire.decode scoped to GET.
        request = wire.header(wire.CON, 3, mid, token) + b"\xb3obs\x10\xff" + body
        require((src, dst) == (pub, server) and data == request and mid not in mids, "publisher PUT")
        mids.add(mid)
        # A change may be emitted before the corresponding PUT response.
        j = i + 1
        if n in notify and events[j][1:3] == (server, client):
            j += 1
        require(events[j][1:] == (server, pub, wire.header(wire.ACK, 68, mid, token)), "publisher ACK")
    exchanges = [e for e in events if pub not in e[1:3]]
    require(len(exchanges) == count and all({e[1], e[2]} == {client, server} for e in exchanges),
            "publisher and observer must share one server")
    return exchanges


def owner(events, dual):
    """The self-pair appends a second tap of the same exchange."""
    if dual:
        for sent, received in zip(events[:14], events[14:], strict=True):
            if sent[1] != events[0][1]:
                sent, received = received, sent
            require(sent[1:] == received[1:] and sent[0] < received[0], "tap mismatch")
        require(events[22][0] - events[21][0] >= 2850000, "short server interval")
    return events[:14], []


def representation(message, token, body, previous):
    require(message.code == 69 and message.token == token and message.body == body, "representation")
    options = dict(message.options)
    require(len(options) == len(message.options) and options.keys() <= {4, 6, 12, 14, 28}, "response options")
    require(6 in options and len(options[6]) <= 3, "Observe sequence")
    sequence = int.from_bytes(options[6], "big")
    if previous is not None:
        require(0 < (sequence - previous) % (1 << 24) < (1 << 23), "stale notification")
    require(options.get(12, b"") == b"", "unexpected Content-Format")
    require(28 not in options or int.from_bytes(options[28], "big") == len(body), "Size2")
    return sequence, 12 in options


def stock_signature(messages, *, restart=False):
    """Identify the specific coap 0.28.1 fault separately from any wire failure."""
    if restart:
        notes, sequences = (2, 4, 6, 10, 12), (0, 1, 2, 3, 6, 7, 8)
    else:
        notes, sequences = (2, 4, 10, 12), (0, 1, 2, 5, 6, 7)
    for i, sequence in zip(sorted((1, 9, *notes)), sequences, strict=True):
        r = messages[i]
        # observer.rs uses the high four bytes of FNV-1a for the ETag.
        value = 0xcbf29ce484222325
        for byte in r.body:
            value = ((value ^ byte) * 0x100000001b3) % (1 << 64)
        options = dict(r.options)
        if (set(options) != {4, 6, 28} or options[4] != value.to_bytes(8, "big")[:4]
                or int.from_bytes(options[6], "big") != sequence):
            return False
    return (all(messages[i].type == wire.NON for i in (1, 9))
            and all(int.from_bytes(messages[i].mid, "big") == n
                    for n, i in enumerate(notes, 1)))


def replay(raw, client, server):
    stock = server == "coap-rs"
    dual = client == server
    events = timeline(raw, 30 if stock else 28 if dual else 14)
    for tap in (events[:14], events[14:]) if dual else (events,):
        require(all(a[0] <= b[0] for a, b in zip(tap, tap[1:])), "tap ordering")
        require(len(set(e[1:] for e in tap)) == len(tap), "repeated datagram")
    t, gaps = publisher(events) if stock else owner(events, dual)
    require(len(t) == 14, "owner exchanges")
    c, s = t[0][1:3]
    for i, event in enumerate(t):
        route = (c, s) if i in (0, 3, 5, 6, 8, 11, 13) else (s, c)
        require(event[1:3] == route, "owner direction")
    m = [wire.decode(event[3]) for event in t]
    # RFC 7641 sections 3.6 and 4.1. Only Observe changes on deregistration.
    for i in (0, 6, 8):
        q = m[i]
        options = [(6, b"\x01" if i == 6 else b""), (11, b"obs")]
        require(q.type == wire.CON and q.code == 1 and q.token and not q.body and q.options == options,
                "owner GET")
    require(len({m[i].mid for i in (0, 6, 8)}) == 3 and m[0].token == m[6].token != m[8].token,
            "owner correlation")
    response = m[7]
    require((response.type, response.code, response.mid, response.token, response.body) ==
            (wire.ACK, 69, m[6].mid, m[6].token, b"obs-0") and
            response.options in ([(12, b"")], [(12, b""), (14, b"\x05")]), "cancellation reply")
    quiet = t[8][0] - t[7][0]
    require(quiet >= 2850000, "short cancellation interval")
    marks, missing, mids = [], [], set()
    for start in (0, 8):
        sequence = None
        for offset, body in ((1, b"obs-0"), (2, b"obs-1"), (4, b"obs-0")):
            i = start + offset
            r = m[i]
            sequence, formatted = representation(r, m[start].token, body, sequence)
            if not formatted:
                missing.append(i)
            if offset == 1:
                require(r.type in (wire.ACK, wire.NON) and r.mid == m[start].mid, "registration reply")
                marks.append("ACK" if r.type == wire.ACK else "NON")
            else:
                require(r.type == wire.CON and r.mid not in mids and
                        t[i+1][3] == wire.header(wire.ACK, 0, r.mid), "notification ACK")
                mids.add(r.mid)
    facts = dict(registrations=marks, missing_format=missing, quiet_us=gaps,
                 cancel_to_recovery_us=quiet, packets=len(events), publisher_puts=8 if stock else None,
                 acknowledged_notifications=4, owner_datagrams=len(t))
    if stock:
        facts["stock_fault_signature"] = stock_signature(m)
    # Do not let new timestamps or ports disguise a copied conversation.
    return facts, tuple(event[3] for event in t)


def check_history(seen, history):
    # Registration and recovery are independent exchanges. Changing one
    # half, port numbers or timestamps must not disguise a copied series.
    for series in (history[:6], history[8:]):
        if series:
            require(series not in seen, "reused owner history")
            seen.add(series)


def audit(raw, pin, suite, library, acquisition, *, receipt_version=8):
    require(receipt_version in (8, 10, 12, 14, 16), "unsupported OBS_12 receipt version")
    require(acquisition is not None, "hosted receipt required")
    report = census.audit(raw, pin, suite, library, acquisition=acquisition, pre_reset=receipt_version == 8,
                          pre_loss=receipt_version == 10, pre_refresh=receipt_version == 12,
                          pre_terminal=receipt_version == 14)
    require("OBS" in report["bound_groups"], "missing hosted OBS receipt")
    scheduled = [r for r in report["rows"] if r["id"] == "TD_COAP_OBS_12"]
    grades = {(r["client"], r["server"]): r["status"] for r in scheduled}
    _, files = read_archive(raw, pin, suite, library, (ROOT + "TD_COAP_OBS_12-", ROOT + "obs-12-"))
    require(files.keys() <= {ROOT + name + ".pcap" for name, _, _ in CASES}, "unknown capture")
    rows = []
    seen = set()
    for name, client, server in CASES:
        data = files.get(ROOT + name + ".pcap")
        # Only the stock server trace without the control suffix was written
        # by assert_suite. Neither focused test records the census exchange.
        group_trial = name == "obs-12-coap-rs-server"
        row = dict(case=name, client=client, server=server,
                   trial="census" if group_trial else "focused",
                   receipt=grades[client, server] if group_trial else None,
                   capture_sha256=None if data is None else digest(data))
        rows.append(row)
        if data is None:
            row.update(status="MISSING_CAPTURE")
            continue
        try:
            facts, history = replay(data, client, server)
        except (ValueError, wire.Mismatch) as exc:
            row.update(status="TRACE_MISMATCH", reason=str(exc))
            continue
        check_history(seen, history)
        ok = not facts["missing_format"] and facts["registrations"] == ["ACK", "ACK"]
        row.update(facts, status="WIRE_VERIFIED" if ok else "WIRE_FAILURE")
        if group_trial:
            row["receipt_agrees"] = row["receipt"] == ("PASS" if ok else "FAIL")
    return dict(schema="observe-cancel-replay/1", archive_sha256=pin, suite_source=suite,
                library_source=library, suite_dirty=report["suite_dirty"], acquisition=report["acquisition"],
                group_sha256=report["groups"]["OBS"], scheduled=scheduled, rows=rows,
                scope="OBS_12 fixture only. Tap silence does not prove application delivery or endpoint qualification.")


def exit_status(result):
    return int(any(r["status"] != "PASS" for r in result["scheduled"])
               or any(r["status"] != "WIRE_VERIFIED" for r in result["rows"]))


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("archive", type=Path)
    for name in ("sha256", "suite", "library", "acquisition"):
        cli.add_argument("--" + name, required=True)
    cli.add_argument("--receipt-version", type=int, choices=(8, 10, 12, 14, 16), default=8,
                     help="hosted roster at the pinned suite revision (default 8)")
    args = cli.parse_args()
    try:
        with args.archive.open("rb") as stream:
            result = audit(stream.read(LIMIT + 1), args.sha256, args.suite, args.library, args.acquisition,
                           receipt_version=args.receipt_version)
    except (EOFError, KeyError, OSError, RuntimeError, ValueError, TypeError, zipfile.BadZipFile, zlib.error):
        cli.exit(2, "Check the archive, source and acquisition pins, and independent capture histories.\n")
    print(json.dumps(result, sort_keys=True, indent=2))
    return exit_status(result)


if __name__ == "__main__":
    raise SystemExit(main())
