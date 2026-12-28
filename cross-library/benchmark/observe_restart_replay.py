"""Independently replay the hosted CoAP#4 OBS_06 client restart fixture."""
import argparse
import json
from pathlib import Path
import zipfile
import zlib

import plugtest_census as census
from observe_block_replay import LIMIT, ROOT, digest, read_archive, require
from observe_cancel_replay import check_history, owner, publisher, representation, stock_signature, timeline
import wire


# Only the stock directions capture scheduled exchanges. A separate
# self-pair control cannot supply the missing scheduled self-pair trace.
CASES = (
    ("obs-06-coaptic", "coaptic", "coaptic", "focused"),
    ("obs-06-coap-rs", "coap-rs", "coaptic", "census"),
    ("obs-06-coap-rs-control", "coap-rs", "coaptic", "focused"),
    ("obs-06-coap-rs-server", "coaptic", "coap-rs", "census"),
    ("obs-06-coap-rs-server-control", "coaptic", "coap-rs", "focused"),
)


def replay(raw, client, server):
    stock = server == "coap-rs"
    dual = client == server
    # An ACK instead of RST ends the stock client trial after eight frames.
    events = timeline(raw, 32 if stock else 28 if dual else 14,
                      terminal=8 if client == "coap-rs" else None)
    for tap in (events[:14], events[14:]) if dual else (events,):
        require(all(a[0] <= b[0] for a, b in zip(tap, tap[1:])), "tap ordering")
        require(len(set(e[1:] for e in tap)) == len(tap), "repeated datagram")
    t, gaps = publisher(events, restart=True) if stock else owner(events, dual)
    require(len(t) == (8 if len(events) == 8 else 14), "owner exchanges")
    c, s = t[0][1:3]
    for i, event in enumerate(t):
        route = (c, s) if i in (0, 3, 5, 7, 8, 11, 13) else (s, c)
        require(event[1:3] == route, "owner direction")
    m = [wire.decode(e[3]) for e in t]
    short = len(t) == 8
    if not short:
        require(m[0].token != m[8].token and m[0].mid != m[8].mid, "fresh registration")
        require(t[8][0] - t[7][0] >= 3000000, "short post-reset interval")
        if dual:
            require(events[22][0] - events[21][0] >= 3000000, "short server interval")
    missing, registrations, mids = [], [], set()
    for start in (0,) if short else (0, 8):
        q = m[start]
        require(q.type == wire.CON and q.code == 1 and q.token and not q.body and
                q.options == [(6, b""), (11, b"obs")], "registration")
        sequence = None
        for i in ((1, 2, 4, 6) if start == 0 else (9, 10, 12)):
            r = m[i]
            body = b"obs-1" if i in (2, 6, 10) else b"obs-0"
            sequence, formatted = representation(r, q.token, body, sequence)
            if not formatted:
                missing.append(i)
            if i == start + 1:
                require(r.type in (wire.ACK, wire.NON) and r.mid == q.mid, "registration reply")
                registrations.append("ACK" if r.type == wire.ACK else "NON")
            else:
                # The rejected CON also reserves a sender MID across recovery.
                require(r.type == wire.CON and r.mid not in mids, "server notification MID")
                mids.add(r.mid)
                kind = wire.RST if i == 6 and not short else wire.ACK
                require(t[i+1][3] == wire.header(kind, 0, r.mid), "notification control")
    facts = dict(packets=len(events), owner_datagrams=len(t), registrations=registrations,
                 missing_format=missing, old_notification="ACK" if short else "RST",
                 recovered=not short, publisher_puts=9 if stock else None, quiet_us=gaps,
                 reset_to_recovery_us=None if short else t[8][0] - t[7][0])
    if stock:
        facts["stock_fault_signature"] = stock_signature(m, restart=True)
    return facts, tuple(e[3] for e in t)


def audit(raw, pin, suite, library, acquisition, *, receipt_version=10):
    require(receipt_version in (10, 12, 14, 16), "unsupported OBS_06 receipt version")
    require(acquisition is not None, "hosted receipt required")
    report = census.audit(raw, pin, suite, library, acquisition=acquisition, pre_loss=receipt_version == 10, pre_refresh=receipt_version == 12,
                          pre_terminal=receipt_version == 14)
    require("OBS" in report["bound_groups"], "missing hosted OBS receipt")
    scheduled = [r for r in report["rows"] if r["id"] == "TD_COAP_OBS_06"]
    grades = {(r["client"], r["server"]): r["status"] for r in scheduled}
    _, files = read_archive(raw, pin, suite, library, (ROOT + "obs-06-", ROOT + "TD_COAP_OBS_06-"))
    require(files.keys() <= {ROOT + name + ".pcap" for name, *_ in CASES}, "unknown capture")
    rows = []
    seen = set()
    for name, client, server, trial in CASES:
        data = files.get(ROOT + name + ".pcap")
        row = dict(case=name, client=client, server=server, trial=trial,
                   receipt=grades[client, server] if trial == "census" else None,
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
        ok = facts["recovered"] and not facts["missing_format"] and facts["registrations"] == ["ACK", "ACK"]
        row.update(facts, status="WIRE_VERIFIED" if ok else "WIRE_FAILURE")
        if trial == "census":
            row["receipt_agrees"] = row["receipt"] == ("PASS" if ok else "FAIL")
    return dict(schema="observe-restart-replay/1", archive_sha256=pin, suite_source=suite,
                library_source=library, suite_dirty=report["suite_dirty"], acquisition=report["acquisition"],
                group_sha256=report["groups"]["OBS"], scheduled=scheduled, rows=rows,
                scope="OBS_06 loopback only. The self-pair capture is a separate control. "
                      "Wire evidence cannot prove application delivery, hardware restart or qualification.")


def exit_status(result):
    return int(any(r["status"] != "PASS" for r in result["scheduled"])
               or any(r["status"] != "WIRE_VERIFIED" for r in result["rows"]))


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("archive", type=Path)
    for name in ("sha256", "suite", "library", "acquisition"):
        cli.add_argument("--" + name, required=True)
    cli.add_argument("--receipt-version", type=int, choices=(10, 12, 14, 16), default=10,
                     help="hosted roster at the pinned suite revision (default 10)")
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
