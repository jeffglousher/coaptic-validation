"""Reconcile OBS_11 receipts with independently decoded server-tap PCAPs."""
import argparse
import json
from pathlib import Path
import zipfile
import zlib

import plugtest_census as census
from observe_block_replay import LIMIT, ROOT, digest, read_archive, require
from observe_cancel_replay import check_puts, representation, timeline
import wire


CASES = (
    ("obs-11-coaptic", "coaptic", "coaptic", "focused"),
    ("obs-11-coap-rs", "coap-rs", "coaptic", "census"),
    ("obs-11-coap-rs-control", "coap-rs", "coaptic", "focused"),
    ("obs-11-coap-rs-server", "coaptic", "coap-rs", "census"),
    ("obs-11-coap-rs-server-control", "coaptic", "coap-rs", "focused"),
)


def replay(raw, client, server, *, seen=None):
    """Check owner histories independently of timestamps and the final grade."""
    limits = []
    stock = server == "coap-rs"
    events = timeline(raw, 31 if stock else 17, terminal=27 if stock else None)
    overlap = len(events) == 27
    if stock:
        puts = (0, 4, 8, 12, 15, 19, 22) if overlap else (0, 4, 8, 12, 17, 23, 26)
        t = check_puts(events, puts, range(2, 8), (2, 4, 6), 13 if overlap else 17)
    else:
        t = events
    frames = tuple(e[3] for e in t)
    fourth, fifth_note = (7, 9) if overlap else (9, 13)
    parts = frames[:6], frames[6:fourth], frames[fourth:fifth_note], frames[fifth_note:]
    if seen is not None:
        for part in parts:
            if part in seen:
                raise ReusedHistory("copied observer history")
            seen.add(part)
    require(all(a[0] <= b[0] for a, b in zip(events, events[1:])), "tap ordering")
    if stock:
        fifth, ack = (9, 11) if overlap else (13, 14)
        change = events[puts[-1]][0]
        if 90000 in (change - t[fifth][0], t[ack][0] - change) or t[ack][0] - t[fifth][0] == 2000000:
            limits.append("pending CON window at clock resolution")
        require(change - t[fifth][0] >= 90000 and t[ack][0] - change >= 90000
                and t[ack][0] - t[fifth][0] <= 2000000, "missing competing PUT")

    # Match each individual record, including retries. Repeated bytes alone
    # cannot distinguish retransmission from a second capture tap.
    m = [wire.decode(e[3]) for e in t]
    q = m[0]
    c, s = t[0][1:3]
    # In this pinned adapter only the stock client derives its token
    # from the UDP port. Refuse ambiguous identities rather than assigning
    # an otherwise valid 17-frame control by its file name alone.
    port_token = c[-2:].rjust(8, b"\0")
    require(len(q.token) == 8 and (q.token == port_token) == (client == "coap-rs"),
            "client fixture token")
    require(q.type == wire.CON and q.code == 1 and not q.body
            and q.options == [(6, b""), (11, b"obs")], "registration")
    require(m[1].type in (wire.NON, wire.ACK) and m[1].mid == q.mid, "registration reply")
    if overlap:
        notes, acks = (2, 4, 6, 7, 9, 10), (3, 5, None, 8, 11, 12)
    else:
        notes, acks = (2, 4, 6, 9, 13, 15), (3, 5, 8, 10, 14, 16)
    sequence, missing, mids = None, [], set()
    for n, i in enumerate((1, *notes)):
        r = m[i]
        require(t[i][1:3] == (s, c), "representation endpoint")
        sequence, formatted = representation(r, q.token, b"obs-1" if n % 2 else b"obs-0", sequence)
        if not formatted:
            missing.append(i)
        if n:
            require(r.type == wire.CON and r.mid not in mids, "notification MID")
            mids.add(r.mid)
            j = acks[n-1]
            if j is not None:
                require(t[j][1:] == (c, s, wire.header(wire.ACK, 0, r.mid)), "notification ACK")
    if overlap:
        windows = [events[15][0] - t[6][0], events[19][0] - t[8][0]]
        if 5000000 in windows:
            limits.append("no-retry interval at clock resolution")
        require(min(windows) >= 5000000, "incomplete no-retry window")
        if t[10][0] == t[11][0]:
            limits.append("overlap at clock resolution")
        delays = []
    else:
        windows, delays = [], []
        # Both nanosecond stamps are floored independently by the PCAP
        # writer. Equality at a cutoff is unresolved at this resolution.
        for original, retry in ((6, 7), (9, 11)):
            elapsed = t[retry][0] - t[original][0]
            if elapsed in (0, 5000000):
                limits.append("retry time at clock resolution")
            require(t[retry][1:] == t[original][1:] and 0 <= elapsed <= 5000000,
                    "missing, changed or late retry")
            delays.append(elapsed)
        require(t[10][1:] == t[12][1:], "retry ACK mismatch")
    facts = dict(timing_limits=limits, packets=len(events), owner_datagrams=len(t), publisher_puts=7 if stock else None,
                 registration="ACK" if m[1].type == wire.ACK else "NON", missing_format=missing,
                 retry_us=delays, no_retry_us=windows, overlapping_notifications=overlap)
    return facts, parts


class ReusedHistory(ValueError):
    """A duplicated exchange invalidates the entire comparison."""


def audit(raw, pin, suite, library, acquisition, *, receipt_version=12):
    require(type(receipt_version) is int and receipt_version in (12, 14, 16, 18, 20), "unsupported OBS_11 receipt version")
    require(acquisition is not None, "hosted receipt required")
    report = census.audit(raw, pin, suite, library, acquisition=acquisition,
                          **census.HOSTED[str(receipt_version)])
    require("OBS" in report["bound_groups"], "missing OBS receipt")
    scheduled = [r for r in report["rows"] if r["id"] == "TD_COAP_OBS_11"]
    grades = {(r["client"], r["server"]): r["status"] for r in scheduled}
    _, files = read_archive(raw, pin, suite, library, (ROOT + "obs-11-", ROOT + "TD_COAP_OBS_11-"))
    require(files.keys() <= {ROOT + name + ".pcap" for name, *_ in CASES}, "unknown capture")
    rows, seen = [], set()
    for name, client, server, trial in CASES:
        data = files.get(ROOT + name + ".pcap")
        receipt = grades[client, server] if trial == "census" else None
        row = dict(case=name, client=client, server=server, trial=trial, receipt=receipt,
                   capture_sha256=None if data is None else digest(data))
        rows.append(row)
        if data is None:
            row.update(status="MISSING_CAPTURE")
            continue
        try:
            facts, _ = replay(data, client, server, seen=seen)
        except ReusedHistory:
            raise
        except (ValueError, wire.Mismatch) as exc:
            row.update(status="TRACE_MISMATCH", reason=str(exc))
            continue
        ok = facts["registration"] == "ACK" and not facts["missing_format"] and bool(facts["retry_us"])
        status = "UNRESOLVED_TIMING" if facts["timing_limits"] else "WIRE_VERIFIED"
        row.update(facts, status=status if ok else "WIRE_FAILURE")
        if trial == "census":
            # A failing application callback check can have a valid wire trace.
            row["pass_contradicted"] = receipt == "PASS" and not ok
    return dict(schema="observe-loss-replay/1", archive_sha256=pin, suite_source=suite,
                library_source=library, suite_dirty=report["suite_dirty"], acquisition=report["acquisition"],
                group_sha256=report["groups"]["OBS"], scheduled=scheduled, rows=rows,
                scope="OBS_11 server taps at microsecond resolution. Receive drops and application "
                      "delivery require live controls. No qualification or scheduled self-pair PCAP.")


def exit_status(report):
    return int(any(r["status"] != "PASS" for r in report["scheduled"])
               or any(r["status"] != "WIRE_VERIFIED" for r in report["rows"]))


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("archive", type=Path)
    for name in ("sha256", "suite", "library", "acquisition"):
        cli.add_argument("--" + name, required=True)
    cli.add_argument("--receipt-version", type=int, choices=(12, 14, 16, 18, 20), default=12)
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
