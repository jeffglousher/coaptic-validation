"""Check the scheduled and focused CoAP#4 OBS_04 refresh captures."""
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
    ("obs-04-coaptic-scheduled", "coaptic", "coaptic", "census"),
    ("obs-04-coap-rs-scheduled", "coap-rs", "coaptic", "census"),
    ("obs-04-coap-rs-server", "coaptic", "coap-rs", "census"),
    ("obs-04-coaptic", "coaptic", "coaptic", "focused"),
    ("obs-04-coap-rs", "coap-rs", "coaptic", "focused"),
)
EXCHANGE_US = 247_000_000
QUIET_US = 160_000_000


class ReusedHistory(ValueError):
    """An independent trial repeated a complete observer phase."""


def minimum(elapsed, threshold, label, limits):
    require(elapsed >= threshold, label)
    if elapsed == threshold:
        limits.append(label)


def remember(seen, phase):
    history = tuple(e[3] for e in phase)
    if history in seen:
        raise ReusedHistory("copied observer phase")
    seen.add(history)


def taps(raw, client, server, seen, limits):
    stock, dual = server == "coap-rs", client == server
    events = timeline(raw, 24 if stock or dual else 12)
    # Record both independently recognizable phases even if a publisher
    # transaction or the other tap later invalidates the capture. The GET
    # follows the seed PUT and its reply at the start of each stock phase.
    if seen is not None:
        width = 12 if stock else 6
        for start in (0, width):
            half = events[start:start + width]
            if stock:
                # Do not trust any publisher address or bytes here. Each
                # PUT reply may precede or follow its triggered change.
                # Two identical alternatives in one malformed trace cannot
                # establish reuse across independent histories.
                candidates = set()
                for first in (5, 6):
                    for last in (9, 10):
                        history = tuple(half[i][3] for i in (2, 3, first, 7, last, 11))
                        candidates.add(history)
                if not candidates.isdisjoint(seen):
                    raise ReusedHistory("copied observer phase")
                seen.update(candidates)
                continue
            remember(seen, half)
            if dual:
                # An altered client copy cannot hide the server's original.
                other = events[12 + start:18 + start]
                if [e[3] for e in other] != [e[3] for e in half]:
                    remember(seen, other)
    if stock:
        owner = check_puts(events, (0, 4, 8, 12, 16, 20), (2, 3, 5, 6), (2, 4, 6), 12)
    else:
        owner = events[-12:]
    for tap in (events[:12], owner) if dual else (events,):
        require(all(x[0] <= y[0] for x, y in zip(tap, tap[1:])), "unordered tap")
    if dual:
        for x, y in zip(events[:12], owner, strict=True):
            require(x[1:] == y[1:], "mismatched taps")
            sent, received = (x, y) if x[1] == owner[0][1] else (y, x)
            minimum(received[0] - sent[0], 0, "unproven dual tap ordering", limits)
    return owner, events


def replay(raw, client, server, *, seen=None):
    """The authoritative clock for server MID reuse is the server send tap."""
    require((client, server) in census.PAIRS, "unknown direction")
    limits = []
    t, events = taps(raw, client, server, seen, limits)
    c, s = t[0][1:3]
    require(c != s, "same endpoint")
    for i, event in enumerate(t):
        route = (c, s) if i in (0, 3, 5, 6, 9, 11) else (s, c)
        require(event[1:3] == route, "observer route")
    m = [wire.decode(e[3]) for e in t]
    for i in (0, 6):
        q = m[i]
        require((q.type, q.code, q.options, q.body) ==
                (wire.CON, 1, [(6, b""), (11, b"obs")], b""), "CON Observe GET")
    # In the pinned adapters only the stock client's token encodes its port.
    token = m[0].token
    require(len(token) == 8 and (token == c[-2:].rjust(8, b"\0")) == (client == "coap-rs"),
            "ambiguous client identity")
    require(token == m[6].token and m[0].mid != m[6].mid, "refresh identity")

    stock = server == "coap-rs"
    registrations, missing, sequences = [], [], []
    for start in (0, 6):
        previous = None
        values = []
        for offset in (1, 2, 4):
            i = start + offset
            body = b"obs-1" if (offset == 2) != (start == 6 and stock) else b"obs-0"
            previous, formatted = representation(m[i], token, body, previous)
            if not formatted:
                missing.append(i)
            values.append(previous)
            if offset == 1:
                require(m[i].type in (wire.ACK, wire.NON) and m[i].mid == m[start].mid,
                        "registration reply")
                registrations.append("ACK" if m[i].type == wire.ACK else "NON")
            else:
                require(m[i].type == wire.CON and t[i + 1][3] == wire.header(wire.ACK, 0, m[i].mid),
                        "notification ACK")
        sequences.append(values)
    require(sequences[0][-1] == 2 and sequences[1][0] == 0, "missing reset")
    max_age = int.from_bytes(dict(m[4].options).get(14, b"\x3c"), "big")
    wait = max(QUIET_US, (max_age + 100) * 1_000_000)
    elapsed = t[6][0] - t[4][0]
    minimum(elapsed, wait, "refresh interval", limits)
    if client == server:
        minimum(events[6][0] - events[4][0], wait, "client refresh interval", limits)
    restart = None
    if stock:
        restart = events[14][0] - events[13][0]
        minimum(restart, QUIET_US, "restart PUT to refresh", limits)

    # GETs and piggybacked replies do not consume server-allocated MIDs.
    # Include a server-originated NON even if it echoed the request MID.
    prior, repeated = {}, []
    for i in (1, 2, 4, 7, 8, 10):
        if m[i].type == wire.ACK:
            continue
        mid = m[i].mid
        if mid in prior:
            j = prior[mid]
            gap = t[i][0] - t[j][0]
            if gap == EXCHANGE_US:
                limits.append("exchange lifetime")
            repeated.append(dict(first=j, second=i, elapsed_us=gap, early=gap < EXCHANGE_US))
        prior[mid] = i
    same_phase = [start for start in (0, 6) if m[start + 2].mid == m[start + 4].mid]
    failed = same_phase or missing or "NON" in registrations or any(pair["early"] for pair in repeated)
    return dict(status="WIRE_FAILURE" if failed else "UNRESOLVED_TIMING" if limits else "WIRE_VERIFIED",
                packets=len(events), publisher_puts=6 if stock else 0, acknowledged_changes=4,
                registrations=registrations, missing_format=missing, sequences=sequences,
                last_change_to_refresh_us=elapsed, restart_put_to_refresh_us=restart,
                repeated_server_mids=repeated, repeated_within_phase=same_phase, timing_limits=limits)


def audit(raw, pin, suite, library, acquisition, *, receipt_version=14):
    require(type(receipt_version) is int and receipt_version in (14, 16, 18, 20), "unsupported OBS_04 receipt version")
    require(acquisition is not None, "hosted receipt required")
    report = census.audit(raw, pin, suite, library, acquisition=acquisition,
                          **census.HOSTED[str(receipt_version)])
    require("OBS" in report["bound_groups"], "missing OBS receipt")
    grades = {(r["client"], r["server"]): r["status"] for r in report["rows"]
              if r["id"] == "TD_COAP_OBS_04"}
    _, files = read_archive(raw, pin, suite, library, (ROOT + "obs-04-", ROOT + "TD_COAP_OBS_04-"))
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
            row.update(replay(data, client, server, seen=seen))
        except ReusedHistory:
            raise
        except (ValueError, wire.Mismatch) as exc:
            row.update(status="TRACE_MISMATCH", reason=str(exc))
        if receipt is not None:
            row["pass_contradicted"] = receipt == "PASS" and row["status"] == "WIRE_FAILURE"
    return dict(schema="observe-refresh-replay/1", archive_sha256=pin, suite_source=suite,
                library_source=library, suite_dirty=report["suite_dirty"], acquisition=report["acquisition"],
                group_sha256=report["groups"]["OBS"], rows=rows,
                scope="OBS_04 unprotected loopback. PCAP cannot prove application delivery, an automatic "
                      "refresh decision or a physical restart. Focused controls carry no scheduled credit.")


def exit_status(report):
    return int(any(row["status"] != "WIRE_VERIFIED"
                   or row["trial"] == "census" and row["receipt"] != "PASS" for row in report["rows"]))


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("archive", type=Path)
    for name in ("sha256", "suite", "library", "acquisition"):
        cli.add_argument("--" + name, required=True)
    cli.add_argument("--receipt-version", type=int, choices=(14, 16, 18, 20), default=14)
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
