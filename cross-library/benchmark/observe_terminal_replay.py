"""Replay CoAP#4 OBS_07/08 resource changes and recovery from a pinned archive."""
import argparse
import json
from pathlib import Path
import zipfile
import zlib

import plugtest_census as census
from observe_block_replay import LIMIT, ROOT, digest, packets, read_archive, require
from observe_cancel_replay import representation, timeline
from observe_refresh_replay import ReusedHistory, minimum
import wire


CASES = tuple(
    (name, "TD_COAP_OBS_" + n, c, s, trial)
    for n in ("07", "08")
    for name, c, s, trial in (
        (f"obs-{n}-coaptic-scheduled", "coaptic", "coaptic", "census"),
        (f"obs-{n}-coap-rs-scheduled", "coap-rs", "coaptic", "census"),
        (f"obs-{n}-coap-rs-server", "coaptic", "coap-rs", "census"),
        (f"TD_COAP_OBS_{n}-coaptic", "coaptic", "coaptic", "focused"),
        (f"TD_COAP_OBS_{n}-coap-rs", "coap-rs", "coaptic", "focused"),
    )
)
A, B = b"obs-0", b"obs-1"


def publication(data, step, deleted):
    """A distinct UDP client drives resource mutation through the public API."""
    tag, mid = bytes([step]), data[2:4]
    if step == 4 and deleted:
        expected = wire.header(wire.CON, 4, mid, tag) + b"\xb3obs"
        code = 66
    else:
        fmt = b"\x11\x2a" if step == 4 else b"\x10"
        expected = wire.header(wire.CON, 3, mid, tag) + b"\xb3obs" + fmt + b"\xff" + (A if step % 2 else B)
        code = 68
    require(data == expected, "unexpected publisher mutation")
    return wire.header(wire.ACK, code, mid, tag)


def publisher(events, deleted, limits):
    """Keep the changes that violate silence, even when the terminal was absent."""
    pub, server = events[0][1:3]
    client = events[2][1]
    require(len({pub, client, server}) == 3, "publisher endpoint")
    starts = [i for i, e in enumerate(events) if e[1] == pub]
    require(len(starts) == 9 and starts[:4] == [0, 4, 8, 12], "publisher sequence")
    owner, gaps, copies, mids = [], [], [], set()
    for step, (i, end) in enumerate(zip(starts, starts[1:] + [len(events)]), 1):
        q = events[i]
        require(q[2] == server and end - i >= 2 and q[3][2:4] not in mids, "publisher route or MID")
        mids.add(q[3][2:4])
        reply = publication(q[3], step, deleted)
        # The server can send a notification before the publisher's ACK.
        block = events[i + 1:end]
        index = int(block[0][1:3] == (server, client))
        require(index < len(block) and block[index][1:] == (server, pub, reply), "publisher ACK")
        path = block[:index] + block[index + 1:]
        require(all({x[1], x[2]} == {client, server} for x in path), "observer route")
        if step in (1, 2, 3, 8, 9):
            require(len(path) == 2 and (step != 1 or index == 0), "initial or recovery update")
        elif step == 4:
            require(len(path) in (2, 4), "mutation and readback")
            require(path[-2][0] >= block[index][0], "readback before mutation reply")
            terminal = len(path) == 4
        else:
            fresh = 2 if step == 7 else 0
            require(len(path) in (fresh, fresh + 2), "unexpected probe traffic")
            stop = path[-2][0] if fresh else events[end][0]
            gap = stop - block[index][0]
            minimum(gap, 1_000_000, "probe interval", limits)
            gaps.append(gap)
            if len(path) > fresh:
                copies.append((step, len(owner)))
        owner.extend(path)
    return owner, terminal, copies, gaps


def check_histories(raw, seen):
    """Find both phases even if another tap or a publisher transaction is wrong."""
    candidates, frames = set(), []
    try:
        for _, _, data in packets(raw):
            frames.append(data)
            require(len(frames) <= 40, "too many terminal frames")
    finally:
        # Check whole phases in the readable prefix. The two taps of one trial
        # can legitimately agree. Ignore clocks, routes and publisher bytes.
        for i, q in enumerate(frames):
            if q[:2] != b"\x48\x01" or q[12:] != b"\x60\x53obs":
                continue
            if i + 6 <= len(frames):
                candidates.add(tuple(frames[i:i + 6]))
            if i + 10 <= len(frames):
                # Either notification may precede its publisher reply.
                for first in (3, 4):
                    for last in (7, 8):
                        candidates.add(tuple(frames[i + j] for j in (0, 1, first, 5, last, 9)))
        if not candidates.isdisjoint(seen):
            raise ReusedHistory("copied observer phase")
        seen.update(candidates)


def taps(raw, client, server, deleted, limits):
    dual = client == server
    stock = server == "coap-rs"
    if stock:
        n = sum(1 for _ in packets(raw))
        require(n in (32, 34, 36, 38, 40), "incomplete stock trace")
    else:
        n = 32 if dual else 16
    events = timeline(raw, n)
    for segment in (events[:16], events[16:]) if dual else (events,):
        require(all(a[0] <= b[0] for a, b in zip(segment, segment[1:])), "unordered tap")
    if stock:
        return publisher(events, deleted, limits)
    if dual:
        minimum(events[10][0] - events[9][0], 3_000_000, "client post-change interval", limits)
        for a, b in zip(events[:16], events[16:], strict=True):
            require(a[1:] == b[1:], "tap mismatch")
            sent, received = (a, b) if a[1] == events[0][1] else (b, a)
            minimum(received[0] - sent[0], 0, "dual tap ordering", limits)
    return events[-16:], True, [], []


def readback(q, a, deleted):
    require((q.type, q.code, q.options, q.body) == (wire.CON, 1, [(11, b"obs")], b""),
            "plain GET")
    require(a.type == wire.ACK and a.mid == q.mid and a.token == q.token,
            "readback response identity")
    expected = [] if deleted else [(12, b"\x2a")]
    options = a.options[:-1] if a.options and a.options[-1][0] == 14 else a.options
    require(options == expected and (a.code, a.body) == ((132, b"") if deleted else (69, B)),
            "resource change not established")


def replay(raw, td, client, server, *, seen=None):
    require(td in ("TD_COAP_OBS_07", "TD_COAP_OBS_08") and (client, server) in census.PAIRS,
            "unsupported role or case")
    deleted = td.endswith("07")
    limits, issues, registrations, missing = [], [], [], []
    if seen is not None:
        check_histories(raw, seen)
    t, terminal, extra, gaps = taps(raw, client, server, deleted, limits)
    c, s = t[0][1:3]
    require(c != s, "same endpoint")
    recovery = len(t) - 6
    check = 8 if terminal else 6
    require(recovery == check + 2 + 2 * len(extra), "observer position count")
    require(recovery >= 10 or server == "coap-rs", "missing terminal")
    minimum(t[recovery][0] - t[check + 1][0], 3_000_000, "post-change interval", limits)
    messages = [wire.decode(e[3]) for e in t]
    assigned = set()
    outbound = {0, 3, 5, check, recovery, recovery + 3, recovery + 5}
    if terminal:
        outbound.add(7)
    outbound.update(index + 1 for _, index in extra)
    for i, (event, msg) in enumerate(zip(t, messages, strict=True)):
        require(event[1:3] == ((c, s) if i in outbound else (s, c)), "wrong observer endpoint")
        if msg.type in (wire.CON, wire.NON):
            key = event[1], msg.mid
            if key in assigned:
                issues.append(f"reused sender MID at position {i}")
            assigned.add(key)
    tokens = [messages[i].token for i in (0, check, recovery)]
    require(len(set(tokens)) == 3 and all(len(tk) == 8 for tk in tokens), "three distinct GET tokens")
    require((tokens[0] == c[-2:].rjust(8, b"\0")) == (client == "coap-rs"), "ambiguous client identity")

    if client == "coap-rs":
        # ObserveOwner starts at 1 and burns each value, skipping the port.
        fresh = [i.to_bytes(8, "big") for i in (1, 2, 3) if i != int.from_bytes(c[-2:], "big")]
        require(tokens[1:] == fresh[:2], "unexpected stock client token series")

    def con(i, token):
        msg = messages[i]
        require(msg.type == wire.CON and msg.token == token
                and t[i + 1][3] == wire.header(wire.ACK, 0, msg.mid), "notification or ACK")
        return msg

    def body(i, token, expected, previous):
        value, formatted = representation(messages[i], token, expected, previous)
        if not formatted:
            missing.append(i)
        return value

    def phase(start):
        q, a = messages[start:start + 2]
        require((q.type, q.code, q.options, q.body) ==
                (wire.CON, 1, [(6, b""), (11, b"obs")], b""), "Observe GET")
        require(a.type in (wire.ACK, wire.NON) and a.mid == q.mid, "registration reply")
        registrations.append("ACK" if a.type == wire.ACK else "NON")
        previous = body(start + 1, q.token, A, None)
        for i, expected in ((start + 2, B), (start + 4, A)):
            con(i, q.token)
            previous = body(i, q.token, expected, previous)
        return previous

    previous = phase(0)
    if not terminal:
        result = "absent"
        issues.append("no terminal before readback")
    else:
        end = con(6, tokens[0])
        if end.code == 69:
            previous = body(6, tokens[0], B, previous)
            issues.append("content notification instead of terminal")
            result = "2.05"
        else:
            require(not end.body and not end.options and end.code == (132 if deleted else 134),
                    "terminal error code, options or body")
            result = "4.04" if deleted else "4.06"
    readback(messages[check], messages[check + 1], deleted)
    for step, i in extra:
        con(i, tokens[0])
        previous = body(i, tokens[0], A if step % 2 else B, previous)
        issues.append(f"old observer notified on PUT {step}")
    phase(recovery)
    if "NON" in registrations:
        issues.append("non-confirmable registration reply")
    if missing:
        issues.append("missing Content-Format")
    return dict(status="WIRE_FAILURE" if issues else "UNRESOLVED_TIMING" if limits else "WIRE_VERIFIED",
                terminal=result, readback="4.04" if deleted else "2.05 format 42",
                registrations=registrations, missing_format=missing, observer_packets=len(t),
                publisher_intervals_us=gaps, continued_on=[step for step, _ in extra],
                issues=issues, timing_limits=limits)


def audit(raw, pin, suite, library, acquisition, *, receipt_version=16):
    require(type(receipt_version) is int and receipt_version in (16, 18, 20), "unsupported OBS_07/08 receipt version")
    require(acquisition is not None, "expected hosted run and attempt")
    report = census.audit(raw, pin, suite, library, acquisition=acquisition,
                          **census.HOSTED[str(receipt_version)])
    require("OBS" in report["bound_groups"], "missing Observe receipt")
    grades = {(r["id"], r["client"], r["server"]): r["status"] for r in report["rows"]}
    prefixes = tuple(ROOT + base + n + "-" for n in ("07", "08") for base in ("obs-", "TD_COAP_OBS_"))
    _, files = read_archive(raw, pin, suite, library, prefixes)
    require(files.keys() <= {ROOT + name + ".pcap" for name, *_ in CASES}, "unknown capture")
    rows, seen = [], set()
    for name, td, client, server, trial in CASES:
        data = files.get(ROOT + name + ".pcap")
        status = grades[td, client, server] if trial == "census" else None
        row = dict(case=name, id=td, client=client, server=server, trial=trial, receipt=status,
                   capture_sha256=digest(data) if data is not None else None)
        rows.append(row)
        if data is None:
            row.update(status="MISSING_CAPTURE")
            continue
        try:
            row.update(replay(data, td, client, server, seen=seen))
        except ReusedHistory:
            raise
        except (ValueError, wire.Mismatch) as exc:
            row.update(status="TRACE_MISMATCH", reason=str(exc))
        row["pass_contradicted"] = status == "PASS" and row["status"] == "WIRE_FAILURE"
    return dict(schema="observe-terminal-replay/1", archive_sha256=pin, suite_source=suite,
                library_source=library, suite_dirty=report["suite_dirty"], acquisition=report["acquisition"],
                group_sha256=report["groups"]["OBS"], rows=rows,
                scope="Unprotected loopback. Packets show resource readback and wire behavior. "
                      "They cannot prove callbacks, local probe execution or internal removal. "
                      "Focused checks never replace scheduled trials.")


def exit_status(report):
    return int(any(row["status"] != "WIRE_VERIFIED" or
                   (row["trial"] == "census" and row["receipt"] != "PASS") for row in report["rows"]))


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("archive", type=Path)
    for name in ("sha256", "suite", "library", "acquisition"):
        cli.add_argument("--" + name, required=True)
    cli.add_argument("--receipt-version", type=int, choices=(16, 18, 20), default=16)
    args = cli.parse_args()
    try:
        with args.archive.open("rb") as stream:
            result = audit(stream.read(LIMIT + 1), args.sha256, args.suite, args.library, args.acquisition,
                           receipt_version=args.receipt_version)
    except (EOFError, KeyError, OSError, RuntimeError, ValueError, TypeError, zipfile.BadZipFile, zlib.error):
        cli.exit(2, "Check archive, acquisition, source and independent terminal histories.\n")
    print(json.dumps(result, sort_keys=True, indent=2))
    return exit_status(result)


if __name__ == "__main__":
    raise SystemExit(main())
