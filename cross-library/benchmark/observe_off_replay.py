"""Replay the unprotected CoAP#4 OBS_05 server taps from a pinned archive."""
import argparse
from itertools import combinations, product
import json
from pathlib import Path
import zipfile
import zlib

import plugtest_census as census
from observe_block_replay import LIMIT, ROOT, digest, packets, read_archive, require
from observe_cancel_replay import representation, timeline
from observe_refresh_replay import ReusedHistory, minimum
import wire


TD = "TD_COAP_OBS_05"
CASES = (
    ("obs-05-coaptic-scheduled", "coaptic", "coaptic", "census"),
    ("obs-05-coap-rs-scheduled", "coap-rs", "coaptic", "census"),
    ("obs-05-coap-rs-server", "coaptic", "coap-rs", "census"),
    ("obs-05-coaptic", "coaptic", "coaptic", "focused"),
    ("obs-05-coap-rs", "coap-rs", "coaptic", "focused"),
)
A, B = b"obs-0", b"obs-1"
SECOND = 1_000_000


def histories(frames):
    """Match payload histories independently of timestamps, routes and PUT framing."""
    # A damaged PUT or its reply can masquerade as an observer message and
    # interrupt a token-based search. Also enumerate the bounded tap slots,
    # independently of the publisher bytes. Recovery may have one old-client
    # send in each PUT block in addition to the publisher reply.
    if len(frames) >= 27:
        for slots in product(*[(i, i + 1) for i in range(13, 26, 3)]):
            yield tuple(frames[i] for i in slots)
    for i, data in enumerate(frames):
        if data[:2] != b"\x48\x01" or data[12:] != b"\x60\x53obs":
            continue
        for first, second in product((4, 5), repeat=2):
            if i + 2 + first + second > len(frames):
                continue
            j = i + 2 + first
            # A late send can follow even the fresh client's ACK.
            first_pair = combinations(range(i + 3, j), 2)
            last_pair = combinations(range(j + 1, j + second), 2)
            for (a, b), (c, d) in product(first_pair, last_pair):
                yield (data, frames[i + 1], frames[a], frames[b], frames[c], frames[d])
        token = data[4:12]
        replies = [p for p in frames[i + 1:] if p[1:2] == b"\x45" and p[4:12] == token]
        if len(replies) >= 3:
            phase = [data, replies[0]]
            for note in replies[1:3]:
                ack = wire.header(wire.ACK, 0, note[2:4])
                if ack not in frames[i + 1:]:
                    break
                phase.extend((note, ack))
            if len(phase) == 6:
                yield tuple(phase)
    # The five unanswered CONs must be independent even when both GETs differ.
    # Also inspect a readable prefix that lacks a usable registration.
    for token in {p[4:12] for p in frames if p[:2] == b"\x48\x45"}:
        changes = [p for p in frames if p[:2] == b"\x48\x45" and p[4:12] == token]
        for i in range(len(changes) - 4):
            yield tuple(changes[i:i + 5])


def inventory(raw, seen):
    frames = []
    try:
        for _, _, data in packets(raw):
            frames.append(data)
            require(len(frames) <= 48, "excess traffic")
    finally:
        if seen is not None:
            found = set(histories(frames))
            if not found.isdisjoint(seen):
                raise ReusedHistory("copied observer history")
            seen.update(found)
    events = timeline(raw, len(frames))
    require(all(a[0] <= b[0] for a, b in zip(events, events[1:])), "unordered capture")
    return events


def publisher(events, limits, issues):
    """Separate the actual PUT exchanges from the old and fresh observer routes."""
    require(43 <= len(events) <= 48, "incomplete stock tap")
    pub, server = events[0][1:3]
    old = events[2][1]
    starts = [i for i, e in enumerate(events) if e[1] == pub]
    require(len(starts) == 13 and starts[:9] == [0, 4, 8, 12, 15, 18, 21, 24, 27],
            "publisher series")
    fresh = events[starts[11] - 2][1]
    require(len({pub, server, old, fresh}) == 4, "publisher or observer identity")
    mids, owner, late, gaps = set(), [], [], []
    for step, (i, end) in enumerate(zip(starts, starts[1:] + [len(events)]), 1):
        t, _, dst, data = events[i]
        mid, tag = data[2:4], bytes([step])
        put = wire.header(wire.CON, 3, mid, tag) + b"\xb3obs\x10\xff" + (A if step % 2 else B)
        require(dst == server and data == put and mid not in mids, "publisher PUT")
        mids.add(mid)
        ack = (server, pub, wire.header(wire.ACK, 68, mid, tag))
        block = events[i + 1:end]
        replies = [j for j, e in enumerate(block) if e[1:] == ack]
        require(len(replies) == 1, "publisher ACK")
        j, = replies
        answered = block[j][0]
        path = block[:j] + block[j + 1:]
        if step in (1, 2, 3):
            require(len(path) == 2 and j <= int(step > 1), "setup order")
        elif step <= 8:
            require(len(path) == 1, "unanswered notification")
            if step > 4:
                minimum(SECOND - (answered - owner[-1][0]), 0, "late publisher", limits)
                if j != 0:
                    issues.append(f"notification before PUT {step} reply")
        else:
            if step == 9:
                minimum(t - owner[6][0], 96 * SECOND, "short suspension", limits)
                check_wait(t - owner[10][0], owner, 0, "premature probes", limits)
            extra = [e for e in path if e[1:3] == (server, old)]
            require(len(extra) <= 1, "extra traffic to suspended observer")
            if extra:
                late.append((step, extra[0]))
                path.remove(extra[0])
            require(len(path) == (2 if step >= 11 else 0), "recovery traffic")
            if step <= 11:
                gap = (path[0][0] if step == 11 else events[end][0]) - answered
                minimum(gap, SECOND, "short probe", limits)
                gaps.append(gap)
            else:
                require(block.index(path[1]) > j, "publisher reply after observer ACK")
        owner.extend(path)
    require(owner[0][2] == server, "publisher targets another server")
    return owner, late, gaps


def check_wait(wait, owner, probes, label, limits):
    # PCAP truncates each timestamp to microseconds. A measured difference
    # has less than one microsecond of error, amplified by the backoff.
    scaled = 16 * (owner[7][0] - owner[6][0]) - 500_000
    threshold = max(31_995_000, scaled) + probes
    require(wait >= max(31_995_000, scaled - 16) + probes, label)
    if wait <= threshold + 16:
        limits.append(label)


def replay(raw, client, server, *, seen=None):
    require((client, server) in census.PAIRS, "unsupported roles")
    events = inventory(raw, seen)
    limits, issues, missing, registrations = [], [], [], []
    if server == "coap-rs":
        owner, late, gaps = publisher(events, limits, issues)
    else:
        owner, late, gaps = events, [], []
    require(len(owner) == 17, "expected seventeen observer datagrams")
    old, target = owner[0][1:3]
    fresh = owner[11][1]
    require(len({old, target, fresh}) == 3, "observer endpoint reused")
    messages = [wire.decode(e[3]) for e in owner]
    require(messages[0].token != messages[11].token, "observer token reused")
    mids = set()

    def content(msg, token, body, previous, index):
        seq, formatted = representation(msg, token, body, previous)
        if not formatted:
            missing.append(index)
        if msg.type == wire.CON:
            key = token, msg.mid  # Each phase uses a distinct client and token.
            require(key not in mids, "repeated notification MID")
            mids.add(key)
        return seq

    def phase(start, endpoint):
        q, a = messages[start:start + 2]
        for offset in range(6):
            route = (endpoint, target) if offset in (0, 3, 5) else (target, endpoint)
            require(owner[start + offset][1:3] == route, "observer route")
        require((q.type, q.code, q.options, q.body) ==
                (wire.CON, 1, [(6, b""), (11, b"obs")], b"") and len(q.token) == 8, "Observe GET")
        require((q.token == endpoint[-2:].rjust(8, b"\0")) == (client == "coap-rs"),
                "client token signature")
        require(a.type in (wire.ACK, wire.NON) and a.mid == q.mid, "registration reply")
        registrations.append("ACK" if a.type == wire.ACK else "NON")
        previous = content(a, q.token, A, None, start + 1)
        for i, body in ((start + 2, B), (start + 4, A)):
            msg = messages[i]
            require(msg.type == wire.CON and owner[i + 1][3] == wire.header(wire.ACK, 0, msg.mid),
                    "notification or ACK")
            previous = content(msg, q.token, body, previous, i)
        return previous

    previous = phase(0, old)
    intervals = []
    for i in range(6, 11):
        msg = messages[i]
        require(owner[i][1:3] == (target, old) and msg.type == wire.CON, "suspended route")
        seq = content(msg, messages[0].token, B if i % 2 == 0 else A, previous, i)
        require(seq == (previous + 1) % (1 << 24), "updated Observe value")
        previous = seq
        if i > 6:
            elapsed = owner[i][0] - owner[i - 1][0]
            intervals.append(elapsed)
            factor = 1 << (i - 7)
            edge = min(elapsed - (2 * factor * SECOND - 5_000),
                       (3 * factor + 1) * SECOND - elapsed)
            slack = 25_000 * factor + 100_000 - abs(elapsed - factor * intervals[0])
            if edge < 0 or slack <= -(factor + 1):
                issues.append(f"backoff interval {i - 6} outside profile")
            elif edge == 0 or slack <= factor:
                limits.append(f"backoff boundary {i - 6}")
    wait = owner[11][0] - owner[10][0]
    check_wait(wait, owner, 3 * SECOND, "premature recovery", limits)
    for step, e in late:
        msg = wire.decode(e[3])
        require(msg.type == wire.CON, "unexpected late type")
        previous = content(msg, messages[0].token, A if step % 2 else B, previous, f"PUT {step}")
    phase(11, fresh)
    if late:
        issues.append("continued notifications to suspended observer")
    if "NON" in registrations:
        issues.append("non-confirmable registration reply")
    if missing:
        issues.append("missing Content-Format")
    return dict(status="WIRE_FAILURE" if issues else "UNRESOLVED_TIMING" if limits else "WIRE_VERIFIED",
                packets=len(events), registrations=registrations, missing_format=missing,
                suspended_intervals_us=intervals, recovery_wait_us=wait, probe_intervals_us=gaps,
                continued_on=[step for step, _ in late], issues=issues, timing_limits=limits)


def audit(raw, pin, suite, library, acquisition, *, receipt_version=18):
    require(acquisition is not None, "expected hosted run and attempt")
    require(type(receipt_version) is int and receipt_version in (18, 20), "unsupported OBS_05 receipt version")
    report = census.audit(raw, pin, suite, library, acquisition=acquisition,
                          **census.HOSTED[str(receipt_version)])
    require("OBS" in report["bound_groups"], "missing Observe receipt")
    grades = {(r["client"], r["server"]): r["status"] for r in report["rows"] if r["id"] == TD}
    _, files = read_archive(raw, pin, suite, library, (ROOT + "obs-05-", ROOT + TD + "-"))
    require(files.keys() <= {ROOT + name + ".pcap" for name, *_ in CASES}, "unknown capture")
    rows, seen = [], set()
    for name, client, server, trial in CASES:
        data = files.get(ROOT + name + ".pcap")
        status = grades[client, server] if trial == "census" else None
        row = dict(case=name, id=TD, client=client, server=server, trial=trial, receipt=status,
                   capture_sha256=digest(data) if data is not None else None)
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
        row["pass_contradicted"] = status == "PASS" and row["status"] == "WIRE_FAILURE"
    return dict(schema="observe-off-replay/1", archive_sha256=pin, suite_source=suite,
                library_source=library, suite_dirty=report["suite_dirty"], acquisition=report["acquisition"],
                group_sha256=report["groups"]["OBS"], rows=rows,
                scope="Unprotected loopback server taps. Wire timing cannot establish internal timers, "
                      "owner removal, local changes, callbacks or probe execution. "
                      "Focused checks never replace scheduled trials.")


def exit_status(report):
    return int(any(row["status"] != "WIRE_VERIFIED" or
                   (row["trial"] == "census" and row["receipt"] != "PASS") for row in report["rows"]))


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("archive", type=Path)
    for name in ("sha256", "suite", "library", "acquisition"):
        cli.add_argument("--" + name, required=True)
    cli.add_argument("--receipt-version", type=int, choices=(18, 20), default=18)
    args = cli.parse_args()
    try:
        with args.archive.open("rb") as stream:
            result = audit(stream.read(LIMIT + 1), args.sha256, args.suite, args.library, args.acquisition,
                           receipt_version=args.receipt_version)
    except (EOFError, KeyError, OSError, RuntimeError, ValueError, TypeError, zipfile.BadZipFile, zlib.error):
        cli.exit(2, "Check archive, acquisition, source and independent client-off histories.\n")
    print(json.dumps(result, sort_keys=True, indent=2))
    return exit_status(result)


if __name__ == "__main__":
    raise SystemExit(main())
