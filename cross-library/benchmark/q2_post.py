"""Check single-dispatch tagged POST recovery on an unprotected loopback server."""
import argparse
import itertools
import json
from pathlib import Path
import queue
import subprocess
import sys

import psutil

import q1_cancel as harness
from q1_cancel import require, wire
import q1_reply as reply
import q2_fetch as fetch
from q2_fetch import Step

FIXTURE = fetch.FIXTURE.with_name("q2-post.rs")
PROFILE = "unprotected-app-tagged-post-recovery/1"
BODY = b"0123456789abcdefABCDEFGHIJKLMNOPxyz"
ROUTES = {"plain": ([], [b"write"]), "combined": ([b"n=1", b"x=2"], [b"A", b"B"])}
SENT = {"poll": 3, "async": 3, "refuse0": 0, "refuse1": 1, "refuse2": 2, "drop": 0}


def roster():
    variants = ("static", "borrowed")
    rows = list(itertools.product(variants, ("immediate",), ROUTES, SENT, ("first", "tail", "quiet")))
    rows += list(itertools.product(variants, ("deferred",), ROUTES, ("poll",), ("quiet",)))
    rows += list(itertools.product(variants, ("deferred",), ROUTES,
                                   ("poll", "cut1", "cut2"), ("fresh-first", "original-first")))
    return [[*row, rep] for rep, order in enumerate((rows, rows[::-1])) for row in order]


def post(route, mid, token, blocks=None):
    query, tags = ROUTES[route]
    opts = [(11, b"upload")] + [(15, item) for item in query]
    if blocks is None:
        opts.append((31, b"\x08"))
    else:
        opts.extend((31, bytes([16*n]) if n else b"") for n in blocks)
    opts.extend((292, tag) for tag in tags)
    return wire.coap_message(2, mid, token, opts, b"change" if blocks is None else b"", non=True)


def schedule(backing, mode, route, action, selector, rep):
    start = 1 + 319*rep
    first = post(route, 32+8*rep, b"orig")
    if mode == "immediate":
        sent = SENT[action]
        yield Step(start, None, first, tuple(range(sent)), action=action,
                   interrupted=sent if sent < 3 else None)
        at = start + (1 if selector == "first" else 4005)
        if selector == "quiet":
            yield Step(at, None)
        else:
            blocks = (0,) if selector == "first" else tuple(range(sent % 3, 3))
            yield Step(at, None, post(route, 33+8*rep, b"next", blocks), blocks, b"next")
        mid = 35 + 8*rep
        expiry = at + 247001
    else:
        yield Step(start, None, first, occupied=False)
        cut = {"poll": 0, "cut1": 1, "cut2": 2}[action]
        if cut:
            yield Step(start+1, None, blocks=tuple(range(cut)), action=action, interrupted=cut)
        if selector != "quiet":
            tokens = (b"orig", b"next")
            for i, token in enumerate(tokens if selector == "original-first" else reversed(tokens)):
                probe = post(route, 60+rep*8+i, token, (0,))
                yield Step(start+2+i, None, probe, (0,) if cut else (), token,
                           error=0 if cut else 163, occupied=bool(cut))
        at = start+4
        yield Step(at, None, action="complete", blocks=(0, 1, 2))
        mid = 85+rep
        expiry = start+247010
    counter = wire.coap_message(1, mid, b"ct", [(11, b"count")])
    yield Step(at+1, None, counter, token=b"ct", channel=1)
    yield Step(at+2, None)
    yield Step(expiry, None, occupied=False)


def frame(raw):
    packet = bytes.fromhex(raw)
    require(packet.hex() == raw and 4 <= len(packet) <= 1152, "noncanonical datagram")
    return packet


def interruption(want, events, port, sent):
    """A controlled fault needs a packet witness and the matching operation result."""
    require(len(sent) == want.interrupted and events[:len(sent)] == sent, "wrong cut")
    rest = events[len(sent):]
    require(rest, "missing attempted send")
    kind, dest, raw = rest[0].split()
    require(rest[0] == f"{kind} {port} {raw}", "wrong attempted recipient")
    if want.action == "drop":
        require(kind == "PENDING" and rest[1:] == ["POLL_PENDING", "SEND_DROPPED", "CANCELLED"],
                "missing send cancellation")
    else:
        require(kind == "REFUSED" and rest[1:] == ["IO_ERROR"], "missing I/O failure")
    return frame(raw)


def busy(packets, token, seen):
    if len(packets) != 1:
        return False
    packet = packets[0]
    if packet[:2] != b"\x54\xa3" or packet[4:8] != token or packet[2:4] in seen:
        return False
    seen.add(packet[2:4])
    try:
        opts, data = harness.q.envelope(packet)
        return not data and 31 not in opts
    except (ValueError, AssertionError, IndexError, KeyError):
        return False


def score(spec, row):
    require(harness.encode(row["spec"]) == harness.encode(spec), "trial identity")
    require(row["mode"] == spec[:2], "wrong fixture mode")
    ports = row["ports"]
    harness.check_owner(row["owner"], row["after"], ports)
    errors, seen = [], set()
    calls = 0
    has_handle = False
    for pos, (want, event) in enumerate(zip(schedule(*spec), row["steps"], strict=True)):
        issues = set()
        command = [want.action, want.at, want.channel, want.request.hex()]
        require(harness.encode(event["cmd"]) == harness.encode(command), "changed stimulus")
        port = ports[want.channel]
        rx = [f"RX {port} {command[-1]}"] if want.request else []
        lines = event["lines"]
        require(type(lines) is list and 1 <= len(lines) < fetch.STEP_LINES, "unrecordable step")
        require(lines[:len(rx)] == rx and [s for s in lines if s.startswith("RX ")] == rx,
                "request delivery")
        require(type(event["out"]) is list, "unrecordable delivery")
        tx = [f"TX {dest} {raw}" for dest, raw in event["out"]]
        require([s for s in lines if s.startswith("TX ")] == tx, "unequal wire witnesses")
        events = lines[len(rx):-1]
        writes = []
        while events and events[0].startswith("WRITE "):
            calls += 1
            write = events.pop(0)
            prefix = f"WRITE {calls} "
            body = write[len(prefix):]
            require(write.startswith(prefix) and bytes.fromhex(body).hex() == body, "handler record")
            writes.append(body)
            if spec[1] == "deferred":
                require(events and events[0] in ("HANDLE 0", "HANDLE 1"), "missing handle receipt")
                granted = events.pop(0) == "HANDLE 1"
                if calls == 1:
                    has_handle = granted
                if not granted:
                    issues.add("deferred handle")
        if writes != ([b"change".hex()] if pos == 0 else []):
            issues.add("handler")
        if lines[-1] != f"STATE {calls} 0 {int(want.occupied)}":
            require(lines[-1].startswith("STATE "), "missing state")
            issues.add("state")
        attempted = None
        if want.action in ("cut1", "cut2", "complete") and not has_handle:
            # A missing capability is a service failure even though it prevents the cut.
            require(events == ["NO_HANDLE"] and not tx, "missing handle receipt")
            issues.add("no original handle")
        elif want.interrupted is not None:
            attempted = interruption(want, events, port, tx)
        else:
            require(events[:-1] == tx and events and events[-1] in
                    ("ASYNC_OK", "POLL_OK", "OTHER_ERROR", "ASYNC_ERROR"), "operation receipt")
            if events[-1] != ("ASYNC_OK" if want.action == "async" else "POLL_OK"):
                issues.add("operation")
        packets = []
        for dest, raw in event["out"]:
            require(type(dest) is int and dest in ports, "unknown socket")
            if dest != port:
                issues.add("wrong peer")
            packets.append(frame(raw))
        if want.channel:
            expected = b"\x62\x45" + want.request[2:6] + b"\xff\x00\x00\x00\x01"
            if packets != [expected]:
                issues.add("counter")
        elif want.error:
            if not busy(packets, want.token, seen):
                issues.add("pending refusal")
        else:
            def check(seq, numbers, used):
                return reply.check_train(seq, numbers, (want.token,), used, repair=pos > 0,
                                         representation=(BODY, b"v1", 37),
                                         age_allowance=4 if spec[4] == "tail" else 0)[0]
            why = check(packets, want.blocks, seen)
            if why:
                issues.add(why)
            if attempted is not None:
                # A datagram that never left the transport does not consume a wire MID.
                why = check([attempted], (want.interrupted,), set())
                if why:
                    issues.add("attempt " + why)
        if issues:
            errors.append([want.at, sorted(issues)])
    return errors


def acquire(image, digest, spec):
    return fetch.acquire_steps(image, digest, spec, spec[:2], schedule(*spec), expected_mode=spec[:2])


def plan(image, receipt, profile=PROFILE):
    require(profile == PROFILE, "unexpected profile")
    helpers = [Path(m.__file__) for m in (harness, harness.q, wire, reply, fetch)]
    return dict(profile=profile, image=harness.digest(image), build=harness.digest(receipt),
                sources={p.name: harness.source_digest(p) for p in [Path(__file__), FIXTURE, *helpers]},
                roster=roster())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("capture", "verify"))
    parser.add_argument("directory", type=Path)
    parser.add_argument("--image", required=True, type=Path)
    parser.add_argument("--receipt", required=True, type=Path)
    parser.add_argument("--seal")
    args = parser.parse_args()
    image = args.image.resolve(strict=True)
    driver = sys.modules[__name__]
    if args.action == "capture":
        if args.seal is not None:
            parser.error("use --seal only for verify")
        print(fetch.capture(args.directory, image, args.receipt, PROFILE, driver=driver))
        return 0
    if not args.seal:
        parser.error("verify requires an independently retained --seal")
    record = fetch.verify(args.directory, image, args.receipt, args.seal, PROFILE, driver=driver)
    print(json.dumps(record, indent=2))
    return int(any(row["errors"] for row in record["results"]))


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ValueError, OSError, subprocess.SubprocessError, queue.Empty, KeyError, TypeError,
            IndexError, psutil.Error) as exc:
        print(f"incomplete POST evidence ({type(exc).__name__}): {exc}", file=sys.stderr)
        raise SystemExit(2) from exc
