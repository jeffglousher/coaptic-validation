"""Relay a Q-Block1 PUT and Q-Block2 reply across two real loopback processes."""
import argparse
from collections import Counter
import gzip
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import queue
import subprocess
import time

import psutil

import q1_cancel as driver
import q1_combined as combined
import q1_continue
from q1_cancel import digest, encode, read_record, require, source_digest, wire
from q1_continue import TOKEN, uint

PROFILE = "unprotected-app-q1-pair/1"
LIMIT = 1024**2
BODY = combined.FULL_UPLOAD
REPLY = combined.delivery_body(11267, 1024)


def plan(exe):
    cases = [[source, api, late, drop] for source in ("static", "borrowed")
             for api in ("take", "visit") for late in ("clean", "continue", "report")
             for drop in (False, True)]
    helpers = (driver, combined, q1_continue, wire, driver.q)
    return dict(profile=PROFILE, order=cases + cases[::-1], binary=digest(exe),
                fixture=source_digest(driver.FIXTURE), driver=source_digest(Path(__file__)),
                helpers=[source_digest(Path(m.__file__)) for m in helpers],
                references=["9177/4.3", "9177/4.4", "9177/7.2", "7252/4.4", "9175/3.3"],
                topology="Two instances of one image through an unprotected IPv4 loopback relay",
                limits="Controlled clock, known Q-Block support. No timing, peer diversity or qualification credit.")


class Failure(Exception):
    """An observed service mismatch, distinct from an incomplete observation."""


def expect(condition, reason):
    if not condition:
        raise Failure(reason)


def chunks(label, body):
    return [label+" "+body[i:i+4096].hex() for i in range(0, len(body), 4096)]


def exercise(case, client, server):
    source, api, late, drop = case
    mids = {"client": set(), "server": set()}

    def call(side, tick, packet=None, action="poll", effects=()):
        step = client if side == "client" else server
        frames, observed = step(action, tick, packet)
        expect(observed == list(effects), f"{side} {action} at {tick}")
        for frame in frames:
            mid = frame[2:4]
            expect(mid not in mids[side], f"{side} reused MID")
            mids[side].add(mid)
        return frames

    def quiet(*args, **kwargs):
        expect(not call(*args, **kwargs), "unexpected transmission")

    def single(frames):
        expect(len(frames) == 1, "expected one datagram")
        return frames[0]

    def message(frame, code, options, payload=b""):
        mid = int.from_bytes(frame[2:4], "big")
        expected = wire.coap_message(code, mid, TOKEN, options, payload, non=True)
        expect(frame == expected, f"wrong datagram for code {code}, MID {mid}")

    def upload(tick, numbers, packet=None):
        frames = call("client", tick, packet, "start" if not tick else "poll")
        expect(len(frames) == len(numbers), "upload count")
        for n, frame in zip(numbers, frames):
            options = [(11, b"sink"), (19, uint(16*n + (6 if n == 23 else 14))),
                       (31, b"\x0e"), (60, uint(len(BODY))), (292, b"A")]
            message(frame, 3, options, BODY[1024*n:1024*n+1024])
        return frames

    def deliver(tick, frames, end):
        for frame in frames[:-1]:
            quiet("server", tick, frame)
        response = single(call("server", tick, frames[-1]))
        message(response, 95, [(19, uint(16*end+14))])
        return response

    def replies(frames, numbers):
        expect(len(frames) == len(numbers), "reply count")
        for n, frame in zip(numbers, frames):
            expected = combined.delivery_fragment(REPLY, n, 1024)
            expect(frame == expected[:2] + frame[2:4] + expected[4:], f"reply block {n}")

    def selector(frame, values):
        options = [(11, b"sink")] + [(31, uint(v)) for v in values] + [(292, b"A")]
        message(frame, 3, options)

    # Delay the first Continue. Omit block 21 and deliver the tail out of order.
    first = deliver(1, upload(0, range(10)), 9)
    quiet("client", 1999)
    second = deliver(2001, upload(2000, range(10, 20)), 19)
    end = upload(2002, range(20, 24), second)
    for pos in (3, 0, 2):
        quiet("server", 2003, end[pos])
    quiet("server", 6002, action="count", effects=["COUNT 0"])
    report = single(call("server", 6003))
    message(report, 136, [(12, uint(272))], b"\x15")
    repaired = single(upload(6004, [21], report))
    handler = ["DISPATCH 1 "+source] + chunks("WRITE", BODY)
    head = call("server", 6005, repaired, effects=handler)
    replies(head, range(10))

    # Omit block 1. Relay only original feedback, including its actual MID.
    for frame in head[:1] + head[2:]:
        quiet("client", 6006, frame)
    quiet("client", 6007, {"clean": None, "report": report, "continue": first}[late])
    quiet("client", 10005)
    ask = single(call("client", 10006))
    selector(ask, [0x16])
    quiet("client", 10006, action=api, effects=["PENDING"])
    repair = call("server", 10007, ask)
    replies(repair, [1])
    next_set = single(call("client", 10008, repair[0]))
    selector(next_set, [0xae])
    quiet("client", 10008, action=api, effects=["PENDING"])

    if not drop:
        frames = call("server", 10009, next_set)
        at, path = 10010, "forwarded"
    else:
        # Allow paced resumption or a new client request after the loss.
        quiet("server", 12006)
        frames = call("server", 12007)
        at, path = 12008, "paced"
        if not frames:
            frames = call("server", 13007)
            at = 13008
        if not frames:
            quiet("client", 14007)
            retry = single(call("client", 14008))
            selector(retry, [0xae] if retry[4:] == next_set[4:] else [0xa6, 0xb6])
            frames = call("server", 14009, retry)
            at, path = 14010, "requested"
    replies(frames, [10, 11])
    quiet("client", at, frames[0])
    quiet("client", at, action=api, effects=["PENDING"])
    quiet("client", at, frames[1])
    quiet("client", at, action="short",
          effects=["BUFFER TooSmall { required: 11267, available: 11266 } true"])
    mid = int.from_bytes(head[0][2:4], "big")
    result = ["CODE Code(68)", "CALL "+TOKEN.hex(), "PEER true Some(NonConfirmable)",
              f"MID Some({mid})", "META Some(42) Some(37)", "ETAG 7631", "PAYLOAD 11267 false true"]
    result += chunks("DATA", REPLY) + chunks("BODY", REPLY)
    if api == "take":
        result += chunks("COPY", REPLY)
    quiet("client", at, action=api, effects=result)
    quiet("client", at+4000)
    quiet("server", at+4000)
    quiet("server", at+4000, action="count", effects=["COUNT 1"])
    return dict(status="PASS", recovery=path, delivered=len(REPLY), dispatches=1)


def judge(case, client, server):
    try:
        return exercise(case, client, server)
    except Failure as exc:
        return dict(status="FAIL", reason=str(exc))


def trial(index, case, binary):
    client = dict(role="combined-full", binary=binary, steps=[])
    server = dict(role="pair-"+case[0], binary=binary, steps=[])
    return dict(index=index, case=case, client=client, server=server)


def acquire(row, exe):
    row["start"] = time.monotonic_ns()
    try:
        with driver.worker(exe, row["client"]) as client, driver.worker(exe, row["server"]) as server:
            row["result"] = judge(row["case"], client, server)
    except (IndexError, ValueError, AssertionError, KeyError, OSError, psutil.Error,
            queue.Empty, subprocess.TimeoutExpired) as exc:
        row["result"] = dict(status="INCOMPLETE", error=type(exc).__name__)
    row["end"] = time.monotonic_ns()


def replay(row, index, case, binary, workers, previous):
    require(encode([row["index"], row["case"]]) == encode([index, case]), "trial selection")
    require(type(row["start"]) is int and type(row["end"]) is int and
            previous <= row["start"] < row["end"], "trial interval")
    interrupted = row["result"]["status"] == "INCOMPLETE"
    ports = set()
    for side, role in (("client", "combined-full"), ("server", "pair-"+case[0])):
        obs = row[side]
        require(obs["role"] == role and obs["binary"] == binary, "wrong role or image")
        if "worker" in obs:
            pid = tuple(obs["worker"][:2])
            require(pid not in workers, "repeated process")
            workers.add(pid)
        if not interrupted:
            driver.check_owner(obs["worker"], obs["after"], obs["ports"])
            require(type(obs["exit"]) is int and obs["exit"] == 0, "worker exit")
            ports.update(obs["ports"] + [obs["worker"][2]])
    if interrupted:
        require("error" in row["result"] and not all("exit" in row[k] for k in ("client", "server")),
                "unexplained interruption")
        return "INCOMPLETE"
    require(len(ports) == 6, "overlapping sockets")
    # Both process logs must reconstruct a single causal relay order.
    cursor = row["start"]
    pending = {side: iter(row[side]["steps"]) for side in ("client", "server")}

    def make_step(side):
        def step(action, tick, packet):
            nonlocal cursor
            event = next(pending[side], None)
            require(event is not None, "missing step")
            require(type(event["start"]) is int and type(event["end"]) is int and
                    cursor <= event["start"] <= event["end"] <= row["end"], "relay order")
            cursor = event["end"]
            return driver.parse(row[side], event, action, tick, packet)
        return step

    result = judge(case, make_step("client"), make_step("server"))
    require(all(not list(events) for events in pending.values()), "unmatched step")
    require(encode(row["result"]) == encode(result), "verdict")
    return result["status"]


def capture(folder, exe):
    require(not folder.is_relative_to(driver.ROOT) and not folder.exists(), "new private folder required")
    frozen = plan(exe)
    folder.mkdir()
    finish = dict(plan=driver.save(folder/"plan.json", frozen), hashes=[])
    for i, case in enumerate(frozen["order"]):
        row = trial(i, case, frozen["binary"])
        acquire(row, exe)
        raw = encode(row) + b"\n"
        require(len(raw) <= LIMIT, "trial size")
        data = gzip.compress(raw, mtime=0)
        with (folder/f"trial-{i:03}.json.gz").open("xb") as stream:
            stream.write(data)
        finish["hashes"].append(sha256(data).hexdigest())
        print(i, case, row["result"], flush=True)
        require(sum(f.stat().st_size for f in folder.iterdir()) <= 8*LIMIT, "evidence budget")
    require(frozen == plan(exe), "inputs changed")
    return driver.save(folder/"finish.json", finish)


def read_trial(path, pin):
    require(not path.is_symlink() and path.stat().st_size <= LIMIT, "archive size or path")
    data = path.read_bytes()
    require(sha256(data).hexdigest() == pin, "trial digest")
    with gzip.GzipFile(fileobj=BytesIO(data)) as stream:
        raw = stream.read(LIMIT+1)
    require(len(raw) <= LIMIT, "expanded trial size")
    row = json.loads(raw)
    require(type(row) is dict and encode(row)+b"\n" == raw, "noncanonical trial")
    return row


def verify(folder, exe, seal):
    finish = read_record(folder/"finish.json", seal, "finish")
    recorded = read_record(folder/"plan.json", finish["plan"], "plan")
    require(encode(recorded) == encode(plan(exe)), "changed profile")
    cases = recorded["order"]
    pins = finish["hashes"]
    require(len(set(pins)) == len(pins) == len(cases), "omitted or copied trial")
    names = [f"trial-{i:03}.json.gz" for i in range(len(cases))]
    require({f.name for f in folder.iterdir()} == {*names, "plan.json", "finish.json"}, "file set")
    workers = set()
    results = Counter()
    last = 0
    for i, case in enumerate(cases):
        row = read_trial(folder/names[i], pins[i])
        results[replay(row, i, case, recorded["binary"], workers, last)] += 1
        last = row["end"]
    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("image", type=Path)
    parser.add_argument("--verify", metavar="FINISH_SHA256")
    args = parser.parse_args()
    folder, exe = args.folder.resolve(), args.image.resolve()
    seal = capture(folder, exe) if args.verify is None else args.verify
    print("finish", seal, flush=True)
    results = verify(folder, exe, seal)
    print(results)
    raise SystemExit(3 if results["INCOMPLETE"] else 1 if results["FAIL"] else 0)
