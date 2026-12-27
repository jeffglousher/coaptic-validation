"""Replay process Observe receipts or repeat the fixed POST counter procedure."""
import argparse
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools/interop"))
from observe_counter import capture, load_record, newer, replay, require
from run import Server

STACKS = {"coaptic": "coaptic UDP", "libcoap": "libcoap 4.3.5b"}


def verify(run, hashes):
    rows = run["rows"]
    require(set(rows) == set(STACKS), "server set")
    timings = set()
    intervals = []
    for name, row in rows.items():
        ready = row["ready"]
        require(ready["schema"] == "coaptic-peer/2" and ready["event"] == "ready"
                and ready["peer"] == name and ready["stack"] == STACKS[name]
                and ready["transport"] == "udp" and type(ready["port"]) is int
                and 0 < ready["port"] <= 65535, "wrong server")
        require(name != "libcoap" or ready["libcoap_patch_sha256"] == "none", "patched peer")
        require(row["sha256"] == hashes[name], "wrong binary")
        require(all(e["port"] != ready["port"] for e in row["trace"]), "server port reused")
        trace = row["trace"]
        result = replay(trace)
        require(row["status"] == "PASS" and
                json.dumps(row["result"], sort_keys=True) == json.dumps(result, sort_keys=True),
                "grade mismatch")
        # The fixed schedule can produce identical bytes on different stacks.
        # Require distinct event timing even if ports or clock origins change.
        start = trace[0]["start"]
        timing = tuple((e["start"] - start, e["elapsed"]) for e in trace)
        require(timing not in timings, "reused event timing")
        timings.add(timing)
        intervals.append((start, trace[-1]["start"] + trace[-1]["elapsed"]))
    intervals.sort()
    require(all(a[1] <= b[0] for a, b in zip(intervals, intervals[1:])),
            "overlapping serial server trials")


def exercise(paths, hashes):
    runner = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    require(not subprocess.check_output(["git", "status", "--porcelain"]), "dirty checkout")
    run = {"runner": runner, "rows": {}}
    for name, path in paths.items():
        digest = sha256(path.read_bytes()).hexdigest()
        require(digest == hashes[name], "binary receipt mismatch")
        trace = []
        with Server(path, "udp") as server:
            try:
                result = capture(server.number, trace)
                require(replay(trace) == result, "replay mismatch")
                status = "PASS"
            except AssertionError as exc:
                result, status = str(exc), "FAIL"
        require(sha256(path.read_bytes()).hexdigest() == digest, "binary changed")
        run["rows"][name] = dict(ready=server.ready, sha256=digest, trace=trace,
                                 result=result, status=status)
    return run


def controls(run):
    trace = run["rows"]["coaptic"]["trace"]
    require(newer(0xffffff, 0) and not newer(1, 1) and not newer(0, 1 << 23)
            and not newer(0, 0xffffff), "serial wrap")
    for i, delta in (
        (1, dict(wire="61450041b160ff30")), (1, dict(wire="61450040b16400000000ff30")),
        (4, dict(wire="51451234b26101ff31")), (4, dict(wire="51451234b160ff31")),
        (7, dict(wire="51451234b16101ff32")), (9, dict(wire="61450043b160ff32")),
        (12, dict(elapsed=500000000)), (21, dict(wire=trace[17]["wire"])),
        (18, dict(wire="6000" + trace[18]["wire"][4:])), (23, dict(wire="61450048b3ff34")),
        (4, dict(wire="51451234b16101612aff31")), (4, dict(wire="51451234b161016060ff31")),
        (9, dict(wire="61450043b1d006ff32")), (9, dict(wire="61450043b1d10a08ff32")),
        (3, dict(wire="61440041b0ff")),
        (21, dict(port=trace[2]["port"])), (4, dict(start=0)),
    ):
        changed = deepcopy(trace)
        changed[i].update(delta)
        try:
            replay(changed)
        except AssertionError:
            continue
        raise AssertionError(f"accepted altered event {i}")
    jump = deepcopy(trace)
    jump[4]["wire"] = "51451234b1637fffffff31"
    jump[7]["wire"] = "51451235b163800001ff32"
    for altered in (jump, trace + [None]):
        try:
            replay(altered)
        except AssertionError:
            continue
        raise AssertionError("accepted serial rate or trailing event")
    # The live notifications were NON. Exercise CON receipts synthetically.
    con = deepcopy(trace)
    for i in (17, 7, 4):
        con[i]["wire"] = "41" + con[i]["wire"][2:]
        if i != 17:
            ack = dict(con[i], action="send", wire="6000" + con[i]["wire"][4:8],
                       start=con[i]["start"] + con[i]["elapsed"], elapsed=1)
            con.insert(i + 1, ack)
    replay(con)
    print("Rejected 19 Observe alterations and checked synthetic CON receipts and serial wrap")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("record", type=Path)
    parser.add_argument("--live", nargs=3, metavar=("COAPTIC", "LIBCOAP", "OUTPUT"), type=Path)
    args = parser.parse_args()
    report = load_record(args.record.read_bytes())
    hashes = report["process_campaign"]["build"]["binary_hashes"]
    if args.live:
        fresh = exercise(dict(zip(STACKS, args.live[:2])), hashes)
        with args.live[2].open("x", encoding="utf8") as fp:
            json.dump(fresh, fp, indent=2)
        verify(fresh, hashes)
    else:
        verify(report["process_observe"], hashes)
        controls(report["process_observe"])

