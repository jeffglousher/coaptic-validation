"""Calibrate process CPU against release phase using two fixed Block1 servers."""
from datetime import datetime, timezone
import json
import os
from pathlib import Path

from block1_wait import b, pair, clock, x, wire, require, now, retry
from block1_wait_view import read, REUSE_ARCHIVE, REUSE_SHA


TICK = 15_625_000
NAMES = ("coaptic", "libcoap")
OFFSETS = {"fixed": [0]*10, "spread": [0]+[(2*i+1)*TICK//16 for i in range(8)]+[0]}
ARMS = (("fixed", 1), ("spread", 1), ("fixed", 2), ("spread", 2))
POLICY = dict(
    id="WIN-BLOCK1-PHASE", workload=pair.POLICY, offsets_ns=OFFSETS,
    question="Does spreading eight paired releases over one observed 15.625 ms accounting "
             "increment reduce zero CPU readings on identical servers?",
    schedule="One of each phase and server in the pilot. Four balanced rounds per server "
             "in the calibration, alternating the leading server. Each configuration has "
             "an identical repeat. Same two single releases and 1.25 s observation interval.",
    timing="Deadlines remain 125 ms from each intended release. Report dispatch slip, "
           "scheduled group jitter and all misses. Record idle and active process CPU and "
           "cycles separately for driver and server. No subtraction or conversion.",
    acceptance="Require 309 exchanges, 18 confirmed atomic effects, no late groups and "
               "all 8 paired dispatches within half a phase bin of the target in every "
               "window for a controlled observation. Compare zero counts per process. "
               "Declare fewer zeros only with a strict reduction on both primary and repeat "
               "sets. Report all differences, even if unresolved.",
    limits="Diagnostic only. Short sample. No claim about the clock mechanism. Require "
           "20 ticks per window on each process even to consider CPU resolution. "
           "Service guarantees and retention differ. No cross-library rank.",
    max_bytes=3*1024**2, cpu_floor=20, tick_ns=TICK, half_bin_ns=TICK//16)


def order(pilot):
    if pilot:
        return [[0, actor, phase, 1] for actor in NAMES for phase in OFFSETS]
    return [[r, actor, *ARMS[(r+i)%4]] for r in range(4)
            for actor in NAMES[::(-1 if r%2 else 1)] for i in (0, 1, 3, 2)]


def sources():
    return {p.name:x.c.observe.digest(p) for p in map(Path, (
        __file__, pair.__file__, retry.__file__, clock.__file__, wire.__file__))}


def inputs(stage):
    suite = b.git(b.SUITE, "rev-parse", "HEAD")
    require(not b.git(b.SUITE.parent, "status", "--porcelain"), "commit the phase plan first")
    commands, ref = retry.pin(stage, suite, False)
    prior = read(x.BASE/REUSE_ARCHIVE, REUSE_SHA)["plan"]
    x.equal(ref["inputs"], prior["reference"]["inputs"], "changed driver or peers")
    root = stage/"upload-size-2"
    binary = root/"coaptic-upload-slots.exe"
    built = prior["build"]
    x.equal(json.loads((root/"build.json").read_bytes()), built, "different build")
    require(b.digest(binary) == built["binary"] == prior["active"]["server"]["coaptic"]
            and b.digest(root/"build.log") == built["log"]
            and int(b.capture([binary, "ready", "size"])) == built["sizes"]["ready"]
            and b.digest(commands["libcoap"][0]) == prior["active"]["server"]["libcoap"],
            "changed image, log or storage")
    commands["coaptic"] = [binary, "ready"]
    return commands, prior["active"], dict(suite=suite, source=sources(), policy=POLICY,
            control_sha256=REUSE_SHA, core=built["core"],
            images={k:prior["active"]["server"][k] for k in NAMES})


def capture(stage, out, pilot):
    require(not out.exists() and not out.resolve().is_relative_to(b.SUITE.parent), "fresh private output")
    commands, active, meta = inputs(stage)
    schedule = order(pilot)
    out.mkdir()
    clock.save(out/"plan.json", dict(**meta, started=datetime.now(timezone.utc).isoformat(),
                                     order=schedule, pilot=pilot))
    cycles = clock.five.windows_cycle_reader()
    hashes = []
    total = 0
    for index, (turn, actor, phase, repeat) in enumerate(schedule):
        row = dict(index=index, round=turn, actor=actor, phase=phase, repeat=repeat, events=[], start=now())

        def reader(pid):
            if pid != os.getpid() and "args" not in row:
                args = clock.psutil.Process(pid).cmdline()[1:]
                require(args == (["ready", "serve"] if actor == "coaptic" else ["serve"]),
                        "different worker mode")
                row.update(args=args, observed_worker=pid)
            return cycles(pid)

        try:
            pair.measure(row, commands[actor], actor, active, reader, offsets=OFFSETS[phase])
            require(row["observed_worker"] == row["binding"]["worker"], "wrong worker")
            row["complete"] = True
        except (ValueError, wire.Mismatch, OSError, b.Blocked, clock.psutil.Error) as exc:
            row.update(complete=False, error=type(exc).__name__+" "+str(exc)[:96])
        row["end"] = now()
        path = out/f"{index:02}.json"
        with path.open("x", encoding="utf8", newline="\n") as stream:
            json.dump(row, stream, sort_keys=True, allow_nan=False, separators=(",", ":"))
            stream.write("\n")
        total += path.stat().st_size
        require(total <= POLICY["max_bytes"], "capture budget")
        hashes.append(b.digest(path))
        print(index, actor, phase, len(row["events"]), row.get("error", "complete"), flush=True)
    x.equal(inputs(stage)[2], meta, "different controls")
    clock.save(out/"finish.json", dict(plan=b.digest(out/"plan.json"), hashes=hashes,
                                       finished=datetime.now(timezone.utc).isoformat()))
    print(b.digest(out/"finish.json"), total)


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("--pilot", action="store_true")
    capture(**vars(parser.parse_args()))
