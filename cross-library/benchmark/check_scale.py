"""Independent replay checks for the Windows duplicate history change."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
from statistics import median
import sys

import replay_scale as producer
from replay import require


def source(path):
    return sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def span(values):
    return [median(values), min(values), max(values)]


def delta(pair, ref):
    return [100*(v/u-1) for v, u in zip(pair, ref, strict=True)]


def verify(data, *, archive=True):
    require(data["suite"] == "f5314ec3b9ac9aa43a30d04d57320c34fb3979da"
            and data["fixture"] == source(producer.PROBE)
            and data["collector"] == source(Path(producer.__file__))
            and data["policy"] == producer.POLICY and data["plan"] == list(producer.plan())
            and "host: x86_64-pc-windows-msvc" in data["rust"], "wrong build procedure")
    builds = data["builds"]
    require(builds.keys() == producer.REVS.keys() and builds["base"]["lock"] == builds["candidate"]["lock"]
            and all(builds["base"][k] != builds["candidate"][k] for k in ("archive", "rlib", "executable")),
            "identical or changed builds")
    require(sha256(json.dumps(builds, sort_keys=True).encode()).hexdigest() ==
            "0ea7fff5c886c869cc5ab949a96cc32b7ae109279aeb8a0b8f0b7799d95a0dc8",
            "changed source, lock or binary receipts")
    for arm, b in builds.items():
        require(b["revision"] == producer.REVS[arm] and b["fresh"] is False
                and b["features"] == ["default", "oscore"] and b["profile"] ==
                dict(opt_level="3", debuginfo=0, debug_assertions=False, overflow_checks=False, test=False)
                and all(len(bytes.fromhex(b[k])) == 32 for k in ("lock", "archive", "rlib", "executable")),
                "not matched builds")
    groups, seen, sizes = {}, set(), {}
    count = 1048576
    for spec, row in zip(data["plan"], data["rows"], strict=True):
        turn, capacity, live, arm = spec
        build = "base" if arm == "control" else arm
        require(row["spec"] == spec and row["sha256"] == builds[build]["executable"]
                and all(type(row[k]) is int for k in ("verified", "effects", "app", "row", "wall_ns"))
                and row["verified"] == count and row["effects"] == live, "mismatched work")
        layout = (row["app"], row["row"])
        require(sizes.setdefault((capacity, build), layout) == layout and layout[0] > capacity*layout[1]
                and layout[1] == (320 if build == "base" else 312), "unexpected layout")
        t = row["wall_ns"]
        for cpu, cycles in (row["before"], row["after"]):
            require(type(cpu) in (int, float) and 0 <= cpu < 31 and (64*cpu).is_integer()
                    and type(cycles) is int and 0 < cycles < 2**64, "bad process counters")
        cpu, cycles = [b-a for a, b in zip(row["before"], row["after"], strict=True)]
        signature = (t, cycles, *row["before"])
        require(0 < t < 30*10**9 and 0 <= cpu <= t/1e9+2/64 and 0 < cycles < (t+31250000)*10
                and signature not in seen, "reused or implausible measurements")
        seen.add(signature)
        trials = groups.setdefault((capacity, live), {}).setdefault(arm, [])
        require(len(trials) == turn, "wrong rotation")
        trials.append(dict(wall=t/count, cycles=cycles/count, ticks=int(cpu*64), cpu=cpu*1e9/count))
    require(len(seen) == 72 and sorted(groups) == [(4, 4), (32, 32), (256, 1), (256, 256)], "profile coverage")
    result = []
    for (capacity, live), arms in sorted(groups.items()):
        before, after = [sizes[capacity, k][0] for k in ("base", "candidate")]
        require(before-after == 8*capacity, "unexplained App bytes")
        row = dict(capacity=capacity, live=live, before=before, after=after, saved=before-after,
                   trials=arms)
        for key in ("wall", "cycles", "cpu"):
            a, b, c = [[x[key] for x in arms[k]] for k in ("base", "control", "candidate")]
            unresolved = key == "cpu" and min(x["ticks"] for arm in arms.values() for x in arm) < 20
            row[key] = dict(base=span(a), control=span(b), candidate=span(c),
                            delta=None if unresolved else span(delta(c, a)),
                            noise=None if unresolved else span(delta(b, a)))
        result.append(row)
    if archive:
        require(sha256(json.dumps(data, sort_keys=True, allow_nan=False).encode()).hexdigest() ==
                "7ac4a902e4b5be262f0ee5de5be733605efcac6c2897ccb27ced51edb2dfd2c0",
                "changed archived measurement")
    return result


def band(xs):
    return "Unresolved" if xs is None else f"{xs[0]:.2f} [{xs[1]:.2f}, {xs[2]:.2f}]"


def markdown(data, lines, table):
    rows = verify(data)
    lines.extend(["### Duplicate history at fixed capacity", "",
                  "HOST-REPLAY-SCALE · RFC 7252 §4.5 · 72ef786 to da69b49 · validation f5314ec. "
                  "Unprotected memory transport with OSCORE compiled in. Each window verifies 1,048,576 "
                  "warm duplicate ACKs after 2,048 warm-up requests. Only one peer is active at a time. "
                  "Same request from every peer, response body derived from the remote port. "
                  "Each peer triggers the handler exactly once during warm-up. The measured loop includes "
                  "the wire oracle. Process counters also include start and finish signaling.", "",
                  "Six rotations per profile and all three arms. Median [min, max] of paired changes. "
                  "Control reuses the baseline executable. One build per revision. CPU comparisons require "
                  "20 process ticks in every window. See `replay_scale.rows` for raw readings. "
                  "These are inline App bytes including test I/O. No process, blockwise or network inference.", ""])
    table(lines, ["Rows", "Peers", "Before B", "After B", "Saved B"],
          ([r[k] for k in ("capacity", "live", "before", "after", "saved")] for r in rows))
    for field, unit in (("wall", "ns/ACK"), ("cycles", "cycles/ACK"), ("cpu", "CPU ns/ACK")):
        table(lines, ["Rows", "Peers", "Before "+unit, "After "+unit, "Change %", "Control %"],
              ([r["capacity"], r["live"], *[band(r[field][k]) if r[field]["delta"] is not None else "Unresolved"
                for k in ("base", "candidate", "delta", "noise")]] for r in rows))


if __name__ == "__main__":
    record = json.loads(Path(sys.argv[1]).read_bytes())
    data = record.get("replay_scale", record)
    verify(data)
    for change in (lambda d: d["rows"].pop(), lambda d: d["rows"][0].update(effects=0),
                   lambda d: d["rows"][0].update(verified=0), lambda d: d["rows"][1].update(sha256="0"*64),
                   lambda d: d["rows"][0].update(row=256), lambda d: d["rows"][0].update(app=1),
                   lambda d: d["rows"][0].update(wall_ns=0), lambda d: d["rows"][0].update(after=[0, 2**64]),
                   lambda d: d["rows"][1].update({k: d["rows"][0][k] for k in ("before", "after", "wall_ns")}),
                   lambda d: d["builds"]["candidate"].update(fresh=True),
                   lambda d: d["builds"]["base"].update(archive="1"*64),
                   lambda d: d["builds"]["base"].update(features=[])):
        mutated = deepcopy(data)
        change(mutated)
        try:
            verify(mutated, archive=False)
        except ValueError:
            continue
        raise ValueError("accepted altered scale capture")
    print("72 windows, 75,497,472 verified duplicate ACKs. Rejected 12 changes.")
