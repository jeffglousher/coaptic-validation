"""Independent byte and clock replay of sealed Windows paced GET observations."""
import argparse
from collections import Counter
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import zlib

import fresh_sources as src
import pace_protocol as rules
import pace_phase
from replay import require

ACQUIRED = "bc8bbf8e9ce88be9a1f80589a4f630de95d9a180"
# Canonical digest of start.json/before, bound by the verified clean end receipt.
PROOF = "1147ae9c971b272ce0fb0edec2a21b8704bd602c7054f294b7ce4e09bdcc35b9"
COLLECTOR = "e28e261c5d0bcb781ab789eb4e8cd92ccced9bf5f64f756aa00e853c56231349"
# Edges in microseconds, inclusive. The last frequency includes all larger samples.
EDGES = (25, 50, 100, 200, 400, 800, 1600, 3200, 6400, 12800)
ROLES = ("server", "driver")
CLOCKS = ("dispatch", "receive", "verify", "service", "scheduled", "group")
WIRE = {b"": "absent", b"\xc0": "0", b"\xc1*": "42"}
MAX = 1024**2


def integer(value, low=0, high=2**63-1):
    return type(value) is int and low <= value <= high


def same(a, b):
    return json.dumps(a, sort_keys=True, allow_nan=False) == json.dumps(b, sort_keys=True, allow_nan=False)


def utc(text):
    value = datetime.fromisoformat(text)
    require(value.tzinfo == timezone.utc, "missing UTC acquisition time")
    return value


def read_trace(path, row):
    require(0 < path.stat().st_size <= MAX+1024, "compressed budget")
    data = path.read_bytes()
    require(sha256(data).hexdigest() == row["trace"] and integer(row["size"], 0, MAX-1),
            "changed trace")
    reader = zlib.decompressobj()
    raw = reader.decompress(data, MAX)
    require(reader.eof and not reader.unused_data and not reader.unconsumed_tail and len(raw) == row["size"],
            "unframed or truncated trace")
    return raw


def packets(raw, slot, port, shifted=False, overrun=False):
    offset = 0
    while offset < len(raw):
        require(len(raw)-offset >= 29, "short sample")
        sent, received, verified, index, sender, size = struct.unpack_from("<QQQHHB", raw, offset)
        offset += 29
        require(size in (22, 23, 24) and offset+size <= len(raw) and sender == port,
                "unexpected response length or peer")
        data = raw[offset:offset+size]
        offset += size
        # Independent from the request constructor and the live decoder.
        # The upper half of the four-byte token identifies the window.
        require(data[:2] == b"\x64\x45" and int.from_bytes(data[2:4], "big") == index+1
                and int.from_bytes(data[4:6], "big") == ((0xB392 if shifted else 0xA71C) ^ slot)
                and int.from_bytes(data[6:8], "big") == index
                and data[8:-14] in WIRE and data[-14:] == b"\xffqualification",
                "wrong identity, representation or response")
        require(0 <= sent < received <= verified and (overrun or verified-sent < rules.GUARD),
                "impossible sample clock")
        yield index, sent, received, verified, size, WIRE[data[8:-14]]


def quantiles(values):
    ordered = sorted(values)
    n = len(ordered)
    require(n > 0, "empty distribution")
    result = {f"p{p}": ordered[(p*n+99)//100-1] for p in (50, 95, 99)}
    result.update(n=n, maximum=ordered[-1], jitter=result["p99"]-result["p50"])
    return result


def histogram(values):
    from bisect import bisect_left
    bounds = [n*1000 for n in EDGES]
    bins = [0]*(len(bounds)+1)
    for n in values:
        bins[bisect_left(bounds, n)] += 1
    return bins


def release(index, width, shifted):
    # Recreate target times without calling the collector's scheduling functions.
    if not shifted:
        return index*10**9//2048
    part = (index//width+512) % 1024
    shift = abs(part-512)
    return (512*index+width*shift)*10**9//1_048_576


def traffic(row, raw, shifted=False):
    spec = row["spec"]
    width = spec["width"]
    warm, useful = row["primed"], row["useful"]
    full = row["status"] == "complete"
    require(integer(warm, 0, rules.WARM) and integer(useful, 0, rules.COUNT)
            and (warm == rules.WARM or useful == 0), "wrong completion counts")
    require(not full or (warm, useful) == (64, 16384), "missing completions")
    overrun = not full and row.get("reason") == "group overrun"
    observed = packets(raw, spec["index"], row.get("server_port"), shifted, overrun)
    metrics = {key: [] for key in CLOCKS}
    wire_bytes, late, late_groups, early = 0, 0, 0, 0
    formats = Counter()
    last_group = set()
    for start, count in ((0, warm), (rules.WARM, useful)):
        previous = 0
        for i in range(0, count, width):
            first = start+i
            group = [next(observed, None) for _ in range(min(width, count-i))]
            require(None not in group, "missing response")
            last_group = {v[0] for v in group}
            require(len(last_group) == len(group) and last_group <= set(range(first, first+width)),
                    "duplicated or displaced response")
            dispatches = [v[1] for v in sorted(group)]
            receipts = [v[2] for v in group]
            finishes = [v[3] for v in group]
            require(previous <= min(dispatches) and dispatches == sorted(dispatches)
                    and max(dispatches) <= receipts[0] and all(a <= b for a, b in zip(finishes, receipts[1:])),
                    "violated group barrier or receipt order")
            previous = finishes[-1]
            if not (overrun and i+width == count and first == row.get("first")):
                require(previous-min(dispatches) < rules.GUARD, "group exceeded receive guard")
            if not start:
                require("warm_ns" not in row or previous <= row["warm_ns"], "warm-up clock")
                continue
            target = release(i, width, shifted)
            end = release(i+width, width, shifted)
            require(min(dispatches) >= target, "early dispatch")
            if full or "samples" in row:
                last_bound = row.get("elapsed_ns", row["process_ns"]-row["offset_ns"])
                require(previous <= last_bound and max(dispatches) < rules.POLICY["window_limit_ns"],
                        "window guard crossed")
                if i and i % rules.RATE == 0:
                    probe = row["samples"][i//rules.RATE-1]
                    require(probe["end"] <= row["offset_ns"]+min(dispatches), "probe after next send")
                if (i+width) % rules.RATE == 0 and (i+width)//rules.RATE <= len(row["samples"]):
                    probe = row["samples"][(i+width)//rules.RATE-1]
                    require(row["offset_ns"]+previous <= probe["at"], "probe before completed group")
            if len(group) == width:
                late_groups += previous >= end
                metrics["group"].append(previous-target)
            for _, sent, received, verified, size, encoding in group:
                late += verified >= end
                wire_bytes += size
                formats[encoding] += 1
                metrics["dispatch"].append(sent-target)
                metrics["receive"].append(received-sent)
                metrics["verify"].append(verified-received)
                metrics["service"].append(verified-sent)
                metrics["scheduled"].append(verified-target)
    require(next(observed, None) is None, "extra verified reply")
    pending = row.get("waiting", [])
    require(len(pending) <= width and len({w[0] for w in pending}) == len(pending),
            "duplicate pending requests")
    if pending or "failed_send" in row:
        first = row["first"]
        incomplete = pending+([row["failed_send"]] if "failed_send" in row else [])
        require(first == (warm+useful)//width*width and len({w[0] for w in incomplete}) == len(incomplete),
                "impossible open group")
        for index, stamp, sent in incomplete:
            require(first <= index < first+width and index not in last_group and 0 <= stamp <= row["last_ns"]
                    and sent == (pace_phase if shifted else rules).packet(spec["index"], index).hex(), "incorrect pending request")
    result = dict(planned=rules.COUNT, useful=useful, primed=warm, late=late, early=early,
                  late_groups=late_groups, groups=useful//width, bytes=wire_bytes, formats=dict(formats),
                  pending=len(pending), mismatches=int("mismatch" in row))
    if overrun:
        require(useful and row["last_sequence"] == group[-1][0]
                and row["last_ns"] >= previous and row["last_ns"]-min(dispatches) >= rules.GUARD
                and "elapsed_ns" not in row and "after" not in row, "inconsistent group stop")
    if not full and useful:
        result["prefix_last_ns"] = previous
        result["prefix_lag_ns"] = previous-release(((useful-1)//width)*width, width, shifted)
    if full:
        require(not pending and not early, "invalid full schedule")
        result.update(rate=useful*10**9/row["elapsed_ns"],
                      stats={key: quantiles(samples) for key, samples in metrics.items()},
                      bins={key: histogram(metrics[key]) for key in ("service", "scheduled")})
    return result


def cpu(start, end):
    ns = end["user"]+end["kernel"]-start["user"]-start["kernel"]
    require(ns >= 0, "negative CPU delta")
    ticks, rem = divmod(ns, rules.TICK_NS)
    return dict(ns=ns, ticks=None if rem else ticks, resolved=rem == 0 and ticks >= rules.MIN_TICKS)


def validate_shots(shots, cpus):
    require(all(integer(s["at"]) and integer(s["end"]) and s["at"] <= s["end"] for s in shots)
            and all(s["end"] <= t["at"] for s, t in zip(shots, shots[1:])), "invalid sample clock")
    for role in ROLES:
        for shot in shots:
            sample = shot[role]
            require(all(integer(sample[k]) for k in ("kernel", "user", "cycles", "private", "rss", "peak"))
                    and sample["cycles"] > 0 and 0 < sample["private"] <= rules.POLICY["max_private"]
                    and sample["peak"] >= sample["rss"] > 0, "invalid process counters")
        for x, y in zip(shots, shots[1:]):
            require(all(x[role][k] <= y[role][k] for k in ("user", "kernel", "cycles", "peak"))
                    and cpu(x[role], y[role])["ns"] <= (y["end"]-x["at"]+2*rules.TICK_NS)*cpus,
                    "counter reversal or impossible CPU delta")


def costs(row, cpus):
    require(row["phase"] == "finished" and integer(row["process_ns"], 1)
            and integer(row["ready_ns"], 1) and integer(row["warm_ns"], 1)
            and integer(row["elapsed_ns"], rules.target(rules.COUNT), rules.POLICY["window_limit_ns"])
            and integer(row["offset_ns"], 1) and row["first"] == rules.WARM+rules.COUNT-row["spec"]["width"]
            and integer(row["server_pid"], 1) and integer(row["driver_pid"], 1)
            and row["server_pid"] != row["driver_pid"] and not set(row).intersection(
                {"diagnostic", "error", "limit_sample", "waiting", "failed_send", "mismatch", "trailing",
                 "reason", "guard_after_probe", "last_sequence", "last_ns"}),
            "inconsistent completion")
    ports = [row["server_port"], *row["ports"]]
    require(len(row["ports"]) == row["spec"]["width"] and len(set(ports)) == len(ports)
            and all(integer(p, 1, 65535) for p in ports), "port collision")
    a, b, start, end = (row[k] for k in ("idle_start", "idle_end", "before", "after"))
    shots = [a, b, start, *row["samples"], end]
    require(len(shots) == 11, "wrong sample count")
    require(row["ready_ns"] <= a["at"] and b["at"]-a["end"] >= rules.IDLE
            and b["end"]+row["warm_ns"] <= start["at"] and start["end"] <= row["offset_ns"]
            and end["at"] >= row["offset_ns"]+row["elapsed_ns"] and row["process_ns"] >= end["end"],
            "overlapping setup, idle, warm or active phases")
    result = {}
    validate_shots(shots, cpus)
    for role in ROLES:
        active, idle = cpu(start[role], end[role]), cpu(a[role], b[role])
        private = [shot[role]["private"] for shot in shots[2:]]
        rss = [shot[role]["rss"] for shot in shots[2:]]
        result[role] = dict(active=active, idle=idle, cycles=end[role]["cycles"]-start[role]["cycles"],
                            private_start=private[0], private_end=private[-1], private_max=max(private),
                            growth=private[-1]-private[0], rss_max=max(rss), lifetime_peak=end[role]["peak"])
    return result


def validate_prefix(row, cpus):
    # Do not invent a process stop time or a partial CPU rate. The
    # last recorded verification and total process lifetime bound the
    # guard event. Other stop paths need independent review before use.
    require(row["phase"] == "measurement" and row["error"] == "ValueError"
            and row["reason"] in ("window time guard", "group overrun")
            and row["primed"] == rules.WARM and row["useful"] % row["spec"]["width"] == 0
            and not set(row).intersection({"diagnostic", "limit_sample", "mismatch", "failed_send", "trailing"})
            and not row.get("waiting"), "unreviewed incomplete attempt")
    width = row["spec"]["width"]
    count = row["useful"]
    limit = rules.POLICY["window_limit_ns"]
    if row["reason"] == "window time guard":
        require(not {"last_ns", "last_sequence", "waiting"}.intersection(row)
                and row["process_ns"]-row["offset_ns"] >= limit, "inconsistent window guard")
        if count < rules.COUNT:
            require(row["first"] == rules.WARM+count and "after" not in row and "elapsed_ns" not in row,
                    "inconsistent guard position")
        else:
            require(row["first"] == rules.WARM+count-width and integer(row.get("elapsed_ns"), limit+1)
                    and "after" in row and row["after"]["at"] >= row["offset_ns"]+row["elapsed_ns"],
                    "missing or premature terminal overrun sample")
    else:
        require(row["first"] == rules.WARM+count-width and integer(row["last_ns"], rules.GUARD)
                and row["last_ns"] <= row["process_ns"]-row["offset_ns"], "wrong last group")
    expected_samples = max(0, (count-1)//rules.RATE)
    if "guard_after_probe" in row:
        require(row["guard_after_probe"] is True and row["reason"] == "window time guard"
                and 0 < count < rules.COUNT and count % rules.RATE == 0 and row["samples"]
                and row["samples"][-1]["end"]-row["offset_ns"] >= limit, "incorrect delayed probe")
        expected_samples += 1
    require(len(row["samples"]) == expected_samples
            and row["server_pid"] != row["driver_pid"] and all(integer(row[k], 1) for k in
            ("process_ns", "offset_ns", "warm_ns", "ready_ns", "driver_pid", "server_pid")), "incomplete counters")
    ports = [row["server_port"], *row["ports"]]
    require(len(ports) == len(set(ports)) == 1+width and all(integer(p, 1, 65535) for p in ports), "port mismatch")
    a, b, before = row["idle_start"], row["idle_end"], row["before"]
    require(row["ready_ns"] <= a["at"] and b["at"]-a["end"] >= rules.IDLE
            and b["end"]+row["warm_ns"] <= before["at"] and before["end"] <= row["offset_ns"],
            "incorrect prefix phase order")
    shots = [a, b, before, *row["samples"]]
    if "after" in row:
        shots.append(row["after"])
    require(shots[-1]["end"] <= row["process_ns"], "late sample")
    validate_shots(shots, cpus)


def analyze(row, raw, spec, inputs, shifted=False):
    require(same(row["spec"], spec) and row["image"] == inputs["proof"]["images"][spec["actor"]]
            and row["status"] in ("complete", "incomplete") and utc(row["started"]) <= utc(row["finished"]),
            "wrong execution roster")
    counts = costs(row, inputs["logical_cpus"]) if row["status"] == "complete" else None
    if counts is None:
        validate_prefix(row, inputs["logical_cpus"])
    measures = traffic(row, raw, shifted)
    return dict(observation=row, traffic=measures, costs=counts)


def validate_plan(plan):
    info = plan["inputs"]
    proof = info["proof"]
    sources = info["sources"]
    require(sha256(json.dumps(proof, sort_keys=True, separators=(",", ":")).encode()).hexdigest() == PROOF,
            "changed build manifests or image assignment")
    shifted = same(plan["policy"], pace_phase.POLICY)
    require(same(plan["schedule"], rules.schedule()) and (shifted or same(plan["policy"], rules.POLICY))
            and info["receipt"] == rules.pins.RECEIPT and integer(info["logical_cpus"], 1)
            and proof["suite"] == rules.pins.SOURCE and proof["core"] == src.CANDIDATE
            and proof["versions"] == rules.fresh_campaign.VERSIONS and proof["package"] == src.AIOSHA
            and proof["images"].keys() == set(rules.PEERS)
            and len(set(proof["images"].values())) == 5
            and all(re.fullmatch("[0-9a-f]{64}", value) for value in proof["images"].values()),
            "invalid service identities or schedule")
    root = Path(__file__).parent
    expected = {name: rules.pins.code_hash(root/name) for name in
                ("wire.py", "benchmark.py", "five.py", "pace_protocol.py")}
    expected["native_diagnostic.py"] = rules.pins.code_hash(root.parents[1]/"tools/benchmark/native_diagnostic.py")
    if info["observer"] != ACQUIRED:
        require(info["observer"] != "0"*40 and sources["pace_windows.py"] != COLLECTOR,
                "unreviewed phase collector or observer")
        expected["pace_phase.py"] = rules.pins.code_hash(root/"pace_phase.py")
    else:
        require(not shifted, "historical collector cannot shift phase")
    expected["pace_windows.py"] = (COLLECTOR if info["observer"] == ACQUIRED else
                                  rules.pins.code_hash(root/"pace_windows.py"))
    require(sources == expected and re.fullmatch("[a-f0-9]{40}", info["observer"]), "unmatched collector sources")


def continuity(previous, row):
    last = previous.get("after") or (previous["samples"] or [previous["before"]])[-1]
    require(previous["driver_pid"] == row["driver_pid"]
            and all(last["driver"][k] <= row["idle_start"]["driver"][k]
                    for k in ("user", "kernel", "peak", "cycles")), "driver identity or counter reversal")


def review(folder, digest):
    require(src.digest(folder/"finish.json") == digest, "changed finish receipt")
    receipt = src.read(folder/"finish.json")
    plan = src.read(folder/"plan.json")
    validate_plan(plan)
    shifted = same(plan["policy"], pace_phase.POLICY)
    require(receipt["plan"] == src.digest(folder/"plan.json") and same(plan["inputs"], receipt["inputs"])
            and len(receipt["windows"]) == len(set(receipt["windows"])) == 100, "plan or manifest drift")
    names = {f"{i:03}.{suffix}" for i in range(100) for suffix in ("json", "zlib")}
    require({p.name for p in folder.iterdir() if p.is_file()} == names | {"plan.json", "finish.json"},
            "unreconciled measured evidence")
    rows, seen, previous = [], set(), None
    for spec, pin in zip(plan["schedule"], receipt["windows"], strict=True):
        i = spec["index"]
        path = folder/f"{i:03}.json"
        require(src.digest(path) == pin, "altered measurement record")
        row = src.read(path)
        if previous:
            require(utc(previous["finished"]) <= utc(row["started"]), "overlapping observations")
            continuity(previous, row)
        require(row["size"] == 0 or row["trace"] not in seen, "copied raw response stream")
        seen.add(row["trace"])
        raw = read_trace(folder/f"{i:03}.zlib", row)
        rows.append(analyze(row, raw, spec, plan["inputs"], shifted))
        previous = row
    require(utc(previous["finished"]) <= utc(receipt["finished"]), "receipt predates observations")
    return dict(plan=plan, receipt=receipt, sha256=digest, windows=rows, edges_us=list(EDGES))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("digest")
    args = parser.parse_args()
    result = review(args.folder.resolve(), args.digest)
    for actor in rules.PEERS:
        for width in (1, 4):
            rows = [r for r in result["windows"] if r["observation"]["spec"]["actor"] == actor
                    and r["observation"]["spec"]["width"] == width]
            print(actor, width, sum(r["costs"] is not None for r in rows), "complete",
                  sum(r["traffic"]["useful"] for r in rows), "verified",
                  sum(r["traffic"]["late"] for r in rows), "late",
                  {role: sum(r["costs"][role]["active"]["resolved"] for r in rows if r["costs"]) for role in ROLES})
