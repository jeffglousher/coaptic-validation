"""Replay the predeclared Windows server soak without launching peers."""
import argparse
import gzip
from hashlib import sha256
import io
import json
import math
from pathlib import Path
import re

from replay import Trace, require
from server_soak import COUNT, PEERS, PERIOD, POLICY, preflight, slots
from stability_audit import p95, verify_read
import wire


def metadata(msg, large):
    # These are the recorded application representations. A different
    # representation invalidates comparison, independent of RFC optionality.
    options = [(n, v) for n, v in msg.options if n != 23]
    if large:
        require([n for n, _ in options] in ([4, 12], [4, 12, 28])
                and 1 <= len(options[0][1]) <= 8 and options[1][1] == b"*"
                and (len(options) == 2 or options[2][1] == len(wire.LARGE_BODY).to_bytes(2, "big")),
                "wrong block metadata")
    else:
        require(options in ([], [(12, b"")], [(12, b"*")]), "wrong control representation")


def abandon(row, mid):
    trace = Trace("server", row["datagrams"])
    tag = mid.to_bytes(2, "big")
    req = wire.request("large", mid=tag, token=tag,
                       extra_options=wire.block2_option(0, False, 2, previous=11))
    require(trace.transfer("client") == req, "wrong first block request")
    msg, _ = trace.response(wire.decode(req))
    metadata(msg, True)
    require(msg.type != wire.RST and msg.code == 69 and wire.block2(msg) == (0, True, 2)
            and msg.body == wire.LARGE_BODY[:64], "wrong first block")
    require(not list(trace.events), "continued abandoned exchange")
    return trace.ports["server"]


def sample(row, previous):
    require(set(row) == {"private", "rss", "peak_wset", "cpu_seconds"}, "invalid sample fields")
    for name in ("private", "rss", "peak_wset"):
        require(type(row[name]) is int and row[name] > 0, "invalid process memory")
    cpu = row["cpu_seconds"]
    require(type(cpu) in (float, int) and math.isfinite(cpu) and cpu >= 0, "invalid CPU")
    require(row["peak_wset"] >= row["rss"], "working set exceeds peak")
    if previous:
        require(row["peak_wset"] >= previous["peak_wset"] and cpu >= previous["cpu_seconds"],
                "process counter regression")


def grade(epochs, duration, *, workers=None, partial=False):
    counters = {k: dict(verified=0, blocks=0, abandoned=0, recovered=0, failures=0, late=0,
                        slow=0, short_gaps=0, elapsed=[], first=[], last=[], large=[], samples=[])
                for k in PEERS}
    servers = {}
    previous = 0
    for i, epoch in enumerate(epochs):
        require(set(epoch) == set(PEERS), "server coverage")
        require(i < COUNT, "excess epoch")
        clients, ended = {}, {}
        for key, group in epoch.items():
            fields = {"before", "reads", "after"}
            if workers:
                fields.add("owner")
                observed = group["owner"]
                require(set(observed) == {"pid", "port", "created"} and
                        all(type(v) is type(workers[key][k]) and v == workers[key][k]
                            for k, v in observed.items()), "changed UDP owner")
            require(set(group) == fields and len(group["reads"]) == 27, "missing slot")
            history = counters[key]["samples"]
            for phase in ("before", "after"):
                current = group[phase]
                sample(current, history[-1] if history else None)
                history.append(current)
        for j, (second, phase, large) in enumerate(slots()):
            offset = (i + j) % len(PEERS)
            for key in PEERS[offset:] + PEERS[:offset]:
                op = epoch[key]["reads"][j]
                stats = counters[key]
                require(op["stage"] == phase and op["blockwise"] is large, "unexpected workload")
                t, elapsed = op["start_ns"], op["elapsed_ns"]
                deadline = i * PERIOD + second * 1_000_000_000
                require(type(t) is type(elapsed) is int and t >= max(previous, deadline)
                        and elapsed > 0 and t + elapsed <= duration, "invalid dispatch order")
                previous = t + elapsed
                stats["late"] += t - deadline > POLICY["slip_ns"]
                stats["slow"] += elapsed > POLICY["service_ns"]
                if second == 28:
                    stats["short_gaps"] += t - ended[key] < POLICY["gap_ns"]
                ended[key] = previous
                fields = {"datagrams", "blockwise", "stage", "start_ns", "elapsed_ns"}
                require(set(op) in (fields, fields | {"error"}), "unknown result fields")
                require(isinstance(op["datagrams"], list), "missing datagram log")
                for pkt in op["datagrams"]:
                    require(set(pkt) == {"direction", "local_port", "peer_port", "hex"},
                            "unexpected packet fields")
                if "error" in op:
                    require(isinstance(op["error"], str) and op["error"], "unexplained failure")
                    stats["failures"] += 1
                    continue
                mid = 1 + 512 * i + 16 * j
                if phase == "abandon":
                    client, server = abandon(op, mid)
                    stats["abandoned"] += 1
                else:
                    client, server = verify_read(op, large, mid, metadata)
                    stats["verified"] += 1
                    stats["elapsed"].append(elapsed)
                    if large:
                        stats["blocks"] += 1
                        stats["large"].append(elapsed)
                    if phase == "steady":
                        if i < 10:
                            stats["first"].append(elapsed)
                        elif i >= COUNT - 10:
                            stats["last"].append(elapsed)
                    elif phase == "recovery":
                        stats["recovered"] += 1
                if workers:
                    require(workers[key]["port"] == server, "wrong server port")
                require(servers.setdefault(key, server) == server, "server socket changed")
                socket = key, phase == "recovery"
                if phase == "recovery":
                    require(clients.get((key, False)) != client, "reused pre-outage socket")
                require(clients.setdefault(socket, client) == client, "client socket changed")
        for recovery in (False, True):
            ports = [*servers.values(), *(v for (_, stage), v in clients.items() if stage == recovery)]
            require(len(set(ports)) == len(ports), "concurrent socket alias")
    if partial:
        return
    require(len(epochs) == COUNT and duration >= COUNT * PERIOD, "incomplete run")
    for stats in counters.values():
        samples = stats.pop("samples")
        first, last = stats.pop("first"), stats.pop("last")
        growth = max(s["private"] for s in samples) - samples[1]["private"]
        drift = p95(last) - p95(first) if first and last else None
        large, elapsed = stats.pop("large"), stats.pop("elapsed")
        faults = sum(stats[k] for k in ("late", "slow", "short_gaps", "failures"))
        ok = (not faults and drift is not None and abs(drift) <= POLICY["drift_ns"]
              and growth <= POLICY["growth_bytes"] and stats["verified"] == 26 * COUNT
              and stats["abandoned"] == COUNT and stats["recovered"] == 2 * COUNT)
        stats.update(status="PASS" if ok else "FAIL", peak_private_growth=growth,
                     private_at_first_end=samples[1]["private"], peak_rss=samples[-1]["peak_wset"],
                     cpu_seconds=samples[-1]["cpu_seconds"]-samples[0]["cpu_seconds"],
                     block_p95_ns=p95(large) if large else None, max_ns=max(elapsed, default=None),
                     first_p95_ns=p95(first) if first else None, last_p95_ns=p95(last) if last else None,
                     drift_ns=drift)
    return counters


# Hash the raw files before decoding. Carry this digest independently of the
# directory. A digest recorded during later review cannot attest acquisition.
def archive(root):
    files = {}
    allowed = {"plan.json", "finish.json", "diagnostics.json", "workers.json", "failure.json"}
    allowed.update(f"{i:02}.json.gz" for i in range(COUNT))
    for path in root.iterdir():
        require(path.name in allowed and not path.is_symlink() and path.is_file(),
                "unexpected archive entry")
        with path.open("rb") as stream:
            raw = stream.read(262145)
        require(len(raw) <= 262144, "oversize receipt")
        files[path.name] = raw
    return files


def seal(files):
    index = {name: sha256(raw).hexdigest() for name, raw in files.items()}
    return sha256(json.dumps(index, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def fingerprint(root):
    return seal(archive(root))


def unique(items):
    obj = dict(items)
    require(len(obj) == len(items), "duplicate JSON key")
    return obj


def parse(raw):
    return json.loads(raw, object_pairs_hook=unique, parse_constant=invalid)


def invalid(value):
    raise ValueError("non-finite number " + value)


def epoch(raw):
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
        data = stream.read(1024 * 1024 + 1)
    require(len(data) <= 1024 * 1024, "oversize decoded epoch")
    return parse(data)


def digest(value):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value) is not None


def identities(plan):
    require(json.dumps(plan["policy"], sort_keys=True) == json.dumps(POLICY, sort_keys=True),
            "different workload or budgets")
    for item, field in (("core", "candidate_commit"), ("suite", "commit")):
        require(plan[item]["dirty"] is False and re.fullmatch("[0-9a-f]{40}", plan[item][field]),
                "invalid build revision")
    require(re.fullmatch("[0-9a-f]{40}", plan["source"]) and digest(plan["script"]),
            "missing acquisition identity")
    hashes = plan["hashes"]
    require(set(hashes) == set(PEERS) and all(map(digest, hashes.values()))
            and len(set(hashes.values())) == len(PEERS), "missing or reused image")
    if "adapter" in plan:
        require(digest(plan["adapter"]), "invalid Python adapter")
    if "capture" in plan:
        require(digest(plan["capture"]) and set(plan["versions"]) == set(PEERS)
                and all(isinstance(v, str) and v.strip() for v in plan["versions"].values()),
                "missing common identity")
        drivers = plan["drivers"]
        require(set(drivers) == {"server_soak.py", "stability.py", "benchmark.py", "wire.py"}
                and all(map(digest, drivers.values())) and drivers["server_soak.py"] == plan["script"],
                "inconsistent driver identity")


def worker_map(files, plan):
    workers = parse(files["workers.json"])
    require(set(workers) == set(PEERS), "missing worker")
    for key, worker in workers.items():
        require(all(type(worker[k]) is int and worker[k] > 0 for k in ("port", "pid", "launcher"))
                and worker["port"] <= 65535 and digest(worker["image"]), "invalid UDP owner")
        created = worker["created"]
        require(type(created) in (int, float) and math.isfinite(created) and created > 0,
                "invalid worker creation time")
        if key != "aiocoap" or worker["pid"] == worker["launcher"]:
            require(worker["image"] == plan["hashes"][key], "unexpected server executable")
        if key != "aiocoap":
            require(worker["pid"] == worker["launcher"], "unexpected worker process")
    for field in ("pid", "port", "launcher"):
        require(len({v[field] for v in workers.values()}) == len(PEERS), "reused " + field)
    require(not ({w["pid"] for w in workers.values() if w["pid"] != w["launcher"]}
                 & {w["launcher"] for w in workers.values()}), "worker aliases launcher")
    return workers


def replay(root, expected, *, common=None, legacy=False):
    files = archive(root)
    require(seal(files) == expected, "capture digest mismatch")
    plan = parse(files["plan.json"])
    identities(plan)
    require(legacy == ("capture" not in plan), "wrong receipt generation")
    names = sorted(name for name in files if name.endswith(".gz"))
    require(names == [f"{i:02}.json.gz" for i in range(len(names))], "noncontiguous periods")
    finished = "finish.json" in files
    workers = None
    if legacy:
        require(not ({"workers.json", "diagnostics.json"} & files.keys())
                and not ({"drivers", "versions", "scheduled"} & plan.keys()), "unexpected legacy evidence")
    else:
        require(common is not None, "supply the original common preflight")
        scheduled = plan["scheduled"]
        require(type(scheduled) is int and scheduled in (1, COUNT) and len(names) <= scheduled
                and (not finished or scheduled == COUNT), "wrong acquisition length")
        data = common.read_bytes()
        require(sha256(data).hexdigest() == plan["capture"], "wrong common capture")
        for field, expected_value in preflight(parse(data)).items():
            require(plan.get(field) == expected_value, "different preflight identity")
        if finished or names:
            workers = worker_map(files, plan)
    result = dict(capture_sha256=expected, plan=plan, periods=len(names),
                  provenance="legacy process counters" if legacy else "UDP worker sampling",
                  scope="Recorded server workload only. No ranking or qualification.")
    if not finished:
        grade([epoch(files[n]) for n in names], 2**63 - 1, workers=workers, partial=True)
        reason = "No final receipt"
        if not legacy and scheduled == len(names) == 1:
            reason = "Rehearsal only"
        result.update(state="PARTIAL", reason=reason, rows={})
        return result
    require("failure.json" not in files, "contradictory finish")
    finish = parse(files["finish.json"])
    require(finish["hashes"] == plan["hashes"] and digest(plan["adapter"])
            and finish["adapter"] == plan["adapter"], "image or adapter change")
    require(set(finish["alive"]) == set(PEERS) and all(v is True for v in finish["alive"].values()),
            "missing live server")
    duration = finish["duration_ns"]
    require(type(duration) is int and duration >= COUNT * PERIOD and len(names) == COUNT,
            "incomplete run")
    rows = grade([epoch(files[n]) for n in names], duration, workers=workers)
    if not legacy:
        diagnostics = parse(files["diagnostics.json"])
        require(set(diagnostics) == set(PEERS), "missing diagnostics")
        for k, log in diagnostics.items():
            require(isinstance(log, dict), "invalid diagnostics")
            if log:
                rows[k]["diagnostic_review"] = True
                if rows[k]["status"] == "PASS":
                    rows[k]["status"] = "PARTIAL"
    result.update(state="COMPLETE", duration_ns=duration, rows=rows)
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--sha256", required=True, help="independently retained capture digest")
    kind = parser.add_mutually_exclusive_group(required=True)
    kind.add_argument("--legacy", action="store_true", help="read older launcher-only samples")
    kind.add_argument("--common", type=Path, help="original preflight capture")
    args = parser.parse_args()
    result = replay(args.directory, args.sha256, common=args.common, legacy=args.legacy)
    print(json.dumps(result, sort_keys=True, indent=2, allow_nan=False))
    if not result["rows"] or any(r["status"] != "PASS" for r in result["rows"].values()):
        raise SystemExit(1)
