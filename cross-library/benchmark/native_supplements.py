"""Replay the paired outage schedules and server endurance archive on matched images.

Only the original clean and reverse readers establish build identity. No command
or path from a capture is executed. A later run cannot fill the earlier log.
"""
from math import isfinite
from pathlib import Path
import re

import interruption as gap
from native_repeat import digest, local
from native_replay import same
from replay import Trace, request_for, require
import wire


SCOPE = ("Separate Windows IPv4 loopback runs on matching images. Count a position once, "
         "including failures. Original execution and register grades stay unchanged. "
         "Different outage orders and receiver rules preclude a speed comparison. "
         "Neither socket samples nor file hashes prove continuous ownership or capture authenticity.")
PROFILES = {("R-INTERRUPTION", "client"), ("R-INTERRUPTION", "server"), ("R-SOAK", "server")}


def integer(n):
    return type(n) is int and n > 0


def windows(doc):
    """Bound the possible cut time using both sockets, the restart and the end."""
    row = doc["row"]
    gap.check_receipt_types(row)
    for role in ("server", "client"):
        gap.check_window(row, role)
    stamps = [doc["start"], *(w["at"] for w in doc["workers"]), doc["end"]]
    require(all(map(integer, stamps)) and stamps == sorted(set(stamps)), "wrong outage worker order")
    _, server, client, restart, end = stamps
    s, c = row["server"], row["client"]
    sg, sr = s["gap_ns"], s["recovery_ns"]
    cg, cr = c["gap_ns"], c["recovery_ns"]
    # The server paused between its first read and the first client request.
    # The cut followed that request. Server recovery ended before the restart.
    low, high = max(0, sg + sr - cg), sg - gap.POLICY["seconds"] * 10**9
    first = max(client, server + low, restart - cr - cg)
    last = min(client + high, restart - cg, end - cr - cg)
    require(low <= high and first <= last, "impossible outage clocks")
    return last - first


def track(doc, owners, traces):
    row = doc["row"]
    phases = (row["server"], row["client"], row["client"]["restart"])
    # The first two sockets coexist. Both processes exit before the restart.
    require(doc["workers"][0]["pid"] != doc["workers"][1]["pid"]
            and len({phase["datagrams"][0][field] for phase in phases[:2]
                     for field in ("local_port", "peer_port")}) == 4, "overlapping outage workers")
    for w, phase, role in zip(doc["workers"], phases, ("server", "client", "restart"), strict=True):
        identity = w["pid"], w["created"]
        require(w["role"] == role and integer(w["pid"]) and type(w["created"]) is float
                and isfinite(w["created"]) and w["created"] > 0 and identity not in owners,
                "wrong or reused process")
        owners.add(identity)
        packets = phase["datagrams"]
        require(integer(w["port"]) and 0 < len(packets) <= 64
                and all(set(p) == {"local_port", "peer_port", "direction", "hex"}
                        and integer(p["peer_port"]) and p["peer_port"] == w["port"] for p in packets),
                "unmatched outage socket")
        fingerprint = digest(packets)
        require(fingerprint not in traces, "reused outage trace")
        traces.add(fingerprint)


def prefix(obs, corrected):
    """Also check the rest of a failed trace after a strict sender error."""
    trace = Trace("client", obs["datagrams"])
    _, first = request_for(trace, gap.CASE, 0, 2, False, receiver=corrected)
    require(first.block2_fields in (None, (0, False, 2)), "wrong initial block")
    reply = wire.response(wire.ACK, 69, first.mid, first.token, wire.LARGE_BODY[:64],
                          wire.block2_option(0, True, 2))
    require(trace.transfer("server") == reply, "wrong outage reference response")
    raw, second = request_for(trace, gap.CASE, 1, 2, False, receiver=True)
    require(second.mid != first.mid and second.block2_fields == (1, False, 2), "wrong dropped block")
    for _ in range(len(obs["datagrams"]) - 3):
        require(trace.transfer("client") == raw, "nonidentical outage retry")


def more_indices(phase):
    controls = [wire.received_get(bytes.fromhex(p["hex"])) for p in phase["datagrams"]
                if p["direction"] == "client-to-reference"]
    return [msg.block2_fields[0] for msg in controls
            if any(n == 23 and int.from_bytes(value, "big") & 8 for n, value in msg.options)]


def client_result(row, corrected):
    c = row["client"]
    times = c["discard_ns"]
    require(1 <= len(times) <= 8 and len(times) + 2 == len(c["datagrams"])
            and times == sorted(set(times)) and 0 <= times[0] <= times[-1] <= c["exit_ns"] <= 14_500_000_000
            and c["exit"] in (1, 3) and c["stdout"] == "", "wrong interruption receipts")
    prefix(c, corrected)
    restart = c["restart"]
    flags = more_indices(restart)
    if "restart_error" in c:
        require(not corrected and c["restart_error"] == "Block2 request must clear M"
                and set(restart) == {"blocks", "datagrams"} and restart["blocks"] == 1
                and len(restart["datagrams"]) == 3 and flags == [1], "unexpected stopped restart")
        prefix(restart, corrected)
        completed = False
    else:
        gap.verify_restart(c, receiver=corrected)
        # A valid peer response may have multiple encodings. The fixed reference
        # sent exactly one encoding, including the option length and payload.
        trace = Trace("client", restart["datagrams"])
        for n in range(16):
            _, req = request_for(trace, gap.CASE, n, 2, False, receiver=corrected)
            reply = wire.response(wire.ACK, 69, req.mid, req.token, wire.LARGE_BODY[n*64:(n+1)*64],
                                  wire.block2_option(n, n < 15, 2))
            require(trace.transfer("server") == reply, "changed restart reference response")
        completed = True
    diagnostic = gap.client_diagnostics(row)
    require((same(row.get("diagnostics"), diagnostic) if corrected else "diagnostics" not in row)
            and diagnostic["restart"]["verified"] is completed, "changed outage diagnostics")
    return dict(discard_ns=times, retries=len(times) - 1, exit_ns=c["exit_ns"], exit=c["exit"],
                interrupted_request_m=more_indices(c), restart_m=flags, restart_bytes=1024 if completed else None,
                restart_datagrams=len(restart["datagrams"]), diagnostics=diagnostic)


def replay_run(folder, seal_pin, previous, builds, proof, owners, traces, load):
    corrected = previous is not None
    seal = load(local(folder, "sealed.json"), seal_pin)
    plan = load(local(folder, "plan.json"), seal["plan"])
    images = builds["images"]
    expected = dict(images={k: v["files"][0] for k, v in images.items()},
                    versions={k: v["version"] for k, v in images.items()},
                    **{k: proof[k] for k in ("core", "suite", "package", "manifests")})
    order = list(reversed(gap.PEERS)) if corrected else list(gap.PEERS)
    require(same(plan["adapter"], expected) and plan["common"] == proof["results"]
            and plan["python"] == images["aiocoap"]["files"][1], "outage build mismatch")
    require(plan["order"] == order and plan.get("previous_seal") == previous
            and same(plan["profile"], gap.POLICY), "wrong outage plan or chain")
    observer = plan["observer_public"] if corrected else plan["observer"]
    require(re.fullmatch("[0-9a-f]{40}", observer) and re.fullmatch("[0-9a-f]{64}", plan["source"])
            and re.fullmatch("[0-9a-f]{64}", plan["readers"]["interruption"]), "missing reader identity")
    trials, end = {}, 0
    for i, (actor, pin) in enumerate(zip(order, seal["hashes"], strict=True)):
        doc = load(local(folder, actor + ".json"), pin)
        row = doc["row"]
        require(type(doc["index"]) is int and doc["index"] == i and doc["actor"] == actor
                and doc["image"] == row["sha256"] == expected["images"][actor]
                and end < doc["start"], "outage acquisition order or image mismatch")
        end = doc["end"]
        track(doc, owners, traces)
        span = windows(doc)
        # This acquisition writes a completed server record only after
        # collecting all sixteen blocks. A missing trace is not a loss.
        server = row["server"]
        require(server["blocks"] == 16 and len(server["datagrams"]) >= 32
                and len([p for p in server["datagrams"] if p["direction"] == "server-to-reference"]) >= 16,
                "incomplete outage server trace")
        client = client_result(row, corrected)
        grades = {role: gap.grade(row, role) for role in ("client", "server")}
        require(same(grades, row["grades"]), "outage grade mismatch")
        for role, grade in grades.items():
            obs = row[role]
            trials[actor, role] = dict(order=i + 1, sample=pin, datagrams=len(obs["datagrams"]),
                                        gap_ns=obs["gap_ns"], recovery_ns=obs["recovery_ns"],
                                        feasible_cut_span_ns=span, **grade, **(client if role == "client" else {}))
    return dict(seal=seal_pin, plan=seal["plan"], observer=observer, source=plan["source"],
                reader=plan["readers"]["interruption"], order=order,
                receiver="Ignore request M" if corrected else "Stop on request M"), trials


def join(rows, images, runs, soak):
    by_key = {}
    clean, recorded = set(), set()
    for i, row in enumerate(rows):
        c = row["cell"]
        require(type(c["id"]) is int and c["id"] == i, "changed register order")
        if c["disposition"] == "Recorded":
            recorded.add(i)
        if c["clean"] in ("PASS", "FAIL"):
            clean.add(i)
        profile = c["case"], c["role"]
        if profile not in PROFILES:
            continue
        key = (*profile, c["actor"])
        require(key not in by_key and not c["server"] and c["clean"] == "NOT TESTED" and i in recorded
                and c["version"] == images[c["actor"]]["version"].removeprefix("libcoap "),
                "wrong supplemental position")
        by_key[key] = i
    require(clean <= recorded and set(by_key) == {(*p, k) for p in PROFILES for k in gap.PEERS},
            "incomplete supplemental roster")
    require(len(runs) == 2 and all(set(run) == {(k, role) for k in gap.PEERS for role in ("client", "server")}
                                   for run in runs), "wrong outage run roster")
    require(soak["state"] == "COMPLETE" and set(soak["peers"]) == set(images)
            and soak["policy"]["id"] == "R-SERVER-1800", "missing server endurance evidence")
    checks = {}
    for (case, role, actor), i in by_key.items():
        if case == "R-INTERRUPTION":
            trials = [r[actor, role] for r in runs]
        else:
            peer = soak["peers"][actor]
            require(peer["image"] == images[actor]["files"][0]
                    and peer.get("child_image", peer["image"]) == peer["image"]
                    and peer["version"] == images[actor]["version"],
                    "different endurance image")
            trials = [dict(periods=soak["periods"], datagrams=peer["datagrams"],
                           worker_image=peer.get("child_image", peer["image"]), **peer["verdict"])]
        statuses = {trial["status"] for trial in trials}
        checks[str(i)] = dict(actor=actor, role=role, profile=case if case == "R-INTERRUPTION" else soak["policy"]["id"],
                              status=trials[0]["status"] if len(statuses) == 1 else "Mixed", trials=trials)
    outside = sorted(recorded - clean - set(by_key.values()))
    return dict(clean=len(clean), recorded=len(recorded), additional=len(checks),
                remaining=len(outside)), checks, outside


def verify(record, rebuild, args, load):
    import soak_report
    first, seal_a, second, seal_b, archive, capture, runner = args
    proof, builds = record["source_replay"], record["repeat"]["builds"]
    owners, traces = set(), set()
    runs, trials = [], []
    for folder, pin, previous in ((first, seal_a, None), (second, seal_b, seal_a)):
        metadata, observations = replay_run(Path(folder), pin, previous, builds, proof, owners, traces, load)
        runs.append(metadata)
        trials.append(observations)
    common = local(rebuild, "common-native/results.json")
    soak = soak_report.record(Path(archive), common, capture, runner)
    require(soak["suite"] == proof["suite"] and soak["coaptic"] == proof["core"]
            and soak["common"] == proof["results"] and soak["adapter"] == builds["images"]["aiocoap"]["files"][1],
            "endurance build mismatch")
    counts, checks, outside = join(record["register"]["rows"], builds["images"], trials, soak)
    return dict(scope=SCOPE, counts=counts, checks=checks, outside=outside, workers=len(owners),
                outage=dict(policy=gap.POLICY, runs=runs),
                endurance={k: soak[k] for k in ("capture", "policy", "runner", "drivers", "limits")})


def summary(result):
    n = result["counts"]
    return (f"Of {n['recorded']} recorded positions, {n['clean']} ran in the original clean run. "
            f"{n['additional']} more match these images in separate schedules. "
            f"{n['remaining']} recorded positions remain outside those studies. " + result["scope"])


def observation(trial):
    if "periods" in trial:
        return (f"{trial['periods']} periods, {trial['verified']} verified reads, "
                f"{trial['failures']} failures, {trial['abandoned']} abandoned downloads")
    phase = "restart elapsed" if "retries" in trial else "continuation elapsed"
    detail = f"Order {trial['order']}, gap {trial['gap_ns']} ns, {phase} {trial['recovery_ns']} ns"
    if "retries" in trial:
        restart = "stopped" if trial["restart_bytes"] is None else f"{trial['restart_bytes']} bytes"
        detail += f", discarded requests {len(trial['discard_ns'])}, retries {trial['retries']}, restart {restart}"
    return detail + (" · " + trial["reason"] if trial.get("reason") else "")


def markdown(result):
    lines = ["", "## Separate runs on matching images", "", summary(result), "",
             "In client tests the reference receiver would stop on a restart request with M set in A "
             "and ignore that bit in B. Both runs grade the sender strictly. Restart uses a fresh process.", "",
             "| Position | Endpoint | Role | Profile | Run | Status | Observation |", "|---|---|---|---|---|---|---|"]
    for key in sorted(result["checks"], key=int):
        check = result["checks"][key]
        for index, trial in enumerate(check["trials"]):
            name = "A" if index == 0 else "B"
            run = name if check["profile"] == "R-INTERRUPTION" else "Server"
            note = observation(trial).replace("|", " / ").replace("\n", " ")
            lines.append(f"| [{key}](index.html#cell-{key}) | "
                         f"{check['actor']} | {check['role']} | {check['profile']} | {run} | {trial['status']} | {note} |")
    lines.extend(["", "### Recorded outside both studies", "",
                  "These IDs have historical records. Neither the original clean run nor the supplemental "
                  "schedules establish a result for them here. See the position CSV for directions and actions.", "",
                  ", ".join(f"[{i}](index.html#cell-{i})" for i in result["outside"])])
    return lines
