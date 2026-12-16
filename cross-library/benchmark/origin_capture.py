"""Bounded loopback capture and replay of origin-server message handling."""
import argparse
from collections import Counter
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import re
import select
import sys
from time import monotonic_ns

import benchmark
import fresh_sources as src
import origin_oracle as rules
import pace_protocol as clean
import pace_replay
from replay import require
import wire


def utc():
    return datetime.now(timezone.utc).isoformat()


def encoded(data):
    return json.dumps(data, sort_keys=True, separators=(",",":"), allow_nan=False).encode()


def code_hashes():
    files = [Path(__file__), *(Path(m.__file__) for m in
             (rules, benchmark, wire, clean, src, clean.pins, clean.fresh_campaign,
              clean.fresh_campaign.build, pace_replay, sys.modules["replay"]))]
    return {p.name:clean.pins.code_hash(p) for p in files}


def identities(stage):
    commands, env, proof = clean.identity(stage)
    for key in ("PYTHONPATH", "PYTHONNOUSERSITE", "PYTHONDONTWRITEBYTECODE", "PYTHONUTF8"):
        os.environ[key] = env[key]
    info = dict(policy=rules.POLICY, schedule=rules.schedule(), proof=proof, receipt=clean.pins.RECEIPT,
                observer=src.run(src.SUITE, "git", "rev-parse", "HEAD"),
                sources=code_hashes(), launcher=src.digest(Path(sys.executable)),
                python=sys.version, host=platform.platform())
    return commands, info


def capture(sock, peer, base, spec, pos):
    packet = rules.challenge(spec["index"], pos)
    event = dict(case=spec["order"][pos], tx=packet.hex(), rx=[])
    require(not select.select([sock], [], [], 0)[0], "unassigned inter-case traffic")
    require(sock.sendto(packet, peer) == len(packet), "short send")
    start = monotonic_ns()
    event["start"] = start-base
    while True:
        remaining = start+rules.NS-monotonic_ns()
        if remaining <= 0:
            break
        if not select.select([sock], [], [], remaining/rules.NS)[0]:
            continue
        raw, addr = sock.recvfrom(rules.POLICY["max_response"]+1)
        stamp = monotonic_ns()-base
        require(len(event["rx"]) < rules.POLICY["max_arrivals"] and len(raw) <= rules.POLICY["max_response"],
                "traffic bound exceeded")
        require(addr == peer, "unexpected peer address")
        ack = rules.ack_for(raw, packet[4:4+(packet[0]&15)])
        if ack:
            require(sock.sendto(ack, peer) == len(ack), "short reference ACK")
        event["rx"].append(dict(ns=stamp, source_match=addr == peer, data=raw.hex(), ack=ack.hex()))
    event["end"] = monotonic_ns()-base
    return event


def collect(stage, out, preflight):
    commands, plan = identities(stage)
    src.clean(src.SUITE, plan["observer"])
    require(not out.exists(), "use a new output folder")
    check_plan(plan)
    if preflight:
        print("Verified input identities", plan["observer"], len(plan["schedule"])*len(rules.CASES))
        return
    out.mkdir()
    src.save(out/"plan.json",plan)
    digests = []
    for spec in plan["schedule"]:
        name = spec["actor"]
        diag = {}
        data = dict(spec=spec, image=plan["proof"]["images"][name], started=utc(), events=[])
        path = out/f'{spec["index"]:02}.json'
        try:
            with benchmark.server(commands[name], diag, include_pid=True) as (port, pid), benchmark.datagram_socket() as sock:
                base = monotonic_ns()
                data.update(pid=pid, server_port=port, client_port=sock.getsockname()[1])
                for pos in range(len(spec["order"])):
                    data["events"].append(capture(sock, (benchmark.LOOPBACK, port), base, spec, pos))
                require(not select.select([sock], [], [], 0)[0], "unexpected trailing datagram")
            data.update(finished=utc(), diagnostics=diag, result=rules.grade(spec, data["events"]))
            verify_run(spec, plan, data)
        finally:
            src.save(path,data)
        digests.append(src.digest(path))
        print(name, spec["turn"], dict(Counter(v["verdict"] for v in data["result"])), flush=True)
    require(identities(stage)[1] == plan, "changed build or driver")
    src.clean(src.SUITE, plan["observer"])
    src.save(out/"finish.json",dict(plan=src.digest(out/"plan.json"), runs=digests, finished=utc()))
    digest = src.digest(out/"finish.json")
    review(out, digest)
    print("Retain separately",digest)


def check_plan(plan):
    require(encoded(plan["policy"]) == encoded(rules.POLICY)
            and encoded(plan["schedule"]) == encoded(rules.schedule()), "different policy or schedule")
    require(plan.get("sources") == code_hashes() and re.fullmatch("[0-9a-f]{64}",plan.get("launcher",""))
            and plan["launcher"] != "0"*64 and plan.get("host") and plan.get("python")
            and plan.get("observer") != "0"*40, "missing or changed collector identity")
    require(sha256(encoded(plan["proof"])).hexdigest() == pace_replay.PROOF
            and plan["receipt"] == clean.pins.RECEIPT and re.fullmatch("[0-9a-f]{40}",plan["observer"]),
            "unknown server images or observer")


def verify_run(spec, plan, data):
    require(encoded(spec) == encoded(data["spec"]) and data["image"] == plan["proof"]["images"][spec["actor"]],
            "wrong run identity")
    require(all(type(data[k]) is int and 0 < data[k] < 65536 for k in ("server_port", "client_port"))
            and data["server_port"] != data["client_port"] and type(data["pid"]) is int and data["pid"]>0,
            "invalid process or ports")
    require(data["events"], "missing all challenges")
    require(not set(data["diagnostics"])-{"server_stderr"}, "unexpected process observation")
    elapsed = (pace_replay.utc(data["finished"])-pace_replay.utc(data["started"])).total_seconds()
    require(elapsed+.01 >= data["events"][-1]["end"]/rules.NS, "impossible process duration")
    require(encoded(rules.grade(spec, data["events"])) == encoded(data["result"]), "unreproduced grades")


def review(folder, digest):
    names = {"plan.json", "finish.json"} | {f'{s["index"]:02}.json' for s in rules.schedule()}
    require({p.name for p in folder.iterdir()} == names
            and sum((folder/name).stat().st_size for name in names) <= rules.POLICY["budget_bytes"], "unexpected evidence")
    require(src.digest(folder/"finish.json") == digest, "untrusted receipt")
    finish = src.read(folder/"finish.json")
    require(src.digest(folder/"plan.json") == finish["plan"], "changed schedule")
    plan = src.read(folder/"plan.json")
    check_plan(plan)
    runs = []
    for spec, pin in zip(rules.schedule(),finish["runs"],strict=True):
        path = folder/f'{spec["index"]:02}.json'
        require(src.digest(path) == pin, "changed capture")
        data = src.read(path)
        verify_run(spec,plan,data)
        if runs:
            require(pace_replay.utc(runs[-1]["finished"]) <= pace_replay.utc(data["started"]), "overlapping runs")
        runs.append(data)
    require(pace_replay.utc(runs[-1]["finished"]) <= pace_replay.utc(finish["finished"]), "premature finish")
    return dict(plan=plan, runs=runs, finish=finish, sha256=digest)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("folder", type=Path)
    mode = cli.add_mutually_exclusive_group(required=True)
    mode.add_argument("--stage", type=Path)
    mode.add_argument("--verify")
    cli.add_argument("--preflight", action="store_true")
    args = cli.parse_args()
    if args.verify:
        result = review(args.folder, args.verify)
        print(Counter(row["verdict"] for run in result["runs"] for row in run["result"]))
    else:
        collect(args.stage.resolve(), args.folder.resolve(), args.preflight)
