"""Apply the retained Block2 receiver experiment to the clean five-build run."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sys

import block2_receiver as receiver
import fresh_campaign as campaign
import fresh_provenance as pins
import fresh_sources as src
from replay import require

REVIEWED = "daf121a96bf810a70c88a647eb70c4f82880721203762a9e3fd81deb6ba6ee9d"
DRIVER = "97182e68320d9455b81a1faf5632754f9ec87b05a49714e55421d9b05915428a"
ORDER = ("coaptic", "libcoap", "go-coap", "coap-rs", "aiocoap")
POLICY = dict(receiver.POLICY, also="7959#section-2.2",
              seed="Control and probe MID 0x1240+n, token 0x3a80+n. Only option 23 at n=1 differs.",
              attempts=1, servers=list(ORDER), max_bytes=256*1024,
              attribution="A failed control blocks the inference. A failure before the changed bit "
              "is partial. No client credit and no substitution for the failed pair or planned drop.")
EXECUTE = """import block2_receiver as r,json,sys
cmd=json.loads(sys.argv[1])
print(json.dumps(r.arm(cmd, sys.argv[2]=="probe")))
"""


def record_intervals(clocks, signature):
    # Exact bodies and MIDs repeat by design. Reject suspicious copied
    # timings for evidence review, without assigning an endpoint failure.
    require(signature not in clocks, "copied observation")
    for old in clocks:
        length = min(len(old), len(signature))
        if length >= 8:
            same = sum(left == right for left, right in zip(old, signature))
            require(4*same < 3*length, "copied receiver timings")
    clocks.add(signature)


def check(rows):
    require([r["actor"] for r in rows] == list(ORDER), "wrong receiver schedule")
    clocks = set()
    for row in rows:
        arms = row["arms"]
        require(len(arms) == 2, "missing receiver arm")
        for expected, arm in zip((False, True), arms, strict=True):
            require(arm["probe"] is expected and set(arm) == {"probe", "events", "status", "reason"},
                    "wrong probe")
            for event in arm["events"]:
                raw = event["rx"]
                require(set(event) == {"tx", "rx", "ns"} and
                        (raw is None or re.fullmatch(r"(?:[a-f0-9]{2})*", raw)), "noncanonical reception")
            signature = tuple(e["ns"] for e in arm["events"])
            record_intervals(clocks, signature)
            require(receiver.grade(arm, expected) == (arm["status"], arm["reason"]), "wrong receiver verdict")
        require(row["status"] == receiver.verdict(arms), "wrong receiver inference")


def policy(stage, proof):
    files = ("benchmark.py", "wire.py", "block2_receiver.py")
    base = stage/"suite/cross-library/benchmark"
    source = {k: pins.code_hash(base/k) for k in files}
    require(source == {k: pins.code_hash(src.HERE/k) for k in files}, "receiver code changed")
    return dict(common=pins.RECEIPT, proof=proof, policy=POLICY, source=source,
                script=pins.code_hash(Path(__file__)))


def collect(stage):
    common = campaign.verify(stage, pins.RECEIPT)
    root, exe, env, proof = campaign.context(stage)
    require(proof == common["proof"], "changed build set")
    observer = src.run(src.SUITE, "git", "rev-parse", "HEAD")
    src.clean(src.SUITE, observer)
    record = policy(stage, proof)
    target = stage/"receiver"
    target.mkdir()
    src.save(target/"plan.json", dict(record, observer=observer))
    commands = src.read(stage/"common-native/results.json")["implementations"]
    rows = []
    for name in ORDER:
        cmd = commands[name]["command"]
        arms = []
        for mode in ("control", "probe"):
            text = src.run(root, exe, "-B", "-c", EXECUTE, json.dumps(cmd), mode, env=env, timeout=50)
            arm = json.loads(text)
            src.save(target/(name+"-"+mode+".json"), arm)
            arms.append(arm)
        rows.append(dict(actor=name, arms=arms, status=receiver.verdict(arms)))
        print(name, rows[-1]["status"], flush=True)
    check(rows)
    require(campaign.context(stage)[3] == proof, "images changed during test")
    src.clean(src.SUITE, observer)
    src.save(target/"record.json", dict(record, observer=observer, rows=rows,
                                      finished=datetime.now(timezone.utc).isoformat()))
    path = target/"record.json"
    require(path.stat().st_size <= POLICY["max_bytes"], "receiver budget exceeded")
    print("Retain separately", src.digest(path))
    return int(any(r["status"] != "PASS" for r in rows))


def review(stage, proof, expected):
    target = stage/"receiver"
    path = target/"record.json"
    require(path.stat().st_size <= POLICY["max_bytes"] and src.digest(path) == expected,
            "changed receiver record")
    doc = src.read(path)
    wanted = policy(stage, proof)
    if expected == REVIEWED:
        wanted["script"] = DRIVER
    require({k: doc[k] for k in wanted} == wanted and src.read(target/"plan.json") ==
            dict(wanted, observer=doc["observer"]), "wrong receiver policy or inputs")
    check(doc["rows"])
    for row in doc["rows"]:
        for arm, mode in zip(row["arms"], ("control", "probe"), strict=True):
            require(src.read(target/(row["actor"]+"-"+mode+".json")) == arm, "changed arm")
    return doc


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", type=Path)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--capture", action="store_true")
    mode.add_argument("--verify", metavar="SHA256")
    args = parser.parse_args()
    path = args.stage.resolve()
    if args.capture:
        sys.exit(collect(path))
    record = review(path, campaign.verify(path, pins.RECEIPT)["proof"], args.verify)
    print({r["actor"]: r["status"] for r in record["rows"]})
