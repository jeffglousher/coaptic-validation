"""Reconstruct client work and resource limits from the Windows R-CLIENT-1800 capture."""
from collections import Counter
from datetime import datetime
from hashlib import sha256
import json
from pathlib import Path

from client_soak import COUNT, NS, PEERS, PERIOD, POLICY, schedule, slots, sources
from replay import require
from soak_audit import sample, unpack
from stability_audit import p95
import wire

RUNNER = "12f07df64ba918e66e51bf5b8a7f70bf68ea0fe7"
CORE = "c4d74784f8b8f10dc37ab493b093b6e22ce46f46"
PLAN = "6f7683c02c4172adf2910d4323993755d88d693bebcbbe076580fadee69fcfb0"
VERSIONS = dict(zip(PEERS, ("0.0.10", "0.29.0", "3.6.0", "libcoap 4.3.5", "0.4.16")))
C_CONFIG = "88cc69764e6c5ae3b5f9d5920a885a791d132318c1204856d33dcb9c3b77330f"
C_ARCHIVE = "24a5a1e4a8bb7a3c5d4e1605d16316606868a03edbb93abcb8dce525ab40b5e8"


def port(ports, number):
    require(type(number) is int and 0 < number < 65536 and number not in ports,
            "invalid or shared socket")
    ports.add(number)


def sequence(*times):
    require(all(type(t) is int and t >= 0 for t in times)
            and all(a <= b for a, b in zip(times, times[1:])), "invalid monotonic sequence")


def exchange(op, phase, n, actor, seed, client, mids, dropped):
    require(set(op) == {"n","phase","start","rx","reply","send","end","result"}
            and type(op["n"]) is int and op["n"] == n and op["phase"] == phase, "changed schedule")
    packets = op["rx"]
    require(isinstance(packets, list) and len(packets) == (2 if phase == "drop" else 1),
            "unexpected request count")
    first = packets[0]
    raw = bytes.fromhex(first["hex"])
    message = wire.decode(raw)
    require(message.type == wire.CON and message.code == 1 and message.token and
            message.options == [(11, b"test")] and not message.body, "wrong control request")
    for packet in packets:
        require(set(packet) == {"at","port","hex"} and type(packet["port"]) is int
                and packet["port"] == client and packet["hex"] == raw.hex(),
                "request changed on retry or socket changed")
    previous = mids.get(message.mid)
    require(previous is None or first["at"]-previous >= POLICY["lifetime_ns"], "MID reused too soon")
    mids[message.mid] = first["at"]
    sequence(op["start"], first["at"], packets[-1]["at"], op["send"], op["end"])
    if phase == "drop":
        sequence(first["at"], dropped["at"], packets[1]["at"])
    require(op["end"] > op["send"], "early application receipt")
    # Independently rebuild the expected raw ACK, including its payload marker.
    body = sha256(seed + actor.encode("ascii") + n.to_bytes(4, "big") + raw).digest()[:16]
    expected = bytes([0x60 | len(message.token), 69]) + message.mid + message.token + b"\xff" + body
    require(op["reply"] == expected.hex() and op["result"] == f"RESULT {n} 69 {body.hex()}",
            "changed ACK or application result")
    return packets[-1]["at"] - first["at"]


def measure(record, actor, seed, ports, elapsed):
    require(set(record) == {"epochs","port","pid","exit","final","closed"}
            and type(record["exit"]) is int and record["exit"] == 0, "client interrupted or exit missing")
    require(len(record["epochs"]) == COUNT, "incomplete epoch set")
    port(ports, record["port"])
    client = None
    mids, memory, normal, retries, gaps, steady, burst, recovery = {}, [], [], [], [], [], [], []
    faults = Counter(late=0, slow=0, retry_late=0, retry_early=0)
    last, n = 0, 0
    for index, packed in enumerate(record["epochs"]):
        epoch = unpack(packed)
        offset = schedule(actor, index)
        require(set(epoch) == {"before","loss","after","reads"} and
                len(epoch["reads"]) == 27, "changed epoch")
        for key in ("before","loss","after"):
            snap = epoch[key]
            require(set(snap) == {"at","private","rss","peak_wset","cpu_seconds"}, "invalid sample")
            sample(snap, memory[-1] if memory else None)
            memory.append(snap)
        sequence(last, epoch["before"]["at"], epoch["reads"][0]["start"])
        sequence(offset, epoch["before"]["at"])
        for op, (second, phase) in zip(epoch["reads"], slots(), strict=True):
            n += 1
            if client is None:
                client = op["rx"][0]["port"]
                port(ports, client)
            gap = exchange(op, phase, n, actor, seed, client, mids, epoch["loss"])
            deadline = offset+second*NS
            sequence(max(last, deadline), op["start"])
            last = op["end"]
            duration = last-op["start"]
            faults["late"] += op["start"]-deadline > POLICY["slip_ns"]
            if phase == "drop":
                retries.append(duration)
                gaps.append(gap)
                faults["retry_early"] += gap < POLICY["min_retry_ns"]
                faults["retry_late"] += duration > POLICY["retry_ns"]
            else:
                normal.append(duration)
                {"steady":steady,"recovery":recovery,"burst":burst}[phase].append(duration)
                faults["slow"] += duration > POLICY["service_ns"]
        sequence(last, epoch["after"]["at"])
        last = epoch["after"]["at"]
    final = record["final"]
    sample(final, memory[-1])
    memory.append(final)
    require(set(final) == set(memory[0]), "invalid final sample")
    sequence(max(last, COUNT*PERIOD+schedule(actor, 0)), final["at"], record["closed"], elapsed)
    growth = max(s["private"] for s in memory[2:])-memory[2]["private"]
    first, end = p95(steady[:200]), p95(steady[-200:])
    faults["drift"] = int(abs(end-first) > POLICY["drift_ns"])
    faults["growth"] = int(growth > POLICY["growth_bytes"])
    require((n,len(retries),len(burst),len(recovery),len(steady)) == (1620,60,240,120,1200),
            "workload changed")
    return dict(status="FAIL" if any(faults.values()) else "PASS", verified=n, failures=0,
                retries=len(retries), recovered=len(recovery), steady=len(steady), burst=len(burst),
                faults=dict(faults), first_p95_ns=first, last_p95_ns=end, drift_ns=end-first,
                steady_p95_ns=p95(steady), burst_p95_ns=p95(burst), recovery_p95_ns=p95(recovery),
                ordinary_max_ns=max(normal), retry_max_ns=max(retries), retry_min_gap_ns=min(gaps),
                private_at_first_end=memory[2]["private"], peak_private_growth=growth,
                peak_rss=final["peak_wset"], cpu_seconds=final["cpu_seconds"]-memory[0]["cpu_seconds"],
                samples=len(memory), observed_ns=final["at"], useful_bytes=n*16)


def inspect(doc):
    plan = doc["plan"]
    source = plan["source"]
    require(plan["pilot"] is False and plan["policy"] == POLICY and doc["stable"] is True
            and source["dirty"] is False and source["core_dirty"] is False
            and source["versions"] == VERSIONS, "ineligible trial")
    seed = bytes.fromhex(doc["seed"])
    require(len(seed) == 32 and seed.hex() == doc["seed"] and
            sha256(seed).hexdigest() == plan["commitment"], "wrong challenge seed")
    elapsed = datetime.fromisoformat(doc["finished"])-datetime.fromisoformat(plan["started"])
    require(COUNT*30 <= elapsed.total_seconds() <= COUNT*30+30, "invalid campaign duration")
    records = doc["clients"]
    require(set(records) == set(PEERS), "wrong client set")
    pids = [r["pid"] for r in records.values()]
    require(len(set(pids)) == 5 and all(type(p) is int and p > 0 for p in pids), "repeated process")
    ports = set()
    return {k: measure(records[k], k, seed, ports, int(elapsed.total_seconds()*NS)) for k in PEERS}


def verify(doc):
    require(set(doc) == {"suite","core","c_config","c_archive","trial"} and doc["suite"] == RUNNER
            and doc["core"] == CORE and doc["c_config"] == C_CONFIG and doc["c_archive"] == C_ARCHIVE,
            "unknown build receipt")
    trial = doc["trial"]
    plan = trial["plan"]
    raw = (json.dumps(plan, indent=2)+"\n").encode()
    require(sha256(raw).hexdigest() == PLAN, "changed pre-run plan")
    source = plan["source"]
    require(source["suite"] == RUNNER and source["core"] == CORE and
            source["sources"] == sources(True), "changed source")
    return inspect(trial)


def collect(path):
    """Check local logs and all incremental journal entries before keeping the portable subset."""
    data = json.loads((path/"clients.json").read_bytes())
    require(data["plan"] == json.loads((path/"plan.json").read_bytes()), "plan changed after launch")
    for actor in PEERS:
        lines = (path/(actor+".jsonl")).read_text("ascii").splitlines()
        require([json.loads(line) for line in lines] == data["clients"][actor]["epochs"], "journal differs")
    for folder, digest in data["plan"]["source"]["logs"].items():
        require(folder in {"rust","c","go"} and
                sha256((path.parent/folder/"build.log").read_bytes()).hexdigest() == digest, "build log")
    config = (path.parent/"c/configure.log").read_bytes()
    require(C_ARCHIVE.encode() in config, "archive")
    doc = dict(suite=RUNNER, core=CORE, c_config=sha256(config).hexdigest(), c_archive=C_ARCHIVE, trial=data)
    return doc, verify(doc)


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=Path)
    parser.add_argument("--import-release", type=Path, metavar="NEW_RECORD")
    args = parser.parse_args()
    if args.import_release:
        doc, stats = collect(args.file)
        with args.import_release.open("x", encoding="utf8", newline="\n") as handle:
            json.dump(doc, handle, indent=2)
            handle.write("\n")
    else:
        stats = verify(json.loads(args.file.read_bytes()))
    print(json.dumps(stats, indent=2))
