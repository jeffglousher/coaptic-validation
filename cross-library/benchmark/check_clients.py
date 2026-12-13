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

PREVIOUS = "12f07df64ba918e66e51bf5b8a7f70bf68ea0fe7"
CORE = "c4d74784f8b8f10dc37ab493b093b6e22ce46f46"
RUNNER = "bcf9213021dc66fc960866510d70806e7bd1c54c"
PLAN = "2aedeec5e9c0ddd0d86b1d009d35833d7b5ed5b7db7da8404c09db143fd5cd31"
PYTHON = "7ca24f26d6e3f463419ee4f537ddd3acd312c38fe45e678cce08572f26a8bd1a"
PROBE = "66e41f4ca23bbb9e64c3047b19f2849ba42ac013f1b8d8211eec954e31551c86"
OLD_PLAN = "6f7683c02c4172adf2910d4323993755d88d693bebcbbe076580fadee69fcfb0"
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
    series = []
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
        earlier = faults.copy()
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
        series.append(dict(epoch=index+1, steady_p95_ns=p95(steady[-20:]),
                           max_burst_ns=max(burst[-4:]), retry_ns=retries[-1],
                           retry_gap_ns=gaps[-1], max_recovery_ns=max(recovery[-2:]),
                           end_private=epoch["after"]["private"], faults=dict(faults-earlier)))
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
                samples=len(memory), epochs=series, observed_ns=final["at"], useful_bytes=n*16)


def file_hash(obj):
    return sha256((json.dumps(obj, indent=2)+"\n").encode()).hexdigest()


def owners(doc):
    """Bind the samples to the process that owns each client socket, including the venv child."""
    bindings = doc["bindings"]
    require(set(bindings) == set(PEERS), "missing worker")
    workers = set()
    prior = [PERIOD*i+12_500_000_000 for i in range(COUNT)]
    for actor in PEERS:
        entry = bindings[actor]
        client = doc["clients"][actor]
        python = actor == "aiocoap"
        require(set(entry) == {"launcher","worker","image","checks"} and
                type(entry["launcher"]) is int and entry["launcher"] == client["pid"]
                and type(entry["worker"]) is int and entry["worker"] > 0 and
                entry["worker"] not in workers, "ambiguous PID")
        workers.add(entry["worker"])
        if python:
            require(entry["image"] == PYTHON and
                    all(entry["worker"] != r["pid"] for r in doc["clients"].values()),
                    "expected interpreter distinct from launcher")
        else:
            require(entry["image"] == doc["plan"]["source"]["binaries"][actor] and
                    entry["worker"] == entry["launcher"], "wrong native process")
        require(len(entry["checks"]) == COUNT, "missing ownership checks")
        previous = None
        for i, (check, packed) in enumerate(zip(entry["checks"],client["epochs"],strict=True)):
            epoch = unpack(packed)
            keys = {"pid","port","at"} | ({"launcher"} if python else set())
            require(set(check) == keys and type(check["pid"]) is type(check["port"]) is int and
                    check["pid"] == entry["worker"] and
                    check["port"] == epoch["reads"][0]["rx"][0]["port"], "wrong UDP owner")
            sequence(epoch["before"]["at"], prior[i], check["at"], epoch["after"]["at"])
            # The supervisor checks peers in order. An observation in the
            # recovery phase cannot substantiate ownership during steady work.
            sequence(check["at"], PERIOD*i+14*NS)
            prior[i] = check["at"]
            if python:
                parent = check["launcher"]
                require(set(parent) == set(epoch["before"]), "invalid launcher sample")
                sample(parent, previous)
                sequence(check["at"], parent["at"], PERIOD*i+14*NS, epoch["after"]["at"])
                previous = parent


def first_control(doc, probe):
    require(file_hash(probe) == PROBE and probe["origin"] == doc["plan"]["origin"],
            "wrong attribution control")
    for actor, row in probe["rows"].items():
        record = doc["clients"][actor]
        parent = row["processes"][0]
        require(row["port"] == unpack(record["epochs"][0])["reads"][0]["rx"][0]["port"] and
                parent["pid"] == record["pid"] and parent["executable"] ==
                doc["plan"]["source"]["binaries"][actor], "wrong PID in control")
        sequence(0, probe["at"], record["closed"])
        if actor == "aiocoap":
            worker = row["processes"][1]
            require(parent["port_owned"] is False and worker["port_owned"] is True and
                    worker["executable"] == PYTHON and worker["ppid"] == parent["pid"],
                    "missing launcher counterexample")
        else:
            require(parent["port_owned"] is True, "unexpected native owner")


def _metrics(doc):
    plan = doc["plan"]
    source = plan["source"]
    require(plan["pilot"] is False and plan["policy"] == POLICY and doc["stable"] is True
            and source["dirty"] is False and source["core_dirty"] is False
            and source["versions"] == VERSIONS, "ineligible trial")
    seed = bytes.fromhex(doc["seed"])
    require(len(seed) == 32 and seed.hex() == doc["seed"] and
            sha256(seed).hexdigest() == plan["commitment"], "wrong challenge seed")
    elapsed = datetime.fromisoformat(doc["finished"])-datetime.fromisoformat(plan["started"])
    require(elapsed.total_seconds() >= COUNT*30, "invalid campaign duration")
    records = doc["clients"]
    require(set(records) == set(PEERS), "wrong client set")
    pids = [r["pid"] for r in records.values()]
    require(len(set(pids)) == 5 and all(type(p) is int and p > 0 for p in pids), "repeated process")
    ports = set()
    return {k: measure(records[k], k, seed, ports, int(elapsed.total_seconds()*NS)) for k in PEERS}


def verify(doc):
    previous = doc["suite"] == PREVIOUS
    expected = {"suite","core","c_config","c_archive","trial"} | ({"probe"} if previous else set())
    require(set(doc) == expected and doc["suite"] in (RUNNER, PREVIOUS)
            and doc["core"] == CORE and doc["c_config"] == C_CONFIG and doc["c_archive"] == C_ARCHIVE,
            "unknown build receipt")
    trial = doc["trial"]
    plan = trial["plan"]
    keys = {"plan","clients","seed","finished","stable"} | (set() if previous else {"bindings"})
    require(set(trial) == keys, "unknown trial fields or monitor fault")
    require(file_hash(plan) == (OLD_PLAN if previous else PLAN), "changed pre-run plan")
    source = plan["source"]
    require(source["suite"] == doc["suite"] and source["core"] == CORE and
            source["sources"] == sources(True), "changed source")
    if previous:
        first_control(trial, doc["probe"])
    else:
        supervisor = Path(__file__).with_name("worker_soak.py").read_bytes().replace(b"\r\n", b"\n")
        require(sha256(supervisor).hexdigest() == plan["supervisor"], "changed supervisor")
        owners(trial)
    stats = _metrics(trial)
    if previous:
        # Preserve wire/timing observations, never count redirector counters as Python work.
        row = stats["aiocoap"]
        for k in ("peak_private_growth","private_at_first_end","peak_rss","cpu_seconds","samples"):
            del row[k]
        for point in row["epochs"]:
            del point["end_private"]
        del row["faults"]["growth"]
        row["status"] = "FAIL" if any(row["faults"].values()) else "NOT TESTED"
        row["invalid_resource_sample"] = "Launcher did not own UDP socket"
    else:
        for actor, row in stats.items():
            checks = trial["bindings"][actor]["checks"]
            row["owner_checks"] = len(checks)
            row["owner_max_slip_ns"] = max(
                check["at"] - (i*PERIOD + 12_500_000_000) for i, check in enumerate(checks))
            if actor == "aiocoap":
                row["separate_launcher_peak_private"] = max(c["launcher"]["private"] for c in checks)
    return stats


def collect(path):
    """Check local logs and all incremental journal entries before keeping the portable subset."""
    data = json.loads((path/"clients.json").read_bytes())
    require(file_hash(data)==sha256((path/"clients.json").read_bytes()).hexdigest(),
            "non-canonical raw capture")
    require(data["plan"] == json.loads((path/"plan.json").read_bytes()), "plan changed after launch")
    for actor in PEERS:
        lines = (path/(actor+".jsonl")).read_text("ascii").splitlines()
        require([json.loads(line) for line in lines] == data["clients"][actor]["epochs"], "journal differs")
    for folder, digest in data["plan"]["source"]["logs"].items():
        require(folder in {"rust","c","go"} and
                sha256((path.parent/folder/"build.log").read_bytes()).hexdigest() == digest, "build log")
    config = (path.parent/"c/configure.log").read_bytes()
    require(C_ARCHIVE in config.decode("utf-16"), "archive")
    doc = dict(suite=data["plan"]["source"]["suite"], core=CORE,
               c_config=sha256(config).hexdigest(), c_archive=C_ARCHIVE, trial=data)
    if doc["suite"] == PREVIOUS:
        doc["probe"] = json.loads((path/"port-ownership.json").read_bytes())
    return doc, verify(doc)


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=Path)
    parser.add_argument("--import-release", type=Path, metavar="NEW_RECORD")
    parser.add_argument("--sha256", required=True, help="independently recorded raw or portable hash")
    args = parser.parse_args()
    source = args.file/"clients.json" if args.import_release else args.file
    require(sha256(source.read_bytes().replace(b"\r\n",b"\n")).hexdigest() == args.sha256,
            "different acquisition")
    if args.import_release:
        doc, stats = collect(args.file)
        with args.import_release.open("x", encoding="utf8", newline="\n") as handle:
            json.dump(doc, handle, indent=2)
            handle.write("\n")
    else:
        stats = verify(json.loads(args.file.read_bytes()))
    for metrics in stats.values():
        metrics.pop("epochs")
    print(json.dumps(stats, indent=2))
