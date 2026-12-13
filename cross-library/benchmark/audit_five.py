"""Independent reconstruction of the paced common-server receipts."""
import base64
from collections import defaultdict
from copy import deepcopy
import gzip
from hashlib import sha256
import io
import json
import math
from pathlib import Path
import statistics as stats
import sys

import five
from discovery import check_discovery
from replay import require
import wire

RUNNER = "6527df9c87dfbe10876e4ad4138dcb0b336ee958"
CORE = "72ef786a9b5ef310c33806b33c8f20236cb66834"
PREP = {"coaptic": "9b7d515de424f2378034113e9bf15a8610a6ec32",
        "coap-rs": "e6f7e4b2c97432c18802cf2018add89550cafaf2"}
# This release used the original collector. Never attribute a new build check to it.
ARCHIVED_COLLECTOR = "962f1aaa8989cc8b0364f321c0dc97d5df5e7f0acb3d820d30cf0b901285d876"
CLOCK = 1_000_000_000
TICK = 1 / 64  # Empirical grid of this Windows capture only.
PAGE = 4096
PEERS = five.PEERS


def load(section):
    require(section["encoding"] == "base64+gzip" and len(section["windows"]) < 8*1024**2, "encoding")
    with gzip.GzipFile(fileobj=io.BytesIO(base64.b64decode(section["windows"], validate=True))) as stream:
        data = stream.read(32*1024**2 + 1)
    require(len(data) <= 32*1024**2 and sha256(data).hexdigest() == section["sha256"], "receipt digest")
    return json.loads(data)


def collect(root):
    plan = json.loads((root/"plan.json").read_bytes())
    plan["finish"] = json.loads((root/"finish.json").read_bytes())
    files = sorted(root.glob("[0-9]*.json"))
    require([f.name for f in files] == [f"{i:03}.json" for i in range(len(plan["plan"]))], "file coverage")
    raw = b"[" + b",".join(f.read_bytes() for f in files) + b"]"
    return dict(**plan, encoding="base64+gzip", sha256=sha256(raw).hexdigest(),
                windows=base64.b64encode(gzip.compress(raw, mtime=0)).decode())


def pct(values, p):
    return sorted(values)[math.ceil(len(values)*p/100)-1]


def counters(row, cpus):
    result = {}
    require(type(cpus) is int and 0 < cpus <= 1024, "host")
    for role in ("server", "driver"):
        prev = None
        for phase in ("idle_start", "idle_end", "before", "after"):
            cpu, cycles, private, peak = row[phase][role]
            require(type(cpu) in (int, float) and math.isfinite(cpu) and cpu >= 0
                    and (cpu / TICK).is_integer()
                    and all(type(x) is int and 0 < x < (1 << 64) for x in (cycles, private, peak))
                    and private % PAGE == peak % PAGE == 0, "invalid counter")
            if prev:
                require(cpu >= prev[0] and cycles >= prev[1] and peak >= prev[2], "counter regression")
            prev = cpu, cycles, peak
        for start, end, length in (("idle_start", "idle_end", "idle_ns"), ("before", "after", "elapsed_ns")):
            a, b = row[start][role], row[end][role]
            require(0 <= b[0]-a[0] <= cpus*row[length]/CLOCK + 0.03125, "impossible CPU")
        a, b = row["before"][role], row["after"][role]
        require(b[1] > a[1], "stopped counter")
        result[role] = (b[0]-a[0], b[1]-a[1])
    return result


def group(trace, case, width, group_id, start, previous):
    """Rebuild the issued MID and token sequence and replay by barrier and lane."""
    blocks = {"P-BLOCK2": 16, "R-DUPLICATE": 2}.get(case, 1)
    require(len(trace) == width*blocks, "wrong packet count")
    first, last, validators = {}, {}, {}
    size = 0
    for block in range(blocks):
        part = trace[block*width:(block+1)*width]
        require(sorted(t[0] for t in part) == list(range(width)), "missing socket")
        sends = [s for _, s, _, _ in sorted(part)]
        require(sends == sorted(sends) and sends[0] >= max(start, previous), "dispatch order")
        previous = sends[-1]
        for lane, sent, finished, encoded in part:
            require(type(lane) is type(sent) is type(finished) is int and previous <= finished
                    and finished > sent, "clock or socket")
            previous = finished
            first.setdefault(lane, sent)
            last[lane] = finished
            index = 1 + group_id*64 + 16*lane + (0 if case == "R-DUPLICATE" else block)
            tag = index.to_bytes(2, "big")
            raw = bytes.fromhex(encoded)
            require(len(raw) <= 1472 and encoded == raw.hex(), "size or encoding")
            size += len(raw)
            msg = wire.decode(raw)
            require(msg.type == wire.ACK and msg.mid == msg.token == tag
                    and msg.code == (132 if case == "P-MISSING" else 69), "correlation or code")
            require(all(n in (4, 12, 23, 28) for n, _ in msg.options), "unexpected options")
            if case == "P-BLOCK2":
                require(wire.block2(msg) == (block, block < 15, 2)
                        and msg.body == wire.LARGE_BODY[block*64:(block+1)*64], "wrong representation")
                opts = [(n, v) for n, v in msg.options if n != 23]
                require([n for n, v in opts] in ([4, 12], [4, 12, 28])
                        and 1 <= len(opts[0][1]) <= 8 and opts[1][1] == b"*"
                        and (len(opts) == 2 or opts[2][1] == b"\x04\x00")
                        and validators.setdefault(lane, opts) == opts, "metadata drift")
            elif case == "P-DISCOVERY":
                check_discovery(msg)
            elif case == "P-MISSING":
                block_info = wire.block2(msg, required=False)
                require(block_info is None or (block_info[:2] == (0, False) and
                        len(msg.body) <= 16 << block_info[2]), "fragmented 4.04")
            else:
                require(msg.options in ([], [(12, b"")], [(12, b"*")]) and
                        msg.body == (b"nested" if case == "P-PATH" else b"qualification")
                        and validators.setdefault(lane, raw) == raw, "invalid or changed reply")
    require(previous-min(first.values()) <= five.POLICY["timeout_ns"], "group deadline")
    return first, last, size, previous


def window(row, spec, inputs):
    _, workload, key = spec
    case, width, rate = five.CASES[workload]
    require(row["spec"] == spec and row["binary"] == inputs["hashes"][key], "incorrect label or binary")
    require(row["status"] == "complete" and "error" not in row, "incomplete data cannot enter comparison")
    ports = [row["server_port"], *row["ports"]]
    require(len(ports) == len(set(ports)) == width + 1 and all(type(p) is int and 0 < p < 65536
            for p in ports), "endpoint identity")
    warm = five.POLICY["warmup_groups"]
    require(len(row["warm"]) == warm and len(row["groups"]) == rate
            and type(row["idle_ns"]) is int and row["idle_ns"] >= five.POLICY["idle_ns"]
            and type(row["elapsed_ns"]) is int and row["elapsed_ns"] >= CLOCK, "invalid schedule")
    time = row["idle_ns"]
    for i, packets in enumerate(row["warm"]):
        *_, time = group(packets, case, width, i, 0, time)
    service, scheduled, slip, ends, replies, time = [], [], [], [], 0, 0
    period = CLOCK//rate
    for i, packets in enumerate(row["groups"]):
        start = i*period
        sent, received, size, time = group(packets, case, width, i+warm, start, time)
        ends.append(time-start)
        replies += size
        for lane in range(width):
            service.append(received[lane]-sent[lane])
            scheduled.append(received[lane]-start)
            slip.append(sent[lane]-start)
    require(time <= row["elapsed_ns"] <= max(time, CLOCK)+100_000_000, "wrong gate duration")
    usage = counters(row, inputs["cpus"])
    n = len(service)
    result = dict(n=n, groups=len(ends), planned=pct(scheduled, 95)/1000,
                  slip=pct(slip, 95)/1000, worst=max(scheduled)/1000,
                  idle_ticks=round((row["idle_end"]["server"][0]-row["idle_start"]["server"][0])/TICK),
                  group_misses=sum(t >= period for t in ends), group_p99=pct(ends, 99)/1000, hz=n*CLOCK/row["elapsed_ns"], p50=stats.median(service)/1000,
                  p95=pct(service, 95)/1000, p99=pct(service, 99)/1000,
                  jitter=(pct(service, 99)-stats.median(service))/1000,
                  scheduled=pct(scheduled, 99)/1000, misses=sum(t >= period for t in scheduled),
                  late=sum(t >= period for t in slip), wire=replies/n,
                  idle=(row["idle_end"]["server"][0]-row["idle_start"]["server"][0])*1e3*CLOCK/row["idle_ns"],
                  rss=row["after"]["server"][3]/1048576, private=row["after"]["server"][2]/1048576)
    for role, (cpu, cycles) in usage.items():
        result[role+"_ticks"] = round(cpu/TICK)
        result[role+"_cpu"] = cpu*1e6/n
        result[role+"_cycles"] = cycles/n
    return result


def archived_sources():
    # The Windows cycle-counter dependency predates passive UDP readiness.
    # These adapters signal readiness independently via stdout.
    return {**five.sources(), "../../tools/benchmark/native_diagnostic.py":
            "a74eb232670033b9bab8fc413abeea34c22452c6b481e2cd0e9fd83c0de9d197"}


def verify(record):
    section = record["five_server"]
    require(sha256(json.dumps(section, sort_keys=True).encode()).hexdigest() ==
            "5d9bfd13567da23c5962c70857bcd8655dd1f28ac263180514a3ad9a252a3f39", "changed five-server acquisition")
    common = record["candidate_common"]["implementations"]
    inputs = section["inputs"]
    require(inputs == section["finish"] and inputs["sources"] == {**archived_sources(), "five.py": ARCHIVED_COLLECTOR}
            and inputs["core"] == CORE and inputs["suite"] == RUNNER and section["preparation"] == PREP
            and inputs["versions"] == {k: common[k]["observed_version"] for k in PEERS}
            and len(set(inputs["hashes"].values())) == len(PEERS)
            and section["policy"] == five.POLICY and section["plan"] == list(five.plan()), "recipe mismatch")
    require(inputs["hashes"]["coap-rs"] == "92b4cb576d84bbd9c175537c7d81ab366212cd5002d8c12688ad724e83ce652d"
            and inputs["hashes"]["coaptic"] == "dcf82568a0c2c44bbf12488054c129f12c5d06157b05a91209465409bfc16c48",
            "wrong optimized Rust servers")
    for key in ("go-coap", "libcoap", "aiocoap"):
        require(inputs["hashes"][key] == common[key]["executable_sha256"], "wrong retained peer")
    for role, names in (("coaptic", {"coaptic-udp", "coaptic"}), ("peer", {"coap", "coap-rs-peer"})):
        artifacts = inputs["rust"][role]
        require(set(artifacts) == names and all(v["fresh"] is False and v["profile"]["opt_level"] == "3"
                and v["profile"]["test"] is False for v in artifacts.values()), "wrong optimization")
    groups = defaultdict(lambda: defaultdict(list))
    seen = set()
    for i, (row, spec) in enumerate(zip(load(section), section["plan"], strict=True)):
        signature = sha256(json.dumps(row["groups"]).encode()).digest()
        require(signature not in seen, "reused observation")
        seen.add(signature)
        groups[spec[1]][spec[2]].append(dict(index=i, **window(row, spec, inputs)))
    require(len(seen) == 200 and all(len(g[k]) == 5 for g in groups.values() for k in PEERS), "coverage")
    return groups


def controls(record):
    result = verify(record)
    sec = record["five_server"]
    rows = load(sec)

    def reject(i, change):
        sample = deepcopy(rows[i])
        change(sample)
        try:
            window(sample, sec["plan"][i], sec["inputs"])
        except (ValueError, wire.Mismatch, AssertionError):
            return
        raise AssertionError("false pass")

    def flip(at):
        return lambda r: r["groups"][0][0].__setitem__(3, at(r["groups"][0][0][3]))

    for mutate in (lambda r: r.update(status="incomplete"), lambda r: r["groups"].pop(),
                   lambda r: r.update(binary="0"*64), lambda r: r["warm"].pop(),
                   lambda r: r["after"]["server"].__setitem__(0, 1e6),
                   lambda r: r["after"]["driver"].__setitem__(1, r["before"]["driver"][1]),
                   lambda r: r["groups"][1][0].__setitem__(1, 0),
                   lambda r: r.update(elapsed_ns=99*CLOCK),
                   lambda r: r["after"]["server"].__setitem__(1, 10**70),
                   lambda r: r["after"]["driver"].__setitem__(2, 1),
                   lambda r: r["after"]["server"].__setitem__(0, r["before"]["server"][0]+1e-7),
                   flip(lambda v: v[:4]+"ffff"+v[8:]), flip(lambda v: v[:8]+"ffff"+v[12:])):
        reject(0, mutate)
    reject(10, flip(lambda v: v[:12]+"d10a10"))
    reject(10, flip(lambda v: v[:12]+"d10a08ff"+"ab"*16))
    reject(20, lambda r: r["groups"][0].pop())
    reject(25, lambda r: r["groups"][0][1].__setitem__(0, r["groups"][0][0][0]))
    reject(30, flip(lambda v: v[:-2]+"ab"))
    reject(35, lambda r: r["ports"].__setitem__(1, r["ports"][0]))
    print("Reconstructed 200 windows. Rejected 19 mutations.")
    return result


if __name__ == "__main__":
    controls(json.loads(Path(sys.argv[1]).read_bytes()))
