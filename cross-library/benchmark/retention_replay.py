"""Verify sealed process-retention evidence without running a server or a decoder."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re
import struct

import deadline_stages
import pace_replay as base
from pace_replay import integer, same, utc, ROLES
import retention_policy as policy
from retention_policy import p, WIDTH
from replay import require

SLOTS = 64+16384
MEMORY = ("private", "rss")
HASH = re.compile("[0-9a-f]{64}")


def digest(data):
    return sha256(data).hexdigest()


def check_plan(plan):
    info = plan["inputs"]
    base.validate_plan(dict(inputs=info, policy=p.POLICY, schedule=p.schedule()))
    files = ("discovery_roles.py", "pace_replay.py", "replay.py", "retention_capture.py", "retention_policy.py")
    required = {name:p.pins.code_hash(Path(__file__).with_name(name)) for name in files}
    require(same(plan["schedule"], policy.schedule()) and same(plan["policy"], policy.POLICY)
            and plan["sources"] == required and integer(plan["seed"], 1, 65535)
            and info["system"].startswith("Windows-") and HASH.fullmatch(info["launcher"])
            and all(info[key] for key in ("cpu", "psutil", "python")), "unmatched retention setup")


def decode(trace, slot, seed, window, port):
    offset = 0
    while offset < len(trace):
        require(len(trace)-offset >= 29, "truncated header")
        sent, received, verified, lane, sender, size = struct.unpack_from("<QQQHHB", trace, offset)
        offset += 29
        data = trace[offset:offset+size]
        offset += size
        require(sender == port and lane < SLOTS and size in (22,23,24) and len(data) == size,
                "invalid sender, length or lane")
        seq = lane + SLOTS*window
        require(data[:8] == struct.pack(">BBHHH", 0x64, 69, seq+1, seed^slot, seq)
                and data[8:-14] in base.WIRE and data[-14:] == b"\xffqualification",
                "wrong MID, token, status, representation or format")
        require(sent < received <= verified, "impossible reply clock")
        yield lane, sent, received, verified, size, base.WIRE[data[8:-14]]


def traffic(trace, wave, spec, seed, port):
    replies = decode(trace, spec["index"], seed, wave["index"], port)
    metrics = {key:[] for key in base.CLOCKS}
    late = late_groups = size = 0
    formats = Counter()
    stages = deadline_stages.Stages()
    timing = sha256()
    active = sha256()
    for warm, count in ((True,64), (False,16384)):
        previous = 0
        for i in range(0, count, WIDTH):
            lane = i if warm else i+64
            group = [next(replies,None) for _ in range(WIDTH)]
            require(None not in group and sorted(r[0] for r in group) == list(range(lane,lane+WIDTH)),
                    "incomplete or displaced four-socket group")
            # Hash in send order without peer, MID, token or body. Reject
            # identical clock series even if every reply was re-encoded.
            for r in sorted(group):
                clock = struct.pack("<QQQ", *r[1:4])
                timing.update(clock)
                if not warm:
                    active.update(clock)
            sends = [r[1] for r in sorted(group)]
            first, last = sends[0], group[-1][3]
            require(previous <= first and sends == sorted(sends) and sends[-1] <= group[0][2]
                    and all(a[3] <= b[2] for a,b in zip(group,group[1:]))
                    and last-first < p.GUARD, "invalid barrier, receipt order or guard")
            if warm:
                require(last <= wave["warm_ns"], "warm-up duration")
            else:
                due, deadline = i*10**9//2048, (i+WIDTH)*10**9//2048
                require(due <= first and last <= wave["elapsed_ns"], "dispatch outside scheduled window")
                if spec["sampled"] and i and i%2048 == 0:
                    shot = wave["samples"][i//2048-1]
                    at = wave["offset_ns"]
                    require(at+max(due,previous) <= shot["at"] <= shot["end"] <= at+first,
                            "misplaced interior probe")
                stages.add(group,deadline)
                late_groups += last >= deadline
                metrics["group"].append(last-due)
                for _,sent,received,verified,length,encoding in group:
                    late += verified >= deadline
                    size += length
                    formats[encoding] += 1
                    metrics["dispatch"].append(sent-due)
                    metrics["receive"].append(received-sent)
                    metrics["verify"].append(verified-received)
                    metrics["service"].append(verified-sent)
                    metrics["scheduled"].append(verified-due)
            previous = last
    require(next(replies,None) is None, "unexpected trailing reply")
    return dict(stages=stages.result(16384,late,late_groups,4096),
                timing=timing.hexdigest(), active=active.hexdigest(), late=late, late_groups=late_groups, groups=4096, bytes=size, formats=dict(formats),
                rate=16384*10**9/wave["elapsed_ns"],
                stats={k:base.quantiles(v) for k,v in metrics.items()},
                bins={k:base.histogram(metrics[k]) for k in ("scheduled","service")})


def binding(marker):
    fields = ["server", marker["port"], marker["image"], marker["owner"], marker["at"]]
    return digest(json.dumps(fields,separators=(",",":")).encode())


def validate_owner(row, image):
    first = row["server"]
    ports = [first["port"],*row["clients"]]
    require(len(set(ports)) == len(ports) == 5 and all(integer(n,1,65535) for n in ports)
            and integer(row["driver_pid"],1) and integer(row["server_pid"],1)
            and row["driver_pid"] != row["server_pid"] and HASH.fullmatch(first["owner"])
            and first["image"] == row["image"] == image, "invalid server identity or socket roster")
    for name in ("server","resumed","final"):
        marker = row[name]
        require(integer(marker["at"],1) and marker["binding"] == binding(marker)
                and all(marker[k] == first[k] for k in ("port","image","owner")),
                "changed or unbound server")


def validate_wave(wave, sampled, number):
    require(set(wave) == {"index","first","useful","primed","offset_ns","elapsed_ns","warm_offset",
                           "warm_ns","before","after","samples"}
            and same([wave["index"],wave["first"],wave["primed"],wave["useful"]],[number,16444,64,16384])
            and all(integer(wave[k],1) for k in ("warm_offset","warm_ns","offset_ns"))
            and integer(wave["elapsed_ns"],8*10**9,policy.POLICY["window_guard_ns"])
            and wave["warm_offset"]+wave["warm_ns"] <= wave["before"]["at"]
            and wave["before"]["end"] <= wave["offset_ns"]
            and wave["offset_ns"]+wave["elapsed_ns"] <= wave["after"]["at"]
            and len(wave["samples"]) == (7 if sampled else 0), "invalid window, samples or clock")
    require(all(wave["before"][role]["cycles"] < wave["after"][role]["cycles"] for role in ROLES),
            "no active cycle advance")


def samples(row):
    yield "initial", row["idle_start"]
    yield "ready idle", row["idle_end"]
    for n,wave in enumerate(row["waves"],1):
        yield f"warm {n}", wave["before"]
        for i,shot in enumerate(wave["samples"],1):
            yield f"window {n} at {2048*i}", shot
        yield f"end {n}", wave["after"]
        if n == 1:
            for seconds,shot in zip(policy.IDLE_SECONDS,row["idle"],strict=True):
                yield f"idle {seconds} s", shot


def validate_clocks(row):
    require(integer(row["origin_ns"],1) and integer(row["stopped_ns"],1)
            and row["origin_ns"] < row["stopped_ns"] <= row["origin_ns"]+policy.POLICY["max_trial_ns"]
            and utc(row["started"]) < utc(row["finished"]), "inconsistent outer clocks")
    # UTC can be stepped or slewed. Only the monotonic clock determines
    # measured latency. Expose discrepancies instead of altering samples.
    wall = utc(row["finished"])-utc(row["started"])
    wall_ns = (wall.days*86400+wall.seconds)*10**9+wall.microseconds*1000
    return wall_ns-(row["stopped_ns"]-row["origin_ns"])


def validate_trial(row, spec, info):
    validate_clocks(row)
    if "stderr_sha256" in row:
        require(HASH.fullmatch(row["stderr_sha256"]), "invalid diagnostic digest")
    require(same(row["spec"],spec) and row["status"] == "complete"
            and not {"reason","error","limit_sample","trailing","server_stderr"}.intersection(row)
            and utc(row["started"]) <= utc(row["finished"])
            and integer(row["origin_ns"],1) and integer(row["stopped_ns"],1)
            and integer(row["duration_ns"],1,policy.POLICY["max_trial_ns"])
            and row["origin_ns"]+row["duration_ns"] <= row["stopped_ns"]
            and len(row["waves"]) == len(row["traces"]) == 2 and len(row["idle"]) == 8,
            "incomplete or unreviewed process trial")
    validate_owner(row,info["proof"]["images"][spec["actor"]])
    one,two = row["waves"]
    for i,wave in enumerate(row["waves"]):
        validate_wave(wave,spec["sampled"],i)
    shots = [shot for _,shot in samples(row)]
    require(all(s["at"] < s["end"] for s in shots), "empty probe span")
    require(any(s["server"][k] != s["driver"][k] for s in shots for k in ("rss","private","peak")),
            "identical memory history across processes")
    require(all(a["server"] != a["driver"] for a in shots), "identical process counters")
    for wave in row["waves"]:
        active = [wave["before"],*wave["samples"],wave["after"]]
        require(any(s["server"]["cycles"] != s["driver"]["cycles"] for s in active),
                "same cycle series in both roles")
    base.validate_shots(shots,info["logical_cpus"])
    start = row["origin_ns"]
    require(0 < row["server"]["at"]-start <= row["idle_start"]["at"]
            and row["idle_end"]["at"]-row["idle_start"]["end"] >= p.IDLE
            and row["idle_end"]["end"] <= one["warm_offset"]
            and row["idle"][-1]["end"] <= row["resumed"]["at"]-start <= two["warm_offset"]
            and two["after"]["end"] <= row["final"]["at"]-start <= row["duration_ns"],
            "wrong process lifetime or warm-up order")
    for seconds,shot in zip(policy.IDLE_SECONDS,row["idle"],strict=True):
        lag = shot["at"]-one["after"]["end"]-seconds*p.SECOND
        require(0 <= lag <= policy.POLICY["max_idle_lag_ns"], "idle probe clock")


def delta(a,b):
    changes = {k:b[k]-a[k] for k in MEMORY}
    return {k:dict(bytes=v, material=abs(v)>policy.BYTES) for k,v in changes.items()}


def costs(wave,role):
    start,end = wave["before"][role],wave["after"][role]
    cpu = base.cpu(start,end)
    cycles = end["cycles"]-start["cycles"]
    return dict(change=delta(start,end), cpu=cpu, cpu_per_reply=cpu["ns"]/16384 if cpu["resolved"] else None,
                cycles=cycles, cycles_per_reply=cycles/16384, lifetime_peak=end["peak"],
                interior_probe_ns=sum(shot["end"]-shot["at"] for shot in wave["samples"]))


def analyze(row,traces,spec,plan):
    validate_trial(row,spec,plan["inputs"])
    one,two = row["waves"]
    per_window = []
    for wave,raw,expected in zip(row["waves"],traces,row["traces"],strict=True):
        require(len(raw) <= policy.BYTES and same(expected,dict(size=len(raw),sha256=digest(raw))),
                "changed wire evidence")
        per_window.append(dict(traffic=traffic(raw,wave,spec,plan["seed"],row["server"]["port"]),
                               costs={role:costs(wave,role) for role in ROLES}))
    distinct(per_window)
    changes = {}
    for role in ROLES:
        start = one["before"][role]
        end = one["after"][role]
        last = row["idle"][-1][role]
        changes[role] = dict(setup_idle_cpu=base.cpu(row["idle_start"][role],row["idle_end"][role]),
                             idle_cpu=base.cpu(end,last), idle_cycles=last["cycles"]-end["cycles"],
                             idle=[delta(start,shot[role]) for shot in row["idle"]],
                             warm=delta(start,two["before"][role]), final=delta(end,two["after"][role]))
    return dict(observation=row, windows=per_window, changes=changes,
                outer_clock_difference_ns=validate_clocks(row))


def distinct(windows):
    for key in ("timing","active"):
        require(len({w["traffic"][key] for w in windows}) == len(windows), "copied wire timing stream")


def interrupted(row,traces,spec,plan):
    """Preserve sealed diagnostic prefixes. Do not infer sampled costs or wire success."""
    require(same(row["spec"],spec) and row["status"] == "incomplete"
            and row["image"] == plan["inputs"]["proof"]["images"][spec["actor"]]
            and row.get("error") and row.get("reason") and 0 <= len(row["waves"]) <= 2
            and len(row["traces"]) == len(traces) == 2, "unexplained interruption")
    require(utc(row["started"]) <= utc(row["finished"]) and row["origin_ns"] <= row["stopped_ns"],
            "invalid interrupted trial times")
    if len(row["waves"]) == 2:
        require(len(row["idle"]) == 8 and "resumed" in row
                and row["waves"][0]["useful"] == 16384 and "after" in row["waves"][0],
                "unexplained second window in prefix")
        first,marker = row["server"],row["resumed"]
        require(isinstance(marker,dict) and marker["binding"] == binding(marker)
                and all(marker[k] == first[k] for k in ("owner","port","image"))
                and all(isinstance(shot,dict) for shot in row["idle"]), "unbound resumption")
        base.validate_shots([row["waves"][0]["after"],*row["idle"]],plan["inputs"]["logical_cpus"])
        anchor = row["waves"][0]["after"]["end"]
        for seconds,shot in zip(policy.IDLE_SECONDS,row["idle"],strict=True):
            require(shot["at"] < shot["end"] and 0 <= shot["at"]-anchor-seconds*p.SECOND <= policy.POLICY["max_idle_lag_ns"],
                    "misplaced idle sample in prefix")
        require(row["idle"][-1]["end"] <= marker["at"]-row["origin_ns"]
                and marker["at"] <= row["stopped_ns"],"resumption outside recorded trial")
    missing = []
    for n,(raw,pin) in enumerate(zip(traces,row["traces"],strict=True)):
        require(same(pin,dict(sha256=digest(raw),size=len(raw))),"unsealed prefix")
        if n >= len(row["waves"]):
            require(not raw,"unplanned stream")
            missing.append(dict(window=n+1,state="not reached",unobserved=16384))
            continue
        wave = row["waves"][n]
        require(integer(wave["primed"],0,64) and integer(wave["useful"],0,16384)
                and (wave["primed"] == 64 or wave["useful"] == 0)
                and wave["index"] == n,"invalid prefix counts")
        count = wave["primed"]+wave["useful"]
        seen = set()
        for pos,(lane,*_) in enumerate(decode(raw,spec["index"],plan["seed"],n,row["server"]["port"])):
            require(lane not in seen and pos//4 == lane//4, "duplicate or displaced prefix")
            seen.add(lane)
        require(len(seen) == count, "incomplete prefix evidence")
        missing.append(dict(window=n+1,state="requires review",unobserved=16384-wave["useful"]))
    return dict(observation=row,windows=[],changes=None,open=missing)


def chain(previous, row):
    require(previous["stopped_ns"] < row["origin_ns"] and utc(previous["finished"]) <= utc(row["started"]),
            "overlapping trials")
    if "driver_pid" in previous and "driver_pid" in row:
        require(previous["driver_pid"] == row["driver_pid"],"changed driver")
    if previous["status"] != "complete" or row["status"] != "complete":
        return
    require(all(previous["waves"][1]["after"]["driver"][k] <= row["idle_start"]["driver"][k]
                    for k in ("user","kernel","cycles","peak")), "overlap or driver discontinuity")


def continuity(runs,row):
    # A failure before readiness can omit PID and counters. It cannot
    # reset the identity or the cumulative totals of the Python driver.
    if not runs:
        return
    chain(runs[-1]["observation"],row)
    for run in reversed(runs):
        earlier = run["observation"]
        if "driver_pid" in earlier and "driver_pid" in row:
            require(row["driver_pid"] == earlier["driver_pid"],"changed driver after interruption")
        if earlier["status"] == "complete":
            if run is not runs[-1]:
                chain(earlier,row)
            break


def document(path,pin):
    raw = path.read_bytes()
    require(digest(raw) == pin, "changed "+path.name)
    result = json.loads(raw)
    require((json.dumps(result,indent=2,sort_keys=True,allow_nan=False)+"\n").encode() == raw,
            "noncanonical document")
    return result


def review(folder,receipt):
    names = {"plan.json","finish.json"} | {f"{n:02}{suffix}" for n in range(10)
                                            for suffix in (".json","-0.wire","-1.wire")}
    files = list(folder.iterdir())
    require({f.name for f in files} == names and all(f.is_file() and not f.is_symlink() for f in files)
            and all(f.stat().st_size <= policy.BYTES for f in files)
            and sum(f.stat().st_size for f in files) <= policy.POLICY["max_output_bytes"], "evidence roster or size")
    finish = document(folder/"finish.json",receipt)
    plan = document(folder/"plan.json",finish["plan"])
    check_plan(plan)
    require(len(set(finish["runs"])) == len(finish["runs"]) == 10
            and re.fullmatch("[a-f0-9]{40}",finish["final_suite"]), "unsealed schedule")
    runs,owners,streams = [],set(),set()
    for spec,pin in zip(plan["schedule"],finish["runs"],strict=True):
        name = f'{spec["index"]:02}'
        row = document(folder/(name+".json"),pin)
        continuity(runs,row)
        if not runs:
            require(utc(plan["started"]) <= utc(row["started"]), "early trial")
        traces = [(folder/f"{name}-{n}.wire").read_bytes() for n in (0,1)]
        check = interrupted if row["status"] == "incomplete" else analyze
        runs.append(check(row,traces,spec,plan))
        if "server" in row:
            owner = row["server"]["owner"]
            require(owner not in owners, "reused server identity")
            owners.add(owner)
        for trace in row["traces"]:
            if trace["size"]:
                require(trace["sha256"] not in streams,"reused stream")
                streams.add(trace["sha256"])
    require(utc(row["finished"]) <= utc(finish["finished"]), "early finish receipt")
    distinct([w for run in runs for w in run["windows"]])
    return dict(plan=plan,finish=finish,runs=runs,receipt=receipt,edges_us=list(base.EDGES))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("folder",type=Path)
    cli.add_argument("receipt")
    args = cli.parse_args()
    data = review(args.folder,args.receipt)
    for run in data["runs"]:
        print(run["observation"]["spec"],run["open"] if "open" in run else run["changes"]["server"]["idle"][-1])
