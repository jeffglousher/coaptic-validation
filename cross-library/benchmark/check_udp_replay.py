"""Reconstruct the UDP pair clock and exact byte transcript independently."""
import base64
import gzip
from hashlib import sha256
import io
import json
from pathlib import Path
import statistics
import struct
import sys

from audit_five import archived_sources, pct
from check_scale import band, delta, span
from replay import require
import udp_replay as trial

RUNNER = "c57ba8f40e9b16f5300b2b1d82bf4d96f95fbe18"
GRAPH = "555810dcaae87a395858907526547abf0c2640ee"
MATCHED = "84c11a467a8166718f2a4977fc62e00c9cecc2f5"
RUST_1990 = "b940084d7eb6a299eb4bfeb8e34901bc051e7ac4"
RUST_1991 = "58cf8f9c35b355199727627d07ae34a4e2846d67"
N = 32768
LABELS = ["Baseline", "Same EXE", "Candidate", "coap-rs"]


def expected_transcript():
    h = sha256()
    for index in range(1, N+129):
        mid_token = index.to_bytes(2, "big")*2
        request = b"\x42\x01"+mid_token+b"\xb4test"
        response = b"\x62\x45"+mid_token+b"\xffqualification"
        h.update((request+response)*2)
    require(h.hexdigest() == "d2ac1dd276d5b466a58e5c9bb0275e656c8fedb6544a1dfd018c752442fb9a80",
            "unexpected byte transcript")
    return h.hexdigest()


def window(row, spec, executable, transcript):
    require(set(row) == {"spec", "sha256", "status", "completed_including_warmup", "server", "client",
                         "idle_start", "idle_end", "idle_ns", "before", "after", "samples", "elapsed_ns",
                         "transcript"} and type(row["server"]) is type(row["client"]) is int
            and row["spec"] == spec and row["sha256"] == executable
            and row["status"] == "complete" and "error" not in row
            and row["completed_including_warmup"] == N+128 and row["transcript"] == transcript
            and 0 < row["server"] < 65536 and 0 < row["client"] < 65536
            and row["server"] != row["client"], "missing, mislabelled or corrupted work")
    require(len(row["samples"]) < 1024*1024, "unbounded timing vector")
    with gzip.GzipFile(fileobj=io.BytesIO(base64.b64decode(row["samples"], validate=True))) as f:
        raw = f.read(16*N+1)
    require(len(raw) == 16*N, "missing request timing")
    first, repeats, pairs = [], [], []
    total = 0
    for gap, one, delay, two in struct.iter_unpack("<4I", raw):
        duration = one+delay+two
        require(min(one, two) > 0 and duration <= 200_000_000, "nonpositive or late pair")
        total += gap+duration
        first.append(one)
        repeats.append(two)
        pairs.append(duration)
    elapsed = row["elapsed_ns"]
    require(type(elapsed) is int and total <= elapsed <= total+200_000_000
            and type(row["idle_ns"]) is int and row["idle_ns"] >= 250_000_000, "wrong clock")
    result = dict(residual_ns=elapsed-total, hz=N*1e9/elapsed, p50=statistics.median(pairs)/1e3,
                  p95=pct(pairs, 95)/1e3, p99=pct(pairs, 99)/1e3, maximum=max(pairs)/1e3,
                  first=pct(first, 95)/1e3, repeat=pct(repeats, 95)/1e3,
                  jitter=(pct(pairs, 99)-statistics.median(pairs))/1e3)
    for role in ("server", "driver"):
        prev = [0, 0]
        for phase in ("idle_start", "idle_end", "before", "after"):
            require(set(row[phase]) == {"server", "driver"}, "unmatched counter roles")
            cpu, cycles = row[phase][role]
            require(type(cpu) in (int, float) and prev[0] <= cpu < 2**32 and (cpu*64).is_integer()
                    and type(cycles) is int and prev[1] <= cycles < 2**64, "invalid process data")
            prev = [cpu, cycles]
        idle = row["idle_end"][role][0] - row["idle_start"][role][0]
        cpu, cycles = [b-a for a, b in zip(row["before"][role], row["after"][role], strict=True)]
        require(0 < cycles < (elapsed+31250000)*160 and cpu <= 16*elapsed/1e9+2/64
                and idle <= 16*row["idle_ns"]/1e9+2/64,
                "invalid process delta")
        result[role] = dict(ticks=int(cpu*64), idle_ticks=int(idle*64), us=cpu*1e6/N, cycles=cycles/N)
    return result, sha256(raw).digest()


def verify(data, old, *, matched=False, combined=False):
    matched = matched or combined
    runner = GRAPH if combined else MATCHED if matched else RUNNER
    if combined:
        expected_graph = "b089e2fbe0e6838c6ff5781283e7b26172b14bbe214c427a6abbad31a6a1de62"
        require(data.get("graph") == dict(count=107, sha256=expected_graph), "wrong build graph")
    version = "1.99.0" if matched else "1.99.1"
    compiler = RUST_1990 if matched else RUST_1991
    require(data["rust"].startswith("rustc "+version+" ") and "commit-hash: "+compiler in data["rust"]
            and data["cargo"].startswith("cargo "+version+" "), "wrong compiler")
    require(data["cpus"] == 16 and data["system"] == old["os"], "host mismatch")
    hashes = data["hashes"]
    receipt = data["build"]
    require(data["versions"] == dict(suite=runner, core=trial.CORE)
            and data["policy"] == trial.POLICY and data["plan"] == list(trial.plan())
            and data["collector"] == (sha256(Path(trial.__file__).read_bytes().replace(b"\r\n", b"\n")).hexdigest()
                                       if combined else "2c5bf89382cf8163dda3f22865d9c6b6cc52379b0820ad447fb897a01665f529")
            and data["lock"] == old["lock"] and data["sources"] == archived_sources()
            and hashes["baseline"] == hashes["control"] == old["hashes"]["coaptic"]
            and hashes["coap-rs"] == old["hashes"]["coap-rs"]
            and len(set(hashes.values())) == 3 and receipt["coaptic-udp"]["sha256"] == hashes["candidate"]
            and all({k: receipt[name][k] for k in original} == original
                    for name, original in old["rust"]["coaptic"].items()), "changed recipe")
    transcript = expected_transcript()
    seen, groups = set(), {k: [] for k in trial.ARMS}
    for i, (row, spec) in enumerate(zip(data["rows"], data["plan"], strict=True)):
        result, signature = window(row, spec, hashes[spec[1]], transcript)
        require(signature not in seen and spec[0] == len(groups[spec[1]]), "reused window or rotation")
        seen.add(signature)
        groups[spec[1]].append(dict(index=i, **result))
    require(len(seen) == 16, "missing windows")
    summary = []
    for label, rows in zip(LABELS, groups.values(), strict=True):
        item = dict(name=label, windows=rows)
        for key in ("residual_ns", "hz", "p50", "p95", "p99", "maximum", "first", "repeat", "jitter"):
            item[key] = span([x[key] for x in rows])
        for role in ("server", "driver"):
            for key in ("ticks", "cycles", "us"):
                values = [x[role][key] for x in rows]
                base = [x[role][key] for x in groups["baseline"]]
                valid = key != "us" or min(x[role]["ticks"] for x in rows) >= 20
                item[role+"_"+key] = span(values) if valid else None
                if key != "ticks":
                    compare = valid and (key != "us" or min(x[role]["ticks"] for x in groups["baseline"]) >= 20)
                    item[role+"_"+key+"_change"] = span(delta(values, base)) if compare else None
        item["p95_change"] = span(delta([x["p95"] for x in rows], [x["p95"] for x in groups["baseline"]]))
        peer = groups["coap-rs"]
        item["versus_peer"] = None
        if min(x["server"]["ticks"] for x in rows+peer) >= 20:
            item["versus_peer"] = span(delta([x["server"]["us"] for x in rows],
                                             [x["server"]["us"] for x in peer]))
        summary.append(item)
    digest = ("66e9d9036741bd5ba77805fff5b8e68ce75cd80a19aea2073fa97f1e7514f985" if combined else
              "013c48bade1b4699a486611eed57569909275619528fa4b2fa8ba1a48e434818" if matched else
              "a80a74abfc753c14cf58ff84961ab1a914fd1dd392bdd77eb7d8f2cb7c4e0ae5")
    require(sha256(json.dumps(data, sort_keys=True, allow_nan=False).encode()).hexdigest() == digest,
            "changed UDP receipt")
    return summary


def markdown(record, lines, table):
    for key, description in (("udp_features", "Matched compiler and dependency features · 555810d"),
                             ("udp_matched", "Matched Rust 1.99.0, two feature differences · 84c11a4"),
                             ("udp_replay", "Mixed compiler diagnostic · candidate on Rust 1.99.1 · c57ba8f")):
        summary = verify(record[key], record["five_server"]["inputs"], matched=key == "udp_matched", combined=key == "udp_features")
        render(key, description, summary, lines, table)


def render(key, description, summary, lines, table):
    lines.extend(["### Duplicate-response windows · "+description, "",
                  "R-DUPLICATE-CPU · RFC 7252 §4.5 · unprotected Windows UDP loopback. "
                  "One pair per completion, including the repeated CON. Four fresh processes per arm. "
                  "Service starts when sending the first GET and includes verification of the second ACK. "
                  "Closed loop with a 200 ms pair timeout. No offered-load deadline, handler count or ranking. "
                  "The 72ef786 baseline and control execute the same file. Candidate da69b49. "
                  "The coap-rs 0.29.0 fixture returns identical bytes with different service guarantees. "
                  f"See `{key}.rows` for every timing vector and both endpoints’ counters. "
                  "Report median [min, max], paired by turn for changes.", ""])
    table(lines, ["Arm", "Verified/s", "Pair p95 µs", "Pair p99 µs", "First p95 µs", "Repeated p95 µs"],
          ([r["name"], *[band(r[k]) for k in ("hz", "p95", "p99", "first", "repeat")]] for r in summary))
    table(lines, ["Arm", "Server cycles Δ vs baseline %", "Pair p95 Δ vs baseline %", "Pair jitter µs", "Max pair µs", "Clock residual ns"],
          ([r["name"], *[band(r[k]) for k in ("server_cycles_change", "p95_change", "jitter", "maximum", "residual_ns")]]
           for r in summary))
    table(lines, ["Arm", "Server ticks", "Server CPU µs/pair", "Δ vs baseline %", "Δ vs coap-rs %", "Server cycles/pair",
                  "Driver CPU µs/pair", "Driver cycles/pair"],
          ([r["name"], *[band(r[k]) for k in ("server_ticks", "server_us", "server_us_change", "versus_peer",
              "server_cycles", "driver_us", "driver_cycles")]] for r in summary))


if __name__ == "__main__":
    record = json.loads(Path(sys.argv[1]).read_bytes())
    verify(record["udp_replay"], record["five_server"]["inputs"])
    verify(record["udp_matched"], record["five_server"]["inputs"], matched=True)
    data = record["udp_features"]
    verify(data, record["five_server"]["inputs"], combined=True)
    spec = data["plan"][0]
    transcript = expected_transcript()
    for change in (dict(completed_including_warmup=N), dict(transcript="1"*64), dict(status="incomplete"),
                   dict(sha256="0"*64), dict(elapsed_ns=1), dict(samples=data["rows"][0]["samples"][:8]),
                   dict(after={"server": [0, 0]})):
        try:
            window(dict(data["rows"][0], **change), spec, data["hashes"][spec[1]], transcript)
        except (ValueError, EOFError, OSError):
            continue
        raise ValueError("false pass on altered UDP observations")
    print("48 UDP windows across three separate runs, 1,572,864 pairs. Rejected seven alterations.")
