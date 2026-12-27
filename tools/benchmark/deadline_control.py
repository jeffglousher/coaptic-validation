"""Compare two prepared async builds with a repeated baseline and a C control."""
import argparse
from hashlib import sha256
import json
from pathlib import Path

from compare_ack import OSCORE, check_peer
from development_suite import identity, SUITE, verify_prepared
from dispatch_control import ORDERS, require
from host_control import OPS, WARMUP, RATE, SIZES, PROFILES, record_window, summarize
from native_diagnostic import measure, digest


def source():
    return sha256(Path(__file__).read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def plan():
    return [dict(order=order, arm=arm, bytes=size, security=security, exchange=exchange,
                 server="libcoap" if arm == "C" else "coaptic-async")
            for order in ORDERS for size in SIZES for security, exchange in PROFILES for arm in order]


def run(old, new, c, output):
    base, base_files = verify_prepared(old)
    build, files = verify_prepared(new)
    require(all(base[k] == build[k] for k in ("harness", "host", "compiler", "cargo", "flags")),
            "different harness, host or compiler")
    require(identity(SUITE) == build["sources"]["suite"] and
            identity(SUITE / "coaptic") == build["sources"]["core"], "dirty build")
    client = Path(base_files["client"])
    servers = dict(A=Path(base_files["server"]), B=Path(files["server"]), C=c.resolve())
    servers["D"] = servers["A"]
    hashes = {k: digest(path) for k, path in servers.items()}
    require(len(set(hashes.values())) == 3, "need three distinct binaries")
    result = dict(base=base, build=build, script=source(), plan=plan(), servers=hashes,
                  client=digest(client), operations=OPS, warmup=WARMUP, rate=RATE, rows=[], wire=[])
    output.mkdir(exist_ok=False)
    (output/"plan.json").write_text(json.dumps(result))
    for spec in plan()[:16]:
        arm = spec["arm"]
        if arm != "D":
            security = OSCORE if spec["security"] == "oscore" else "unprotected"
            receipt = check_peer(servers[arm], spec["server"], security, spec["bytes"], spec["exchange"], 32)
            result["wire"].append(dict(arm=arm, receipt=receipt))
    (output/"wire.json").write_text(json.dumps(result["wire"]))
    seen = set()
    for i, spec in enumerate(plan()):
        arm = spec["arm"]
        row = dict(spec=spec, status="FAIL")
        result["rows"].append(row)
        try:
            raw = measure(servers[arm], client, spec["bytes"], OPS, WARMUP, 1000, "spin",
                          spec["security"], server_kind=spec["server"], rate=RATE, cpu_gated=True,
                          phase_timeout_seconds=30, windows_process_cycles=True,
                          expect_exchange=spec["exchange"], sample_idle=True)
            row["raw"] = raw
            require(raw["client_sha256"] == result["client"] and raw["server_sha256"] == hashes[arm],
                    "binary mismatch")
            summary = summarize(raw, spec)
            record_window(seen, raw)
            row.update(summary=summary, status="PASS")
        except Exception as exc:
            row.update(reason=str(exc), diagnostic=getattr(exc, "diagnostic", None))
        print(i, arm, row["status"], row.get("reason", "")[:100], flush=True)
        (output/f"{i}.json").write_text(json.dumps(row, allow_nan=False))
    require(all(digest(path) == hashes[k] for k, path in servers.items())
            and digest(client) == result["client"] and source() == result["script"]
            and identity(SUITE) == build["sources"]["suite"]
            and identity(SUITE / "coaptic") == build["sources"]["core"], "changed inputs")
    (output/"results.json").write_text(json.dumps(result, allow_nan=False))
    return int(any(r["status"] != "PASS" for r in result["rows"]))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("old", "new", "c", "output"):
        parser.add_argument(key, type=Path)
    raise SystemExit(run(**vars(parser.parse_args())))
