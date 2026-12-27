"""Unprotected server control. Hold the workload and executable pair fixed."""
import argparse
import json
from pathlib import Path
import sys

from compare_ack import check_peer
from development_suite import identity, SUITE
from host_control import OPS, WARMUP, RATE, record_window, summarize
from native_diagnostic import measure, digest, validate_profile_resources

ARMS = ("coaptic-async", "coaptic-mio", "libcoap", "libcoap-handler")
ORDERS = ("ABDC", "BCAD", "CDBA", "DACB")


def plan():
    return [dict(order=order, slot=i, bytes=size, server=ARMS[ord(letter)-65],
                 security="unprotected", exchange="piggyback")
            for order in ORDERS for size in (64, 4096) for i, letter in enumerate(order)]


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def validate(raw, spec, host, runner):
    summary = summarize(raw, spec)
    name = spec["server"]
    key = "libcoap" if name.startswith("libcoap") else "coaptic-async"
    report = raw["report"]
    require(raw["server_sha256"] == host["server_hashes"][key]
            and raw["client_sha256"] == host["client_hash"]
            and raw["observed_sources"]["suite"]["revision"] == runner
            and raw["observed_sources"]["core"]["revision"] == host["build"]["sources"]["core"]["commit"]
            and all(not s["status"] for s in raw["observed_sources"].values()), "source mismatch")
    require(raw["cpu_boundary"] == "post-warmup ready/run to measured/report; excludes JSON formatting"
            and raw["resource_window_ns"] >= report["elapsed_ns"]
            and raw["phase_durations_seconds"]["resource_window"] == raw["resource_window_ns"] / 1e9
            and report["timing_heap_bytes"] >= 24 * OPS and raw["requested_operations_per_second"] == RATE
            and report["dispatch_indices"] == list(range(OPS)) and "scheduled_misses" in summary,
            "wrong resource gate")
    require(raw["concurrency"] == 1 and raw["independent_endpoints"] is False
            and raw["message_type"] == "con", "wrong endpoint selection")
    if name.startswith("coaptic"):
        ledger = raw["server_resources"]
        schema = ("coaptic-native-mio-resources/1" if name == "coaptic-mio"
                  else "coaptic-native-server-resources/2")
        require(ledger["server_kind"] == name and ledger["schema"] == schema, "runtime mismatch")
    if name == "coaptic-mio" or (name == "coaptic-async" and "resource_profile" in ledger):
        validate_profile_resources(raw["server_resources"], name, "host-control", spec["bytes"],
                                   spec["security"], 1472)
    if name == "coaptic-async":
        require(raw["server_resources"]["response_exchange"] == "piggyback", "wrong response mode")
    for endpoint in ("server", "client"):
        summary[endpoint + "_cycles"] = raw["windows_process_cycles"]["cost"][endpoint]["cycles_per_verified_operation"]
    return summary


def verify(run, host):
    require(run["plan"] == plan() and run["operations"] == OPS and run["rate"] == RATE
            and run["warmup"] == WARMUP, "changed plan")
    for (size, peer), proof in zip(((s, p) for s in (64, 4096) for p in ARMS), run["wire"], strict=True):
        n = 32 * ((size + 1023)//1024)
        require(proof == dict(case=f"{peer}-unprotected-{size}-piggyback", verified_reads=32,
                verified_bytes=32*size, exchange="piggyback", readiness_echo_challenges=0,
                driver_echo_challenges=0, wire=dict(data_requests=n, received_datagrams=n,
                matching_empty_acks=0, piggybacked_responses=n, separate_con_responses=0,
                separate_non_responses=0, sent_response_acks=0)), "wire preflight")
    seen = set()
    for spec, row in zip(plan(), run["rows"], strict=True):
        require(row["spec"] == spec, "wrong rotation")
        if row["status"] != "PASS":
            require(row["status"] == "FAIL" and row["reason"] and "summary" not in row, "false pass")
            continue
        raw = row["raw"]
        require(row["summary"] == validate(raw, spec, host, run["runner"]), "wrong summary")
        record_window(seen, raw)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("record", "prepared", "libcoap", "output"):
        parser.add_argument(arg, type=Path)
    args = parser.parse_args()
    # A fresh host_control results.json binds a rebuilt C fixture. Archives
    # without the startup ledger are replay-only with the current driver.
    from host_control import LEGACY_C, regrade
    source = json.loads(args.record.read_bytes())
    host = source.get("paired_host", source)
    require(host["server_hashes"]["libcoap"] != LEGACY_C,
            "run host_control.py with a rebuilt C adapter before live dispatch")
    require(host["comparison"] == regrade(host)
            and all(row["status"] == "PASS" for row in host["rows"]), "invalid host receipt")
    build = host["build"]
    runner = identity(SUITE)
    require(identity(SUITE / "coaptic")["commit"] == build["sources"]["core"]["commit"], "core changed")
    client, server = (args.prepared.resolve() / build["binaries"][k]["file"] for k in ("client", "server"))
    c = args.libcoap.resolve()
    hashes = {client: host["client_hash"], server: host["server_hashes"]["coaptic-async"],
              c: host["server_hashes"]["libcoap"]}
    require(len(hashes) == 3 and all(digest(p) == h for p, h in hashes.items()), "wrong binaries")
    args.output.mkdir(exist_ok=False)
    result = dict(runner=runner["commit"], plan=plan(), rate=RATE, operations=OPS, warmup=WARMUP,
                  wire=[], rows=[])
    (args.output/"plan.json").write_text(json.dumps(result))
    for size in (64, 4096):
        for name in ARMS:
            path = c if name.startswith("libcoap") else server
            wire = check_peer(path, name, "unprotected", size, "piggyback", 32)
            result["wire"].append(wire)
            (args.output/"wire.json").write_text(json.dumps(result["wire"]))
    seen = set()
    for i, spec in enumerate(plan()):
        row = dict(spec=spec, status="FAIL")
        result["rows"].append(row)
        name = spec["server"]
        try:
            raw = measure(c if name.startswith("libcoap") else server, client, spec["bytes"],
                          OPS, WARMUP, 1000, "spin", "unprotected", server_kind=name, rate=RATE,
                          cpu_gated=True, phase_timeout_seconds=30, windows_process_cycles=True,
                          expect_exchange="piggyback", sample_idle=True)
            row["raw"] = raw
            summary = validate(raw, spec, host, runner["commit"])
            record_window(seen, raw)
            row.update(summary=summary, status="PASS")
        except Exception as exc:
            row.update(reason=str(exc), diagnostic=getattr(exc, "diagnostic", None))
        print(i, name, row["status"], row.get("reason", "")[:120], flush=True)
        (args.output/f"{i}.json").write_text(json.dumps(row, allow_nan=False))
    require(identity(SUITE) == runner and all(digest(p) == h for p, h in hashes.items()), "inputs changed")
    (args.output/"results.json").write_text(json.dumps(result, allow_nan=False))
    verify(result, host)
    return int(any(r["status"] != "PASS" for r in result["rows"]))


if __name__ == "__main__":
    sys.exit(main())

