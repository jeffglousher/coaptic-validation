"""Replay the four-arm deadline experiment without inferring a peer ranking."""
from copy import deepcopy
import json
from pathlib import Path
import sys

import check_performance as perf
from check_paired_host import band, margins
from deadline_control import OPS, WARMUP, RATE, plan, source, summarize
from replay import require

CANDIDATE = "6fa4521d7aed3584159950c9f718c2030d7f7765"
SUITE = "2fcbe3019a3151db61838eb90b2bb464b5501aa2"


def expected_wire():
    for spec in plan()[:16]:
        arm = spec["arm"]
        if arm == "D":
            continue
        size, shape = spec["bytes"], spec["exchange"]
        protected = spec["security"] == "oscore"
        mode = "OSCORE-AES-CCM-16-64-128" if protected else "unprotected"
        count = 32 * (size // 1024 or 1)
        acks = count if protected else 0
        yield dict(arm=arm, receipt=dict(
            case=f"{spec['server']}-{mode}-{size}-{shape}", verified_reads=32,
            verified_bytes=32*size, exchange=shape,
            wire=dict(data_requests=count, received_datagrams=count+acks,
                      matching_empty_acks=acks, piggybacked_responses=count-acks,
                      separate_con_responses=acks, separate_non_responses=0, sent_response_acks=acks),
            readiness_echo_challenges=int(protected and arm == "C"), driver_echo_challenges=0))


def verify(record, baseline):
    build, base = record["build"], record["base"]
    require(base == baseline["development"]["preparation"] and build["passed"] is True
            and build["sources"]["core"]["commit"] == CANDIDATE
            and build["sources"]["suite"]["commit"] == SUITE
            and all(build[k] == base[k] for k in ("compiler", "cargo", "tools", "harness", "host", "flags", "lock",
                    "build_profile", "native_manifest_sha256", "server_manifest_sha256")),
            "changed toolchain, source or build policy")
    require(record["development"]["preparation"] == build, "wrong development build")
    require(set(record["rebuilds"]) == {"coaptic", "bench-rust-server"}
            and all(r["fresh"] is False and r["profile"]["opt_level"] == "3"
                    and r["profile"]["test"] is False for r in record["rebuilds"].values()),
            "release binaries did not rebuild")
    perf.verify_development(record["development"], CANDIDATE, SUITE)
    original = base["binaries"]["server"]["sha256"]
    hashes = dict(A=original, D=original, B=build["binaries"]["server"]["sha256"],
                  C=baseline["paired_host"]["server_hashes"]["libcoap"])
    require(len(set(hashes.values())) == 3 and hashes == record["servers"]
            and record["client"] == base["binaries"]["client"]["sha256"]
            and record["script"] == source() and record["plan"] == plan()
            and (record["operations"], record["warmup"], record["rate"]) == (OPS, WARMUP, RATE)
            and record["wire"] == list(expected_wire()), "different schedule or artifacts")
    measurements = {}
    seen = set()
    for spec, row in zip(plan(), record["rows"], strict=True):
        require(row["spec"] == spec and row["status"] == "PASS", "missing controlled window")
        arm = spec["arm"]
        raw = row["raw"]
        perf.validate_ledger(raw, build, spec["server"], spec["exchange"])
        report = raw["report"]
        require(raw["server_sha256"] == hashes[arm] and raw["client_sha256"] == record["client"]
                and raw["concurrency"] == 1 and raw["message_type"] == "con"
                and raw["independent_endpoints"] is False and raw["requested_operations_per_second"] == RATE
                and raw["cpu_boundary"] == "post-warmup ready/run to measured/report; excludes JSON formatting"
                and raw["resource_window_ns"] >= report["elapsed_ns"]
                and raw["phase_durations_seconds"]["resource_window"] == raw["resource_window_ns"]/1e9
                and report["dispatch_indices"] == list(range(OPS)), "timing boundary or identity")
        if arm != "C":
            ledger = raw["server_resources"]
            require(all(type(ledger.get(k)) is int and ledger[k] > 0 for k in
                        ("udp_scratch_bytes", "adapter_inline_bytes", "loop_future_borrowing_app_bytes"))
                    and ledger["app_including_adapter_bytes"] >= ledger["adapter_inline_bytes"]
                    >= ledger["udp_scratch_bytes"], "incomplete storage evidence")
        times = tuple(report["latencies_ns"])
        require(times not in seen, "copied window")
        seen.add(times)
        stats = summarize(raw, spec)
        require(stats == row["summary"], "changed window summary")
        stats["client_cycles"] = raw["windows_process_cycles"]["cost"]["client"]["cycles_per_verified_operation"]
        stats["cycles"] = raw["windows_process_cycles"]["cost"]["server"]["cycles_per_verified_operation"]
        stats["ledger"] = raw["server_resources"]
        key = spec["bytes"], spec["security"]
        measurements.setdefault(key, {}).setdefault(arm, []).append(stats)
    return measurements


def verdict(measurements):
    rows = []
    reasons = []
    for (size, security), arms in measurements.items():
        key = f"{size} {security}"
        def values(arm, metric):
            return [s[metric] for s in arms[arm]]
        old = arms["A"] + arms["D"]
        if any(s["ledger"] != old[0]["ledger"] for s in old + arms["B"]):
            reasons.append(key + " changed storage")
        for metric in ("cycles", "scheduled_p99_ns", "server_cpu_ns"):
            a, b, c, d = (values(k, metric) for k in "ABCD")
            prior = a + d
            if metric == "cycles" and (size, security) == (64, "unprotected") and max(b) >= min(prior):
                reasons.append(key + " cycle improvement not established")
            if metric != "server_cpu_ns" and min(b) > max(prior):
                reasons.append(key + " increased " + metric)
            rows.append([key, metric, band(prior), band(b), band(c), margins(b, prior),
                         margins(b, c), margins(d, a)])
    return ("FAIL" if reasons else "PASS"), reasons, rows


def tests(data):
    trial = perf.unpack(data["deadline_experiment"]["payload"])
    baseline = perf.unpack(data["current_performance"]["payload"])
    status, reasons, _ = verdict(verify(trial, baseline))
    require(status == data["deadline_experiment"]["status"], "contradictory decision")
    def zero_cycles(x):
        raw = x["rows"][1]["raw"]
        raw["after"]["server"]["process_cycles"] = raw["before"]["server"]["process_cycles"]
        raw["windows_process_cycles"]["cost"]["server"] = dict(cycles=0, cycles_per_verified_operation=0)

    for change in (zero_cycles,
                   lambda x: x["build"].update(compiler="other"),
                   lambda x: x["rows"][0]["raw"]["server_resources"].pop("loop_future_borrowing_app_bytes"),
                   lambda x: x["wire"].pop(), lambda x: x["rows"].reverse(),
                   lambda x: x["servers"].update(D=x["servers"]["B"]),
                   lambda x: x["rows"][0]["raw"].update(concurrency=2),
                   lambda x: x["rows"][0]["raw"].update(client_sha256="0"*64),
                   lambda x: x["rows"][0]["summary"].update(scheduled_misses=-1),
                   lambda x: x["rows"][0]["raw"]["report"]["latencies_ns"].pop()):
        altered = deepcopy(trial)
        change(altered)
        try:
            verify(altered, baseline)
        except (ValueError, AssertionError):
            continue
        raise AssertionError("accepted modified timing control")
    print(status, reasons, "Rejected ten mutations.")


if __name__ == "__main__":
    tests(json.loads(Path(sys.argv[1]).read_bytes()))
