"""Verify the current Windows candidate's development, timing and ACK receipts."""
import base64
from copy import deepcopy
import gzip
from hashlib import sha256
import io
import json
import math
from pathlib import Path
import statistics
import sys

from check_dispatch import check_ack, verify as dispatch_verify
from check_paired_host import verify as paired_verify, margins
from replay import require
import development_suite as dev
from native_diagnostic import cpu_cost, validate_profile_resources


def validate_gates(raw, host, *, sample_idle=True):
    # The resource gate is nested inside measurement_and_report.
    # Only the paired trials sample a separate post-warmup idle period.
    phases = raw["phase_durations_seconds"]
    times = ("server_startup_bind", "client_startup_and_warmup",
             "resource_window", "measurement_and_report", "cleanup", "total")
    require(all(type(phases.get(k)) in (int, float) and math.isfinite(phases[k])
                and phases[k] >= 0 for k in times), "invalid process clock")
    require(type(raw["resource_window_ns"]) is int
            and raw["resource_window_ns"] >= raw["report"]["elapsed_ns"] > 0
            and raw["resource_window_ns"]/1e9 == phases["resource_window"]
            <= phases["measurement_and_report"], "invalid nested CPU gate")
    intervals = [(raw, phases["resource_window"])]
    occupied = sum(phases[k] for k in ("server_startup_bind", "client_startup_and_warmup",
                                       "measurement_and_report", "cleanup"))
    require(("idle" in raw) == sample_idle, "wrong idle sampling mode")
    if sample_idle:
        idle = raw["idle"]
        require(type(idle["elapsed_ns"]) is int and idle["elapsed_ns"] >= 1_000_000_000
                and idle["after"] == raw["before"], "invalid idle gate")
        idle_seconds = idle["elapsed_ns"]/1e9
        occupied += idle_seconds
        intervals.append((idle, idle_seconds))
    require(occupied <= phases["total"] + 1e-9, "contradictory phase durations")
    cpus = host["logical_cpus"]
    require(type(cpus) is int and cpus > 0, "invalid logical processor count")
    for endpoint in ("client", "server"):
        for interval, seconds in intervals:
            start, end = (interval[k][endpoint] for k in ("before", "after"))
            delta = 0
            for key in ("cpu_user_seconds", "cpu_system_seconds"):
                require(all(type(x[key]) in (int, float) and math.isfinite(x[key])
                            for x in (start, end)) and 0 <= start[key] <= end[key],
                        "invalid cumulative process CPU")
                delta += end[key] - start[key]
            # Conservatively allow one Windows sample tick per CPU counter.
            require(delta <= cpus*seconds + 2*0.015625, "CPU exceeds available processor time")
            for snapshot in (start, end):
                memory = snapshot["memory"]
                require(all(type(memory.get(k)) is int and memory[k] > 0
                            for k in ("private", "rss", "peak_wset"))
                        and memory["peak_wset"] >= memory["rss"], "invalid process memory")
            require(start["memory"]["peak_wset"] <= end["memory"]["peak_wset"],
                    "process high water regressed")


def validate_client_storage(report):
    # bench-native-client.rs client_capacities() reserves one TX body and
    # an RX body per Call. Independent endpoints add a datagram in each
    # direction. These lower bounds exclude pool and allocator metadata.
    size = report["bytes"]
    slots = report["concurrency"]
    datagrams = 10 if slots > 1 else 8
    bodies = 1024 * (1 + slots * ((size+1023)//1024))
    require(report["core_heap_limit_bytes"] >= datagrams*1472 + bodies
            and report["app_inline_bytes"] >= report["udp_scratch_bytes"] == 1473
            and report["verification_heap_bytes"] >= 2*size, "invalid client storage")


def validate_ledger(raw, build, kind, exchange):
    host = build["host"]
    validate_gates(raw, host)
    validate_client_storage(raw["report"])
    expected = {k: dict(revision=s["commit"], tree=s["tree"], status="")
                for k, s in build["sources"].items()}
    require(raw["observed_sources"] == expected and raw["platform"] == host["platform"]
            and raw["python"] == host["python"] and raw["psutil_version"] == host["psutil"]
            and raw["server_kind"] == kind and raw["expected_exchange"] == exchange,
            "timing environment or mode mismatch")
    require(raw["windows_process_cycles"]["counter"] == "QueryProcessCycleTime",
            "changed cycle source")
    for endpoint in ("client", "server"):
        start, end = (raw[when][endpoint]["process_cycles"] for when in ("before", "after"))
        require(type(start) is type(end) is int and 0 < start < end, "no cycle measurement")
    ledger = raw["server_resources"]
    require(isinstance(ledger, dict), "missing ledger")
    if kind.startswith("coaptic-"):
        validate_server_storage(ledger, kind)
        require(ledger.get("response_exchange", None if kind == "coaptic-async" else "piggyback")
                == exchange, "server exchange mismatch")


def validate_server_storage(ledger, kind):
    asynchronous = kind == "coaptic-async"
    schema = "coaptic-native-server-resources/2" if asynchronous else "coaptic-native-mio-resources/1"
    require(ledger["schema"] == schema and ledger["server_kind"] == kind, "server mode mismatch")
    fields = ["udp_scratch_bytes", "adapter_inline_bytes", "app_including_adapter_bytes"]
    if asynchronous:
        fields.append("loop_future_borrowing_app_bytes")
        require("loop_future_including_app_bytes" not in ledger, "contradictory App ownership")
    require(all(type(ledger.get(k)) is int and 0 < ledger[k] < 2**64 for k in fields)
            and 2049 == ledger["udp_scratch_bytes"] <= ledger["adapter_inline_bytes"]
            <= ledger["app_including_adapter_bytes"]
            and all(k in ledger and ledger[k] is None
                    for k in ("runtime_heap_bytes", "runtime_stack_bytes")),
            "invalid server storage")


def validate_development_window(raw, host, timeout_ms, signatures):
    # Development uses the ungated client. Its process measurements include
    # JSON formatting and cannot be substituted for the paired CPU trials.
    report = raw["report"]
    require(raw["schema"] == "coaptic-native-cost/1"
            and raw["cpu_boundary"] == "ready/run through JSON formatting"
            and raw["requested_operations_per_second"] is None and raw["expected_exchange"] is None
            and raw["admission_diagnostics"] is False
            and type(raw["concurrency"]) is int and raw["concurrency"] == report["concurrency"]
            and raw["independent_endpoints"] is (report["concurrency"] > 1)
            and "windows_process_cycles" not in raw
            and all("process_cycles" not in raw[when][role]
                    for when in ("before", "after") for role in ("client", "server")),
            "wrong development measurement mode")
    validate_gates(raw, host, sample_idle=False)
    require(raw["cpu_cost"] == cpu_cost(raw["before"], raw["after"], report["completed"]),
            "development CPU disagrees with process counters")
    validate_client_storage(report)
    validate_server_storage(raw["server_resources"], raw["server_kind"])
    # validate_socket already checks the permutation and unpaced delays if
    # present. At completion i only i earlier Calls could have freed a slot.
    # This reduces to dispatch order for a serial client.
    require("start_delays_ns" in report and "dispatch_indices" in report
            and all(dispatch < i + report["concurrency"]
                    for i, dispatch in enumerate(report["dispatch_indices"])),
            "missing or impossible development dispatch")
    samples = tuple(report["latencies_ns"])
    require(type(report["operation_deadline_ms"]) is int and report["operation_deadline_ms"] == timeout_ms
            and all(0 < t < timeout_ms * 1_000_000 for t in samples)
            and report["timing_heap_bytes"] >= 24 * max(report["completed"], report["warmup"]),
            "invalid development timing or sample storage")
    require(samples not in signatures, "reused development latency window")
    signatures.add(samples)


CORE = "09e83572a908938a4053e76baca90761962c8c9f"
RUNNER = "f601feb24ad80bc8f131ea407909b6f3ab40e376"


def unpack(value):
    require(type(value) is str and len(value) < 8*1024*1024, "oversized section")
    data = base64.b64decode(value, validate=True)
    with gzip.GzipFile(fileobj=io.BytesIO(data)) as stream:
        raw = stream.read(8*1024*1024+1)
    require(len(raw) <= 8*1024*1024, "oversized raw record")
    return json.loads(raw)


def verify_development(run, core_commit=CORE, runner_commit=RUNNER):
    build = run["preparation"]
    require(run["schema"] == dev.SCHEMA and run["kind"] == "run" and run["passed"] is True
            and run["not_run"] == [] and run["configuration"] == dev.configuration()
            and run["configuration_sha256"] == dev.fingerprint(dev.configuration())
            and run["client_preparation"] == build and run["host"] == build["host"]
            and build["sources"]["core"]["commit"] == core_commit
            and build["sources"]["suite"]["commit"] == runner_commit, "development inputs")
    # The accepted development and deadline runs share an exact seven-file
    # harness. Both predate passive readiness. Bind all keys and raw digests.
    require(sha256(json.dumps(build["harness"],sort_keys=True).encode()).hexdigest() ==
            "de77da34ae05bd4372e6577c1b90c6ccb84342e9ce6260838d38615058bbdcfb",
            "changed validation script")
    checks = run["reliability"]
    require(len(checks) == 9 and all(r["passed"] is True and r["server_kind"] == "coaptic-mio"
            for r in checks) and checks[0]["kind"] == "independent-body-corruption-and-security-recovery"
            and checks[0]["output"].strip() == "native client: independent exact body, corrupt "
            "refusal/recovery, unprotected/wrong-key refusal and fresh protected Block2 PASS",
            "missing refusal or recovery")
    for (profile, _), proof in zip(dev.PROFILES, checks[1:], strict=True):
        require(proof["profile"] == profile, "wrong reliability profile")
        dev.validate_profile_reliability(proof["cells"], profile)
    for security, item in zip(dev.SECURITY, run["observe"], strict=True):
        require(item["security"] == security and item["execution_mode"] == "sync"
                and item["passed"] is True, "wrong Observe lifecycle")
        dev.validate_observe(item["report"], security)
    order = [(p, s, k) for p, _ in dev.PROFILES for s in dev.SECURITY for k in dev.SERVER_KINDS]
    rows, signatures = [], set()
    for (profile, security, kind), cell in zip(order, run["cells"], strict=True):
        require(cell["status"] == "passed" and (cell["profile"], cell["security"], cell["server_kind"])
                == (profile, security, kind), "wrong development schedule")
        raw = cell["socket"]
        for role in ("client", "server"):
            require(raw[role+"_sha256"] == build["binaries"][role]["sha256"], "changed peer")
        for key, source in build["sources"].items():
            actual = raw["observed_sources"][key]
            require(actual["revision"] == source["commit"] and actual["tree"] == source["tree"]
                    and actual["status"] == "", "changed development source")
        host = build["host"]
        require(raw["platform"] == host["platform"] and raw["python"] == host["python"]
                and raw["psutil_version"] == host["psutil"] and raw["message_type"] == "con"
                and raw["server_kind"] == kind, "wrong development runtime")
        dev.validate_socket(raw, profile, security, kind)
        ledger = raw["server_resources"]
        validate_development_window(raw, host, run["configuration"]["client_timeout_ms"], signatures)
        validate_profile_resources(ledger, kind, profile, dict(dev.PROFILES)[profile], security,
                                   ledger["rx_datagram_bytes"])
        if ledger["storage"] == "fixed":
            # Pool payloads and the adapter live inside the App. This is a
            # lower bound on the one owner, not a sum added to its size.
            payloads = sum(ledger[k + "_slots"] * ledger[k + "_datagram_bytes"]
                           + ledger[k + "_body_slots"] * ledger[k + "_body_bytes"]
                           for k in ("rx", "tx"))
            require(ledger["app_including_adapter_bytes"] >= ledger["adapter_inline_bytes"] + payloads,
                    "fixed payloads cannot fit inside App")
        core = cell["core"]
        if profile in dev.CORE_PROFILES and kind == "coaptic-mio":
            require(core["status"] == "passed" and core["concurrency"] == 1
                    and core["server_kind"] == kind
                    and core["summary"] == dev.validate_core(core["report"], profile, security),
                    "wrong core result")
        else:
            require(core["status"] == "unsupported", "unmeasured core probe")
        server, report = raw["server_resources"], raw["report"]
        times = sorted(report["latencies_ns"])
        rows.append([profile, security, kind, report["concurrency"], report["peak_pending"],
                     report["completed"], round(statistics.median(times)/1000, 2),
                     round(times[-2]/1000, 2), server["app_including_adapter_bytes"],
                     server["app_requested_heap_bytes"], server.get("loop_future_borrowing_app_bytes", "-")])
    return rows


def verify(trial, control):
    host, dispatch = trial["paired_host"], trial["dispatch_control"]
    build = host["build"]
    require(build == trial["development"]["preparation"] and dispatch["runner"] == RUNNER,
            "different executable preparation or source")
    require(host["server_hashes"]["libcoap"] == control["server"]
            and control["source"] == host["c_build"]["commit"], "C provenance mismatch")
    development = verify_development(trial["development"])
    check_ack(trial)
    paired_verify(host, dict(build=trial["development"]["preparation"]))
    dispatch_verify(dispatch, host)
    require(host["platform"] == build["host"]["platform"], "changed platform")
    signatures = set()
    for window in host["rows"] + dispatch["rows"]:
        if window["status"] == "PASS":
            validate_ledger(window["raw"], build, window.get("spec", window)["server"],
                            window.get("exchange", "piggyback"))
            signature = tuple(window["raw"]["report"]["latencies_ns"])
            require(signature not in signatures, "same sample in two windows")
            signatures.add(signature)
    return development


def contrasts(dispatch):
    for size in (64, 4096):
        for runtime in ("coaptic-mio", "coaptic-async"):
            for peer in ("libcoap", "libcoap-handler"):
                arms = [[r["summary"] for r in dispatch["rows"] if r["status"] == "PASS"
                         and r["spec"]["bytes"] == size and r["spec"]["server"] == server]
                        for server in (runtime, peer)]
                values = [margins(*[[row[k] for row in arm] for arm in arms])
                          if all(len(a) == 4 for a in arms) else "open"
                          for k in ("server_cpu_ns", "server_cycles", "scheduled_p99_ns")]
                yield [size, runtime, peer, *values]


def ledger_controls(record):
    # Check raw boundaries directly so stale summaries cannot mask false passes.
    host = record["paired_host"]
    sample = host["rows"][0]
    def extended_window(raw):
        raw["resource_window_ns"] *= 100
        raw["phase_durations_seconds"]["resource_window"] = raw["resource_window_ns"]/1e9

    def inflated_peak(raw):
        for sample in (raw["before"], raw["idle"]["after"]):
            sample["client"]["memory"]["peak_wset"] = 10**12

    changes = (
        extended_window,
        lambda x: x["phase_durations_seconds"].update(total=0),
        lambda x: x["phase_durations_seconds"].update(measurement_and_report=0),
        lambda x: x["phase_durations_seconds"].update(total=float("inf")),
        lambda x: x["idle"].update(elapsed_ns=10**16),
        lambda x: x["idle"]["before"]["server"].update(cpu_system_seconds=-1),
        lambda x: x["after"]["server"].update(cpu_system_seconds=10**6),
        lambda x: x["after"]["client"].update(cpu_user_seconds=float("nan")),
        lambda x: x["after"]["server"]["memory"].update(rss=-1),
        inflated_peak,
        lambda x: x["report"].update(core_heap_limit_bytes=1),
        lambda x: x["report"].update(verification_heap_bytes=1),
        lambda x: x["report"].update(app_inline_bytes=1),
        lambda x: x["server_resources"].update(loop_future_borrowing_app_bytes=-1),
        lambda x: x["server_resources"].update(adapter_inline_bytes=1024),
        lambda x: x["server_resources"].update(runtime_heap_bytes=0),
    )
    for i, change in enumerate(changes):
        raw = deepcopy(sample["raw"])
        change(raw)
        try:
            validate_ledger(raw, host["build"], sample["server"], sample["exchange"])
        except (AssertionError, ValueError):
            continue
        raise AssertionError(f"accepted changed gate or storage input {i}")
    return len(changes)


def development_controls(run):
    def omit_timing(raw):
        del raw["report"]["dispatch_indices"], raw["report"]["start_delays_ns"]

    def swap_dispatch(raw):
        raw["report"]["dispatch_indices"][:2] = [1, 0]

    def impossible_cpu(raw):
        raw["after"]["server"]["cpu_user_seconds"] = 10**18
        raw["cpu_cost"] = cpu_cost(raw["before"], raw["after"], dev.OPERATIONS)

    def impossible_parallel_dispatch(raw):
        indices = raw["report"]["dispatch_indices"]
        index = indices.index(raw["concurrency"])
        indices[0], indices[index] = indices[index], indices[0]

    def omit_pools(raw):
        ledger = raw["server_resources"]
        ledger["app_including_adapter_bytes"] = ledger["adapter_inline_bytes"]

    changes = (
        omit_timing,
        swap_dispatch,
        impossible_cpu,
        lambda x: x["after"]["server"].update(process_cycles=1),
        lambda x: x["after"]["client"]["memory"].update(peak_wset=1),
        lambda x: x["cpu_cost"]["server"].update(total_seconds=-1),
        lambda x: x.update(cpu_boundary="excludes formatting"),
        lambda x: x.update(resource_window_ns=1),
        lambda x: x.update(independent_endpoints=True),
        lambda x: x["report"].update(operation_deadline_ms=0),
        lambda x: x["report"].update(timing_heap_bytes=dev.OPERATIONS*20),
        lambda x: x["report"].update(core_heap_limit_bytes=1),
        lambda x: x["report"].update(verification_heap_bytes=1),
        lambda x: x["report"].update(app_inline_bytes=1),
        lambda x: x["server_resources"].update(adapter_inline_bytes=1),
        omit_pools,
    )
    cases = [(0, change) for change in changes] + [
        (1, lambda x: x.update(report=run["cells"][0]["socket"]["report"])),
        (-1, impossible_parallel_dispatch),
        # One body's storage cannot support all four outstanding Calls.
        (-1, lambda x: x["report"].update(core_heap_limit_bytes=32768)),
    ]
    for i, (index, change) in enumerate(cases):
        altered = deepcopy(run)
        change(altered["cells"][index]["socket"])
        try:
            verify_development(altered)
        except ValueError:
            continue
        raise AssertionError(f"accepted changed development input {i}")
    return len(cases)


def tests(data):
    control = data["c_mode_control"]
    record = unpack(data["current_performance"]["payload"])
    verify(record, control)
    mutations = (
        lambda d: d["development"]["cells"][0]["socket"].update(platform="other"),
        lambda d: d["development"]["cells"][0]["socket"].update(message_type="non"),
        lambda d: d["paired_host"].update(platform="unverified"),
        lambda d: d["paired_host"]["rows"][0]["raw"].update(server_resources=None),
        lambda d: d["paired_host"]["rows"][0]["raw"]["server_resources"].update(response_exchange="invalid"),
        lambda d: d["dispatch_control"]["rows"][0]["raw"]["observed_sources"]["core"].update(tree="0"*40),
        lambda d: d["development"]["cells"][0]["socket"]["server_resources"].update(app_including_adapter_bytes=-1),
        lambda d: d["development"]["cells"][-1]["socket"]["server_resources"].update(security="unprotected"),
        lambda d: d["development"]["cells"][-1]["socket"]["server_resources"].update(app_requested_heap_bytes=0),
        lambda d: d["development"]["cells"].pop(),
        lambda d: d["development"]["reliability"][0].update(output="PASS"),
        lambda d: d["development"]["observe"][1]["report"].update(fresh_gets=0),
        lambda d: d["development"]["cells"][-1]["socket"]["server_resources"].update(tx_body_slots=0),
        lambda d: d["development"]["cells"][0]["core"]["report"].update(verified=0),
        lambda d: d["development"]["cells"][0]["socket"]["report"].update(completed=31),
        lambda d: d["ack_control"]["runs"].pop(),
        lambda d: d["paired_host"]["rows"][0]["summary"].update(scheduled_misses=-1),
        lambda d: d["paired_host"]["rows"][0]["raw"]["report"]["start_delays_ns"].pop(),
        lambda d: d["paired_host"]["server_hashes"].update(libcoap="0"*64),
        lambda d: d["dispatch_control"]["rows"].reverse(),
        lambda d: d["dispatch_control"]["wire"].pop(),
    )
    for i, change in enumerate(mutations):
        altered = deepcopy(record)
        change(altered)
        try:
            verify(altered, control)
        except (AssertionError, ValueError):
            continue
        raise AssertionError(f"accepted changed performance input {i}")
    total = len(mutations) + ledger_controls(record) + development_controls(record["development"])
    print(f"Checked development, ACK, paired and dispatch receipts. Rejected {total} changes.")


if __name__ == "__main__":
    tests(json.loads(Path(sys.argv[1]).read_bytes()))
