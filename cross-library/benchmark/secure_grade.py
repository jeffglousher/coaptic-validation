"""Offline replay for a single paced Windows, IPv4, established OSCORE GET window.

The enclosing campaign must pin the raw window, sources, host and binaries and
qualify the exchange separately. Native verification checks the complete response
on every operation. Its counters alone cannot prove individual packet ordering.
Retain the original raw report (including all three paired timing arrays).
"""
import json
import math
import re

import check_performance as controls
import native_diagnostic as native
from replay import require

NS = 1_000_000_000
RATE = 400
PERIOD = NS // RATE
WARM = 32
TICK = 15_625_000
FLOOR = 20
OPS = 6400
LONG_OPS = 16000
SHAPE = "separate-con"
ROLES = {"client", "server"}
CPU_GATE = "post-warmup ready/run to measured/report; excludes JSON formatting"
IDLE_SCOPE = "both endpoints after bootstrap and warmup, before run"
CYCLE_SCOPE = "process cycles sampled at the CPU gates before time and memory reads"
CPU_SCOPE = ("OS-accounted process user and system CPU; quantized; IPC/snapshot boundary overhead "
             "included; machine-wide interrupts/DPCs and unrelated kernel work not attributed; "
             "client reported separately")


def same(actual, expected):
    # JSON equality here distinguishes true, 1 and 1.0.
    return json.dumps(actual, sort_keys=True, allow_nan=False) == json.dumps(
        expected, sort_keys=True, allow_nan=False)


def fields(row, **expected):
    require(same({key: row[key] for key in expected}, expected), "different window profile")


def shape(row, names):
    require(type(row) is dict and set(row) == set(names.split()), "unexpected or missing fields")


def check_profile(raw, kind, size, ops):
    shape(raw, """schema report phase_durations_seconds resource_window_ns before after cpu_cost
          cpu_boundary server_kind requested_operations_per_second server_resources expected_exchange
          concurrency message_type independent_endpoints admission_diagnostics phase_timeout_seconds
          cpu_attribution_limit server_sha256 client_sha256 method psutil_version platform python
          observed_sources source_identity_limit idle windows_process_cycles""")
    shape(raw["report"], """bootstrap_echo_retries long_window paced_span_limit_seconds
          operation_deadline_ms outbound_datagram_limit minimum_planned_datagrams schema bytes
          requested_operations attempted completed failed unattempted failure concurrency
          message_type peak_pending cancelled_inflight pending_call_metadata_bytes rx_body_slots
          total_sent_datagrams warmup elapsed_ns scheduled_rate_ops_per_second achieved_ops_per_second
          scheduled_dispatch_span_ns pacing_late_operations pacing_missed_period_operations
          pacing_total_lateness_ns pacing_max_lateness_ns pacing_dropped_operations pacing_semantics
          received_datagrams sent_datagrams latencies_ns dispatch_indices start_delays_ns
          core_heap_limit_bytes app_inline_bytes verification_heap_bytes timing_heap_bytes
          udp_scratch_bytes policy security measurement readability_waits readability_timeouts""")
    shape(raw["phase_durations_seconds"], """server_startup_bind client_startup_and_warmup
          measurement_and_report resource_window cleanup total""")
    shape(raw["windows_process_cycles"], "counter scope cost")
    shape(raw["idle"], "before after elapsed_ns scope")
    shape(raw["observed_sources"], "core suite")
    for item in raw["observed_sources"].values():
        shape(item, "revision tree status")
        require(item["status"] == "" and all(re.fullmatch("[0-9a-f]{40}", item[k])
                for k in ("revision", "tree")), "unclean or unidentified checkout")
    require(raw["method"] == native.__doc__ and raw["cpu_attribution_limit"] == CPU_SCOPE
            and re.fullmatch(r"\d+\.\d+\.\d+", raw["psutil_version"])
            and re.fullmatch(r"3\.\d+\.\d+(?: \((?:tags/)?[^/\\\r\n]+\) \[[^/\\\r\n]+\])?", raw["python"])
            and re.fullmatch(r"Windows-[A-Za-z0-9._-]+", raw["platform"])
            and raw["source_identity_limit"] in ("source manifest from the build context",
                "checkout observations, not an independent binary build attestation"),
            "missing runtime or source context")
    require(kind in ("coaptic-async", "libcoap") and type(size) is int and size in (64, 4096)
            and type(ops) is int and (ops in (1600, OPS) or (ops == LONG_OPS and size == 64)), "unsupported protected window")
    fields(raw, schema="coaptic-native-cost/1", server_kind=kind, expected_exchange=SHAPE,
           concurrency=1, message_type="con", independent_endpoints=False,
           admission_diagnostics=False, requested_operations_per_second=RATE,
           phase_timeout_seconds=30 if ops == 1600 else 45, cpu_boundary=CPU_GATE)
    require(all(re.fullmatch("[0-9a-f]{64}", raw[k]) for k in ("client_sha256", "server_sha256"))
            and raw["client_sha256"] != raw["server_sha256"], "wrong platform or executable identity")
    fields(raw["idle"], scope=IDLE_SCOPE)
    fields(raw["windows_process_cycles"], counter="QueryProcessCycleTime", scope=CYCLE_SCOPE)
    ledger = raw["server_resources"]
    if kind == "libcoap":
        native.validate_c_handler(ledger, kind, size, "oscore", SHAPE)
    else:
        controls.validate_server_storage(ledger, kind)
        fields(ledger, response_exchange=SHAPE,
               nesting="scratch inside adapter inside App; loop future borrows separate App; "
                       "both inside outer setup future; do not sum nested owners",
               limits="inline component sizes only; complete outer setup future, core heap, response "
                      "body, runtime heap, thread and polling stacks, allocator and kernel costs "
                      "excluded and unknown")
        require(set(ledger) == {"schema", "server_kind", "response_exchange", "udp_scratch_bytes",
                               "adapter_inline_bytes", "app_including_adapter_bytes",
                               "loop_future_borrowing_app_bytes", "runtime_heap_bytes",
                               "runtime_stack_bytes", "nesting", "limits"},
                "unexpected async storage ledger")


def work(raw, kind, size, ops):
    report = raw["report"]
    native.validate_report(report, size, ops, "spin", "oscore", RATE)
    controls.validate_client_storage(report)
    require(all(report[k] < 2**63 for k in ("core_heap_limit_bytes", "pending_call_metadata_bytes",
                "app_inline_bytes")), "unrepresentable client storage")
    echo = int(kind == "libcoap")
    blocks = (size + 1023) // 1024
    planned = blocks * (ops + WARM + 1)
    packets = native.matched_packets(kind, "oscore", SHAPE, size, ops, WARM,
                                     concurrency=1, message_type="con", profile="host-control")
    # The authenticated Echo exchange is excluded from the timed window.
    # A C Echo challenge is piggybacked and adds one outbound request.
    fields(report, operation_deadline_ms=1000, bootstrap_echo_retries=echo, warmup=WARM,
           scheduled_dispatch_span_ns=(ops-1)*PERIOD,
           long_window=False, paced_span_limit_seconds=120, outbound_datagram_limit=60_000,
           minimum_planned_datagrams=planned, total_sent_datagrams=2*planned+echo,
           sent_datagrams=packets, received_datagrams=packets, readability_waits=0,
           readability_timeouts=0, timing_heap_bytes=24*ops, verification_heap_bytes=2*size)
    require(report["pacing_semantics"] == (
              "absolute operation-start deadlines; bounded outstanding Calls; late starts catch up "
              "without dropping; elapsed includes pacing; latencies exclude pacing")
            and report["measurement"] == (
              "Coaptic client diagnostic; complete body verification under selected security; "
              "setup excluded; no durable recovery; heap request excludes allocator overhead; "
              "App inline includes UDP scratch"), "wrong measurement semantics")
    # Single outstanding CON means completion order must equal dispatch order.
    require(report["dispatch_indices"] == list(range(ops)), "reordered serial work")
    service = report["latencies_ns"]
    require(all(0 < value < NS for value in service), "impossible successful service duration")
    # Reconstruct due, actual start and completion from the paired samples.
    scheduled = native.paired_completions(report, RATE, 1, False)
    return service, scheduled, packets


def ticks(snapshot):
    count = 0
    for key in ("cpu_user_seconds", "cpu_system_seconds"):
        value = snapshot[key]
        require(type(value) in (int, float) and math.isfinite(value) and value >= 0
                and value * 64 == int(value * 64), "off-grid process CPU")
        count += int(value * 64)
    return count


def endpoint(raw, role, ops, *, processors=1):
    idle, before, after = (gate[role] for gate in
                           (raw["idle"]["before"], raw["before"], raw["after"]))
    for snapshot in (idle, before, after):
        shape(snapshot, "cpu_user_seconds cpu_system_seconds memory process_memory process_cycles")
        shape(snapshot["memory"], """rss vms num_page_faults peak_wset wset peak_paged_pool
              paged_pool peak_nonpaged_pool nonpaged_pool pagefile peak_pagefile private""")
        require(same(snapshot["process_memory"], dict(schema="coaptic-proc-memory/1",
                     available=False, reason="unsupported_platform")), "wrong memory collector")
        cycles = snapshot["process_cycles"]
        memory = snapshot["memory"]
        require(type(cycles) is int and 0 < cycles < 2**64, "invalid cycle counter")
        require(all(type(v) is int and 0 <= v < 2**63 for v in memory.values())
                and memory["num_page_faults"] < 2**32
                and memory["wset"] == memory["rss"] <= memory["peak_wset"]
                and memory["vms"] == memory["pagefile"] <= memory["peak_pagefile"]
                and memory["paged_pool"] <= memory["peak_paged_pool"]
                and memory["nonpaged_pool"] <= memory["peak_nonpaged_pool"],
                "contradictory process memory")
    for k in ("peak_pagefile", "peak_paged_pool", "peak_nonpaged_pool", "num_page_faults"):
        require(idle["memory"][k] <= before["memory"][k] <= after["memory"][k],
                "lifetime counter regressed")
    # Process counters include all threads. The caller supplies the fixed
    # concurrency ceiling, never a value inferred from observed costs.
    require(type(processors) is int and 1<=processors<=256,"invalid processor limit")
    idle_cycles = before["process_cycles"] - idle["process_cycles"]
    active_cycles = after["process_cycles"] - before["process_cycles"]
    require(0 <= idle_cycles <= 10*(processors*raw["idle"]["elapsed_ns"] + 2*TICK)
            and 0 < active_cycles <= 10*(processors*raw["resource_window_ns"] + 2*TICK),
            "implausible process cycle delta")
    # Totals start at process creation. A common artificial offset cancels
    # in all deltas, but the end snapshot still must fit its enclosing lifetime.
    lifetime = processors*round(raw["phase_durations_seconds"]["total"] * NS) + 2*TICK
    require(ticks(after)*TICK <= lifetime and after["process_cycles"] <= 10*lifetime,
            "cumulative counters exceed process lifetime")
    count = ticks(after) - ticks(before)
    return dict(cpu_ns=count*TICK, cpu_ns_per_completion=count*TICK/ops, ticks=count,
                cycles_per_completion=active_cycles/ops,
                idle_cpu_ns=(ticks(before)-ticks(idle))*TICK,
                private_before=before["memory"]["private"], private_after=after["memory"]["private"],
                peak_wset=after["memory"]["peak_wset"])


def gates(raw, ops):
    # Both peers are single-worker fixtures, so the bound is tighter than
    # machine-wide processor count. validate_gates also checks memory and nesting.
    controls.validate_gates(raw, {"logical_cpus": 1})
    phases = raw["phase_durations_seconds"]
    budget = raw["phase_timeout_seconds"]
    require(all(0 < phases[k] <= budget for k in ("server_startup_bind", "client_startup_and_warmup",
                "cleanup", "resource_window"))
            and phases["measurement_and_report"] <= 2*budget
            and raw["idle"]["elapsed_ns"] <= budget*NS,
            "invalid measurement gate")
    before, after = raw["before"], raw["after"]
    require(set(before) == set(after) == set(raw["idle"]["before"]) == ROLES
            and same(raw["idle"]["after"], before), "wrong endpoint set or disconnected gates")
    require(same(raw["cpu_cost"], native.cpu_cost(before, after, ops))
            and same(raw["windows_process_cycles"]["cost"],
                     native.process_cycle_cost(before, after, ops)), "cost or denominator changed")
    return {role: endpoint(raw, role, ops) for role in ("client", "server")}


def summary(values):
    ordered = sorted(values)
    # Nearest ranks, including the lower middle for even populations.
    return ordered[(len(values)-1)//2], ordered[(len(values)*99-1)//100], ordered[-1]


def grade(raw, kind, size, *, ops=OPS):
    """Check one complete observation. Keep unresolved CPU and timing costs visible.

    1,600 operations and a 30 s gate are available only for historical regression
    checks. A complete observation alone makes no CPU, memory or product claim.
    """
    try:
        check_profile(raw, kind, size, ops)
        service, scheduled, packets = work(raw, kind, size, ops)
        costs = gates(raw, ops)
        report = raw["report"]
        elapsed = report["elapsed_ns"]
        p50, p99, peak = summary(service)
        s50, s99, slowest = summary(scheduled)
        missed = report["pacing_missed_period_operations"]
        late = sum(t >= PERIOD for t in scheduled)
        # Compare integer durations on each clock to the same declared target.
        # No rounding near the inclusive 1% duration and exclusive 1% miss gates.
        target = ops * PERIOD
        paced = (all(abs(n-target)*100 <= target for n in (elapsed, raw["resource_window_ns"]))
                 and missed * 100 < ops and late * 100 < ops and slowest < NS)
        return dict(completed=ops, verified_bytes=ops*size, datagrams_each_way=packets,
                    elapsed_ns=elapsed, useful_per_second=ops*NS/elapsed,
                    service_p50_ns=p50, service_p99_ns=p99, service_max_ns=peak,
                    jitter_ns=p99-p50, scheduled_p50_ns=s50, scheduled_p99_ns=s99,
                    scheduled_max_ns=slowest, scheduled_jitter_ns=s99-s50,
                    scheduled_misses=late, missed_starts=missed,
                    over_service_deadline=sum(t >= NS for t in service),
                    cpu_floor_met=all(v["ticks"] >= FLOOR for v in costs.values()),
                    timing_eligible=paced, **costs)
    except (KeyError, TypeError, IndexError, AttributeError, OverflowError) as exc:
        raise ValueError("incomplete or ill-typed protected observation") from exc
