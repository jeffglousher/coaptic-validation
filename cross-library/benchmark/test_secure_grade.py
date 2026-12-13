"""Synthetic, offline mutation tests for the protected GET screen. No sockets."""
from copy import deepcopy
import json
import unittest

import secure_grade as screen


def samples(ticks=20):
    def endpoint(offset):
        return dict(cpu_user_seconds=(1+ticks*offset)/64, cpu_system_seconds=0.0,
                    process_cycles=1_000_000+offset*1_250_000_000,
                    process_memory=dict(schema="coaptic-proc-memory/1", available=False,
                                        reason="unsupported_platform"),
                    memory=dict(vms=1024000, rss=4096000, wset=4096000, private=1024000,
                                peak_wset=5000000, pagefile=1024000, peak_pagefile=1024000,
                                paged_pool=20544, peak_paged_pool=20544,
                                nonpaged_pool=6144, peak_nonpaged_pool=6144, num_page_faults=510))
    return [dict(server=endpoint(i), client=endpoint(i)) for i in (0, 1)]


def recost(raw):
    start, end = raw["before"], raw["after"]
    n = raw["report"]["completed"]
    raw["cpu_cost"] = screen.native.cpu_cost(start, end, n)
    raw["windows_process_cycles"]["cost"] = screen.native.process_cycle_cost(start, end, n)


def pacing(report):
    delays = report["start_delays_ns"]
    report.update(pacing_total_lateness_ns=sum(delays), pacing_max_lateness_ns=max(delays),
                  pacing_late_operations=sum(x > 0 for x in delays),
                  pacing_missed_period_operations=sum(x >= 2_500_000 for x in delays))


def fixture(kind="libcoap", size=64, n=6400, ticks=20):
    blocks = 1 if size == 64 else 4
    total = blocks*(n+33)
    echo = int(kind == "libcoap")
    elapsed = n*2_500_000
    report = dict(schema="coaptic-native-complete/1", bytes=size, policy="spin", security="oscore",
                  concurrency=1, message_type="con", peak_pending=1, scheduled_rate_ops_per_second=400,
                  warmup=32, elapsed_ns=elapsed, scheduled_dispatch_span_ns=elapsed-2_500_000,
                  bootstrap_echo_retries=echo, minimum_planned_datagrams=total,
                  outbound_datagram_limit=60000, total_sent_datagrams=2*total+echo,
                  sent_datagrams=2*n*blocks, received_datagrams=2*n*blocks,
                  long_window=False, paced_span_limit_seconds=120, operation_deadline_ms=1000,
                  requested_operations=n, completed=n, attempted=n, failed=0, unattempted=0,
                  failure=None, cancelled_inflight=0, rx_body_slots=1, pacing_dropped_operations=0,
                  pending_call_metadata_bytes=352, verification_heap_bytes=2*size,
                  app_inline_bytes=12824, udp_scratch_bytes=1473, core_heap_limit_bytes=25000,
                  timing_heap_bytes=24*n, readability_waits=0, readability_timeouts=0,
                  dispatch_indices=list(range(n)), latencies_ns=[100000]*n,
                  start_delays_ns=[20000]*n, achieved_ops_per_second=400.0)
    report.update(pacing_semantics="absolute operation-start deadlines; bounded outstanding Calls; "
                  "late starts catch up without dropping; elapsed includes pacing; latencies exclude pacing",
                  measurement="Coaptic client diagnostic; complete body verification under selected "
                  "security; setup excluded; no durable recovery; heap request excludes allocator "
                  "overhead; App inline includes UDP scratch")
    pacing(report)
    if echo:
        ledger = dict(schema="libcoap-bench/1", handler="stock", security="oscore",
                      representation_bytes=size, representation_heap_bytes=size, validator="fixture")
    else:
        ledger = dict(schema="coaptic-native-server-resources/2", server_kind=kind,
                      response_exchange="separate-con", udp_scratch_bytes=2049,
                      adapter_inline_bytes=2096, app_including_adapter_bytes=13416,
                      loop_future_borrowing_app_bytes=11448, runtime_heap_bytes=None,
                      runtime_stack_bytes=None,
                      nesting="scratch inside adapter inside App; loop future borrows separate App; "
                              "both inside outer setup future; do not sum nested owners",
                      limits="inline component sizes only; complete outer setup future, core heap, "
                             "response body, runtime heap, thread and polling stacks, allocator and "
                             "kernel costs excluded and unknown")
    before, after = samples(ticks)
    raw = dict(schema="coaptic-native-cost/1", server_kind=kind, expected_exchange="separate-con",
               requested_operations_per_second=400, concurrency=1, message_type="con",
               independent_endpoints=False, admission_diagnostics=False, server_resources=ledger,
               phase_timeout_seconds=30 if n == 1600 else 45,
               cpu_boundary="post-warmup ready/run to measured/report; excludes JSON formatting",
               resource_window_ns=elapsed, report=report, before=before, after=after,
               phase_durations_seconds=dict(resource_window=elapsed/1e9, measurement_and_report=elapsed/1e9+0.5,
                                           server_startup_bind=.05, client_startup_and_warmup=.1,
                                           cleanup=.02, total=elapsed/1e9+2.0),
               windows_process_cycles=dict(counter="QueryProcessCycleTime",
                   scope="process cycles sampled at the CPU gates before time and memory reads"),
               idle=dict(elapsed_ns=10**9, before=deepcopy(before), after=deepcopy(before),
                         scope="both endpoints after bootstrap and warmup, before run"),
               method=screen.native.__doc__, cpu_attribution_limit=screen.CPU_SCOPE,
               python="3.14.4", psutil_version="7.2.2",
               source_identity_limit="source manifest from the build context",
               observed_sources={k: dict(revision="1"*40, tree="2"*40, status="")
                                 for k in ("suite", "core")},
               platform="Windows-11", client_sha256="1"*64, server_sha256="2"*64)
    recost(raw)
    return raw


class ProtectedWindow(unittest.TestCase):
    def test_complete_nearest_ranks_and_separate_costs(self):
        for kind in ("coaptic-async", "libcoap"):
            for size in (64, 4096):
                raw = fixture(kind, size)
                report = raw["report"]
                report["latencies_ns"][-65:] = [150000] + [190000]*64
                original = deepcopy(raw)
                result = screen.grade(raw, kind, size)
                self.assertEqual(raw, original)
                self.assertTrue(result["timing_eligible"] and result["cpu_floor_met"])
                self.assertEqual(result["service_p99_ns"], 150000)
                self.assertEqual(result["scheduled_p99_ns"], 170000)
                self.assertEqual(result["scheduled_max_ns"], 210000)
                self.assertEqual(result["jitter_ns"], 50000)
                self.assertEqual(result["verified_bytes"], size*6400)
                self.assertEqual(result["datagrams_each_way"], 12800 if size == 64 else 51200)
                self.assertEqual(result["server"]["cpu_ns_per_completion"], 312500000/6400)
                self.assertEqual(result["client"]["ticks"], 20)
                self.assertNotIn("sha256", json.dumps(result, allow_nan=False))

    def test_legacy_is_opt_in_and_ticks_are_per_endpoint(self):
        raw = fixture(n=1600)
        with self.assertRaises(ValueError):
            screen.grade(raw, "libcoap", 64)
        for role in ("client", "server"):
            data = deepcopy(raw)
            data["after"][role]["cpu_user_seconds"] -= 1/64
            recost(data)
            cost = screen.grade(data, "libcoap", 64, ops=1600)
            self.assertFalse(cost["cpu_floor_met"])
            self.assertEqual(cost[role]["ticks"], 19)
        with self.assertRaises(ValueError):
            screen.grade(raw, "libcoap", 64, ops=1600.0)

    def test_resolution_misses_and_denominators(self):
        for misses in (159,160):
            raw=fixture(n=16000)
            report=raw["report"]
            report["start_delays_ns"][:misses]=[2_400_000]*misses
            pacing(report)
            out=screen.grade(raw,"libcoap",64,ops=16000)
            self.assertEqual(out["missed_starts"],0)
            self.assertEqual(out["scheduled_misses"],misses)
            self.assertIs(out["timing_eligible"],misses==159)
            self.assertEqual(out["server"]["cpu_ns_per_completion"],19531.25)
            for i in range(0,2*misses,2):
                report["start_delays_ns"][i:i+2]=[2_500_000,200_000]
            pacing(report)
            out=screen.grade(raw,"libcoap",64,ops=16000)
            self.assertEqual(out["missed_starts"],misses)
            self.assertIs(out["timing_eligible"],misses==159)
        for size,n in ((4096,16000),(64,15999),(64,16001)):
            with self.assertRaisesRegex(ValueError,"unsupported protected window"):
                screen.grade(fixture(size=size,n=n),"libcoap",size,ops=n)
        raw=fixture(n=16000)
        raw["report"]["latencies_ns"][-1]=screen.NS
        with self.assertRaises(ValueError):
            screen.grade(raw,"libcoap",64,ops=16000)

    def test_boundaries_are_integer_comparisons(self):
        for lag in (160_000_000, 160_000_001):
            raw = fixture()
            raw["resource_window_ns"] += lag
            raw["phase_durations_seconds"]["resource_window"] = raw["resource_window_ns"]/1e9
            result = screen.grade(raw, "libcoap", 64)
            self.assertIs(result["timing_eligible"], lag == 160_000_000)
        for misses in (63, 64):
            raw = fixture()
            r = raw["report"]
            # Each two-period group begins one period late and then catches up.
            for i in range(0, 2*misses, 2):
                r["start_delays_ns"][i:i+2] = [2_500_000, 200_000]
            pacing(r)
            result = screen.grade(raw, "libcoap", 64)
            self.assertIs(result["timing_eligible"], misses == 63)
            self.assertEqual(result["missed_starts"], misses)
            self.assertEqual(result["scheduled_misses"], misses)

    def test_completion_budget_is_separate_from_start_delay(self):
        for misses in (63, 64, 6400):
            raw = fixture()
            r = raw["report"]
            r["start_delays_ns"][:misses] = [2_400_000]*misses
            pacing(r)
            result = screen.grade(raw, "libcoap", 64)
            self.assertEqual(result["missed_starts"], 0)
            self.assertEqual(result["scheduled_misses"], misses)
            self.assertIs(result["timing_eligible"], misses == 63)

    def test_no_swapped_or_incomplete_receipts(self):
        base = fixture()
        for path, value in (
                ("after.server.memory.vms", 2**63), ("after.server.memory.num_page_faults", 2**33),
                ("report.pending_call_metadata_bytes", 2**128), ("report.core_heap_limit_bytes", 2**128),
                ("report.scheduled_dispatch_span_ns", 15_997_500_000.0),
                ("cpu_attribution_limit", "all kernel work"), ("python", "3.14.4/untrusted"),
                ("extra", True), ("report.unverified", True), ("after.client.memory.extra", 0),
                ("report.measurement", "handshake"), ("observed_sources.core.status", "dirty"),
                ("server_kind", "coaptic-async"), ("expected_exchange", "piggyback"),
                ("cpu_boundary", "measurement plus formatting"), ("phase_timeout_seconds", 30),
                ("server_sha256", "1"*64), ("server_resources.handler", "handler-separate"),
                ("server_resources.representation_heap_bytes", 0), ("report.security", "unprotected"),
                ("report.bootstrap_echo_retries", True), ("report.bootstrap_echo_retries", 0),
                ("report.total_sent_datagrams", 12868), ("report.minimum_planned_datagrams", 6400),
                ("report.received_datagrams", 12801), ("report.sent_datagrams", 12801),
                ("report.warmup", 33), ("report.completed", 6399), ("report.failed", False),
                ("report.operation_deadline_ms", 999), ("report.pacing_missed_period_operations", 1),
                ("report.verification_heap_bytes", 64), ("report.timing_heap_bytes", 160000),
                ("report.udp_scratch_bytes", 1152), ("report.latencies_ns.0", 0),
                ("report.start_delays_ns.1", True), ("report.dispatch_indices.300", 0),
                ("report.latencies_ns.0", 3_000_000), ("report.latencies_ns.0", 10**9),
                ("report.achieved_ops_per_second", float("nan")),
                ("idle.after.client.memory.private", 1024), ("phase_durations_seconds.total", 16),
                ("idle.elapsed_ns", 999_999_999), ("resource_window_ns", 1),
                ("after.server.memory.private", -1), ("after.client.memory.rss", 1),
                ("after.client.memory.peak_wset", 4999999), ("after.server.process_cycles", 450),
                ("windows_process_cycles.cost.client.cycles", 0),
                ("cpu_cost.server.total_seconds", False), ("before.server.cpu_user_seconds", 0)):
            with self.subTest(path=path), self.assertRaises(ValueError):
                raw = deepcopy(base)
                cursor = raw
                for key in path.split(".")[:-1]:
                    cursor = cursor[key]
                last = path.split(".")[-1]
                cursor[int(last) if last.isdigit() else last] = value
                screen.grade(raw, "libcoap", 64)

    def test_oversized_bind_despite_plausible_total(self):
        raw = fixture()
        raw["phase_durations_seconds"].update(server_startup_bind=400, total=420)
        with self.assertRaises(ValueError):
            screen.grade(raw, "libcoap", 64)

    def test_lifetime_counters_cannot_have_common_offset(self):
        for key, delta in (("cpu_user_seconds", 7200), ("process_cycles", 2**63)):
            with self.subTest(key=key), self.assertRaises(ValueError):
                raw = fixture()
                for gate in raw["before"], raw["after"], raw["idle"]["before"], raw["idle"]["after"]:
                    gate["server"][key] += delta
                recost(raw)
                screen.grade(raw, "libcoap", 64)

    def test_recomputed_costs_cannot_hide_impossible_usage(self):
        for key, value in (("cpu_user_seconds", 19.0), ("cpu_system_seconds", 0.000001),
                           ("process_cycles", 2**64-1)):
            with self.subTest(key=key), self.assertRaises(ValueError):
                raw = fixture()
                raw["after"]["client"][key] = value
                recost(raw)
                screen.grade(raw, "libcoap", 64)
        raw = fixture("coaptic-async")
        raw["server_resources"]["runtime_heap_bytes"] = 0
        with self.assertRaises(ValueError):
            screen.grade(raw, "coaptic-async", 64)
