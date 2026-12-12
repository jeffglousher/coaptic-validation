"""Render a saved benchmark result without rerunning any endpoint."""

import argparse
import json
from pathlib import Path


def clean(value):
    return str(value).replace("|", r"\|").replace("\n", " ")


def table(lines, headers, rows):
    lines.extend(["", "| " + " | ".join(headers) + " |",
                  "| " + " | ".join("---" for _ in headers) + " |"])
    for row in rows:
        lines.append("| " + " | ".join(map(clean, row)) + " |")
    lines.append("")


def rfc_link(reference):
    number, section = reference.split("#")
    return f"[RFC {number}, {section.replace('-', ' ')}](https://www.rfc-editor.org/rfc/rfc{number}.html#{section})"


def render(report):
    inventory = report["implementations"]
    labels = {key: impl["name"] for key, impl in inventory.items()}
    results = report["results"]
    cases = report["cases"]
    lines = [
        "# CoAP cross-library benchmark",
        "",
        f"Run {report['generated_utc']} · Profile `{report['profile']}`",
        "",
        "The protocol and reliability matrices use the same wire criteria for each library and role. "
        "The interoperability matrix records directed exchanges between separate endpoint processes. "
        "[Machine-readable results](results.json) include observed datagrams where the wire oracle was used.",
        "",
        "A PASS applies to the case, role, adapter and configuration shown. Optional capabilities and planned "
        "cases do not count toward a compliance percentage. Where an adapter supplies behavior, results apply "
        "to the combined endpoint.",
        "",
        "## Implementations",
    ]
    table(lines, ["Library", "Reference versions", "Observed version", "Adapter status", "Configuration"], (
        (labels[key], impl["version"], impl.get("observed_version") or "—",
         impl["adapter"] + (f" · {impl['reason']}" if impl.get("reason") else ""), impl.get("configuration", "—"))
        for key, impl in inventory.items()
    ))
    commit = inventory.get("coaptic", {}).get("built_checkout_commit")
    if commit:
        lines.append(f"The Coaptic adapter used in this run was built with the lockfile from a clean source checkout at `{commit}`.")
    else:
        lines.append("This run does not verify a clean checkout for the bundled build. See the recorded executable hashes and build data.")
    lines.append("")
    if "five_server" in report:
        import comparisons
        comparisons.markdown(report, lines, table)
    if any(key in report for key in ("link_schedule", "atomic_server", "current_performance")):
        import check_link
        import check_performance as perf
        import check_paired_host as paired
        import check_dispatch as dispatch
        totals, grades = check_link.verify(report)
        links = report["link_schedule"]
        policy = links["policy"]
        lines.extend(["## Directed link faults on the candidate", "",
                      f"Runner `{links['runner']}`. " + policy["scope"], "",
                      policy["seed"], "", policy["obligation"], "", policy["limits"], "",
                      "See `link_schedule.rows` for timed trial and fresh-client datagrams. "
                      "A failed request can prevent injection. Fresh success never overrides a failure."])
        lines.extend(["", "The first run at `75af47b` in `initial_link_schedule` recorded 52 PASS, "
                      "four FAIL and four PARTIAL. Missing exit codes prevented grading four coap-rs "
                      "clients. The complete rerun below captured exits before release of block 2. "
                      "Go sent M=1 before injection. These outcomes apply to the tested client adapters."])
        table(lines, ["ID", "Procedure", "Requirements", "PASS", "FAIL", "Injected", "Fresh PASS", "Useful"],
              ((key, case["procedure"], ", ".join(map(rfc_link, case["rfc"])), counts["PASS"],
                counts["FAIL"], counts["fault_reached"], counts["fresh"], counts["useful"])
               for key, case in policy["cases"].items() for counts in [totals[key]]))
        table(lines, ["ID", "Client", "Server", "Trial", "Injected", "Fresh", "Useful"],
              ((row["case"], row["client"], row["server"], o["status"], o["fault_reached"],
                o["recovery"], o["useful"]) for row in links["rows"] for o in [row["outcome"]]))
        profile = report["atomic_server"]["profile"]
        lines.extend(["## Atomic Block1 server recovery", "", profile["transport"], "",
                      profile["requirement"], "", profile["gap"], "", profile["reduce"], "",
                      ", ".join(map(rfc_link, profile["rfc"])), "", profile["limits"], "",
                      "See `atomic_server.rows` for all indexed issues and wire exchanges."])
        table(lines, ["Server", "Case", "Grade", "Accepted:called", "Exchanges", "Timeouts", "Issues"],
              ((name, mode, g["status"], ", ".join(g["counts"]), g["exchanges"], g["timeouts"],
                ", ".join(dict.fromkeys(reason for _, reason in g["issues"])) or "-")
               for name, modes in grades.items() for mode, g in modes.items()))
        section = report["current_performance"]
        trial = perf.unpack(section["payload"])
        resources = perf.verify(trial, report["c_mode_control"])
        lines.extend(["## Candidate Windows timing and storage", "",
                      f"**{section['status']}**. Core `{perf.CORE}`, runner `{perf.RUNNER}`.",
                      "", section["procedure"], "", section["expected"], "", section["limits"], "",
                      "Decode `current_performance.payload` with `check_performance.unpack` "
                      "for per-request timings, verified rates, failures, idle cost and process memory."])
        rows, margins = paired.tables(trial["paired_host"])
        lines.extend(["Every paired workload includes at least one server window below 20 ticks. "
                      "Treat all paired and dispatch CPU readings as unresolved raw diagnostics. "
                      "Cycle differences are separate measurements.", ""])
        table(lines, ["Workload", "Server CPU difference", "Server cycle difference"],
              ((case, "Unresolved", cycles) for case, _, cycles in margins))
        table(lines, ["Workload", "Server", "Windows", "Late starts", "Late finishes", "Service p99 us",
                      "Scheduled p99 us", "Service p99-p50 us", "Client CPU us/read", "Server CPU us/read",
                      "Server cycles/read", "Zero CPU windows"], rows)
        lines.extend(["### Unprotected dispatch controls", "",
                      "Four windows per arm and size, rotating order. C handler uses explicit block ranges. "
                      "The stock path can retain transfer state."])
        table(lines, ["Bytes", "Server", "C peer", "CPU difference", "Cycle difference", "Scheduled p99 difference"],
              ((*row[:3], "Unresolved", *row[4:]) for row in perf.contrasts(trial["dispatch_control"])))
        table(lines, ["Bytes", "Server", "Windows", "Late starts", "Late finishes", "Service p99 us",
                      "Scheduled p99 us", "Client CPU us/read", "Server CPU us/read", "Client cycles/read",
                      "Server cycles/read"], dispatch.rows(trial["dispatch_control"]))
        lines.extend(["### Development controls", "",
                      "Separate 32-read runs. The app includes its adapter. Heap is requested storage. "
                      "The loop future borrows the app. Neither compiler stack peaks nor allocator overhead "
                      "can be inferred by adding these columns."])
        table(lines, ["Profile", "Security", "Mode", "Concurrency", "Peak pending", "Verified",
                      "Median us", "p95 us", "App B", "Requested heap B", "Borrowing future B"], resources)
    if "deadline_experiment" in report:
        import check_deadline
        item = report["deadline_experiment"]
        data = perf.unpack(item["payload"])
        groups = check_deadline.verify(data, trial)
        result, reasons, comparisons = check_deadline.verdict(groups)
        if item["status"] != result:
            raise ValueError("inconsistent deadline experiment verdict")
        lines.extend(["## Empty Observe table experiment", "",
                      f"**{result}** for adopting the shortcut. " + (", ".join(reasons) or "All experiment checks met."),
                      "", item["procedure"], "", item["expected"], "", item["limits"], "",
                      "Median [min, max] across windows. Positive differences mean higher cost for the first arm. "
                      "A and D use the exact same original executable, B the experimental executable, C stock libcoap. "
                      "The original band pools A and D. Differences between D and A show repeat variability."])
        table(lines, ["Case", "Metric", "Original", "B", "C", "B vs original", "B vs C", "D vs A"],
              comparisons)
        table(lines, ["Bytes", "Security", "Arm", "Verified", "Late finishes", "Service p99 ns",
                      "Client CPU ns/read", "Client cycles/read", "Useful reads/s"],
              ((size, security, arm, len(stats)*check_deadline.OPS, sum(s["scheduled_misses"] for s in stats),
                *(paired.band([s[k] for s in stats]) for k in
                  ("p99_ns", "client_cpu_ns", "client_cycles", "useful_per_second")))
               for (size, security), arms in groups.items() for arm, stats in sorted(arms.items())))
    if "reverse_tokens" in report:
        import check_reverse
        proof = report["reverse_tokens"]
        policy = proof["policy"]
        lines.extend(["## Reverse protected writes and recovery", "",
                      f"Runner `{proof['runner']}`. " + policy["scope"], "",
                      policy["expected"], "", policy["limits"], "",
                      ", ".join(map(rfc_link, policy["rfc"])), "",
                      "See `reverse_tokens.cases` for the authenticated Echo retry, separate replies, "
                      "tag change and independent counter reads. The authenticated counter read establishes the observed effect after the unprotected 4.00."])
        table(lines, ["Token B", "Initial sequence", "Echo retries", "Write", "Reply", "Counter", "Grade"],
              check_reverse.verify(proof, report))
    if "candidate_soak" in report:
        import check_long
        soak = report["candidate_soak"]
        check_long.verify_interruption(soak["interrupted"], report["candidate_common"])
        counts = check_long.verify(soak, report["candidate_common"])
        lines.extend(["## Candidate R-SERVER-1800", "",
                      f"Core `{check_long.CORE}`, runner `{check_long.RUNNER}`. "
                      "Five long-lived Windows loopback servers. One abandoned Block2 per 30 s interval, "
                      "26 useful reads per server including two recovery reads. Debug Rust adapters. "
                      "Concurrent local validation activity. No CPU ranking or persistence claim. "
                      "See `candidate_soak.plan.policy` for thresholds and `candidate_soak.epochs` "
                      "for packet and process observations. The previous run at 75af47b stopped at "
                      "43 intervals during a restart. Its observations remain PARTIAL in "
                      "`candidate_soak.interrupted` and contribute no samples to the complete run.", "",
                      soak["plan"]["policy"]["schedule"], "", soak["plan"]["policy"]["expected"]])
        table(lines, ["Server", "Status", "Verified", "Abandoned", "Recovered", "Late", "Slow",
                      "Short gaps", "Failures", "Private growth B", "Peak RSS B", "Block p95 ns",
                      "First p95 ns", "Last p95 ns", "Drift ns", "Max ns", "Process CPU s"],
              ((peer, *(s[k] for k in ("status", "verified", "abandoned", "recovered", "late",
                 "slow", "short_gaps", "failures", "peak_private_growth", "peak_rss", "block_p95_ns",
                 "first_p95_ns", "last_p95_ns", "drift_ns", "max_ns", "cpu_seconds")))
               for peer, s in counts.items()))
    if "candidate_common" in report:
        from hashlib import sha256
        import check_current
        current = report["candidate_common"]
        if sha256(json.dumps(current, sort_keys=True).encode()).hexdigest() != "bf70a4e521410af6e6222d455ea4648ae112c1948d22da62ec77e3f5953afabd":
            raise ValueError("unexpected current matrix")
        counts, totals, changes = check_current.verify(report)
        if counts != report["release_inventory"]["rows"] or changes:
            raise ValueError("unexpected case changes")
        lines.extend(["## Current candidate common UDP run", "",
                      f"Suite {current['suite_checkout']['commit'][:12]}, "
                      f"Coaptic {current['coaptic_checkout']['candidate_commit'][:12]}. "
                      + ", ".join(f"{n} {status}" for status, n in sorted(totals.items())) + ".", "",
                      "All case, role and pair verdicts match the discovery run cell by cell. "
                      "The required subset table also applies to this repeat. Rust adapters rebuilt. "
                      "C and Go executable digests match the build receipts in discovery_run. "
                      "Strict exit 1 preserves ten failed Go client Block2 follow-ups. "
                      "See `candidate_common.results` for independent observations and reasons. "
                      "Earlier process, physical and soak results retain their own revisions.", ""])
    if "release_inventory" in report or "paired_control" in report:
        from release_inventory import audit
        plan = audit(report)
        totals = [sum(column) for column in list(zip(*plan["rows"]))[2:]]
        lines.extend(["## Required UDP endpoint subset", "",
                      f"Suite **{report['suite_readiness']}**. Coaptic qualification "
                      f"**{report['coaptic_qualification']}**. Reference catalog run "
                      f"`{plan['suite'][:12]}` against `{plan['core'][:12]}`. "
                      "These counts cover " + ", ".join(plan["stacks"]) + ". "
                      "Each directed pair row requires both directions for each distinct pair. "
                      "No exclusions were applied to these endpoints. Unresolved conditional "
                      "requirements stay open. All ten failures were go-coap client requests "
                      "with M set on Block2 (RFC 7959 sections 2.2 and 2.3). The relay never forwarded "
                      "the offending request. Five cases stopped before the planned loss, leaving "
                      "recovery unmeasured. No server failure follows.", "",
                      "This inventory was derived after the run. It does not establish a preregistered "
                      "release plan. See `discovery_run.results` for the underlying verdicts and reasons. "
                      "The broader historical tables below also include the codec and additional candidates. "
                      "Separate process and device observations do not fill these cells. "
                      "LAN, physical-to-cloud, timing, memory and soak qualification remain open."])
        table(lines, plan["columns"], [*plan["rows"], ["Total", "all", *totals]])
    standalone = {(row["case"], row["role"], row["implementation"]): row["status"]
                  for row in results if row["role"] != "pair"}
    for group in ("Protocol", "Reliability", "Security"):
        group_cases = [case for case in cases if case["group"] == group and case["role"] != "pair"]
        if not group_cases:
            continue
        lines.append(f"## {group} outcomes against the common reference")
        for role in ("client", "server"):
            role_cases = [case for case in group_cases if case["role"] in (role, "both")]
            if not role_cases:
                continue
            lines.extend(["", f"### {role.capitalize()}"])
            table(lines, ["Case", *labels.values()], (
                (case["id"], *(standalone[case["id"], role, key] for key in labels))
                for case in role_cases
            ))

    lines.append("## Directed interoperability")
    pairs = {(row["case"], row["client"], row["server"]): row["status"] for row in results if row["role"] == "pair"}
    pair_cases = [case for case in cases if case["role"] == "pair" and not case.get("pending")]
    for case in pair_cases:
        lines.extend(["", f"### {case['id']} — {case['expect']}"])
        table(lines, ["Client ↓ / Server →", *labels.values()], (
            (name, *(pairs[case["id"], client, server] if client != server else "—"
                     for server in labels))
            for client, name in labels.items()
        ))
    planned_pairs = [case["id"] for case in cases if case["role"] == "pair" and case.get("pending")]
    if planned_pairs:
        lines.append("Planned pair campaigns are **NOT TESTED** for every distinct pair. "
                     + ", ".join(planned_pairs) + ".")
    lines.extend(["", "## Failures and applicability"])
    noteworthy = [row for row in results if row["status"] in ("FAIL", "PARTIAL", "NOT APPLICABLE", "NOT IMPLEMENTED", "BLOCKED")]
    unique = {}
    for row in noteworthy:
        key = (row["status"], row["reason"])
        name = (f"{labels[row['client']]} → {labels[row['server']]}" if row["role"] == "pair"
                else f"{labels[row['implementation']]} {row['role']}")
        unique.setdefault(key, []).append(f"{row['case']} ({name})")
    if unique:
        table(lines, ["Case", "Endpoint", "Outcome", "Observation"], (
            (entries[0], f"{len(entries)} cell(s). See JSON for all affected endpoints.", status, reason)
            for (status, reason), entries in unique.items()
        ))
    else:
        lines.extend(["", "No failed or inapplicable comparisons in this run. See adapter and coverage states above.", ""])

    lines.append("## Measured evidence")
    lines.append("Indices refer to the zero-based results array in [results.json](results.json).")
    table(lines, ["Index", "Case", "Endpoint", "Verdict", "Datagrams", "Observation"], (
        (index, row["case"],
         f"{row['client']} -> {row['server']}" if row["role"] == "pair"
         else f"{row['implementation']} {row['role']}", row["status"],
         len(row["observed"]["datagrams"]), row["reason"])
        for index, row in enumerate(results) if "observed" in row
    ))
    if any(case.get("kind") == "discovery" for case in cases):
        lines.extend(["## Discovery implementation scope", "",
                      "Bundled Coaptic, aiocoap and libcoap use their resource directories. "
                      "The bundled coap-rs non-router and Go applications supply static links. "
                      "A pass covers the configured server returning the declared compact directory. "
                      "Filtering, multicast, dynamic updates and general link parsing are separate.", ""])
    if "common_recheck" in report:
        from bundle import compare_recheck
        from collections import Counter
        repeat = report["common_recheck"]
        changes = compare_recheck(report, repeat)
        totals = Counter(row["status"] for row in repeat["results"])
        lines.extend(["## Common matrix after the adapter change", "",
                      f"Validation `{repeat['suite_checkout']['commit']}`, "
                      f"Coaptic `{repeat['coaptic_checkout']['candidate_commit']}`. "
                      "See `common_recheck.results` for all repeated observations. "
                      "The original common rows and host controls above retain their source identities.", "",
                      ", ".join(f"{count} {status}" for status, count in sorted(totals.items())) + ".",
                      f"{len(changes)} verdicts changed across the same {len(repeat['results'])} cells.", ""])
        if changes:
            table(lines, ["Case", "Role", "Endpoint", "Server", "Original", "Repeat"],
                  ((*key, old, new) for key, old, new in changes))
    if "discovery_run" in report:
        from bundle import compare_recheck
        from collections import Counter
        current = report["discovery_run"]
        changes = compare_recheck(report["common_recheck"], current)
        totals = Counter(row["status"] for row in current["results"])
        lines.extend(["## Full run with discovery", "",
                      f"Suite `{current['suite_checkout']['commit']}`, "
                      f"Coaptic `{current['coaptic_checkout']['candidate_commit']}`. "
                      "See `discovery_run.results` for all cells including failures. "
                      "The earlier tables retain their original pending case.", "",
                      ", ".join(f"{count} {status}" for status, count in sorted(totals.items())) + ".", "",
                      "RFC 6690 Sections 2 and 4, GET /.well-known/core on ephemeral IPv4 loopback ports. "
                      "Require 2.05, Content-Format 40, bare /test, /nested/test and /large links "
                      "in any order and optionally the discovery link with ct=40. "
                      "Default port support, filtering, arbitrary link attributes and multicast remain untested.", ""])
        sources = {"coaptic": "native", "aiocoap": "native", "libcoap": "native",
                   "coap-rs": "static application", "go-coap": "static application"}
        table(lines, ["Endpoint", "Directory", "Status", "Packets", "Reason"], (
            (r["implementation"], sources.get(r["implementation"], "-"), r["status"],
             len(r.get("observed", {}).get("datagrams", [])), r["reason"])
            for r in current["results"] if r["case"] == "P-DISCOVERY"
        ))
        table(lines, ["Case", "Role", "Endpoint", "Server", "Previous", "Discovery run"],
              ((*key, old, new) for key, old, new in changes))
    if "aiocoap_client_state" in report:
        from hashlib import sha256
        import check_aiocoap_client_state
        run = report["aiocoap_client_state"]
        process = report["process_campaign"]
        check_aiocoap_client_state.verify(run["rows"], process["build"]["binary_hashes"])
        if sha256(json.dumps(run, sort_keys=True).encode()).hexdigest() != (
            "9ef8eb47ae3fcb01b9da4ce0e9b602bc05fbd02ecc40054a338341a4b3bd7268"
        ):
            raise ValueError("unexpected native client capture")
        lines.extend(["## OSCORE readbacks with the native aiocoap client", "",
                      f"{run['id']} / runner `{run['runner'][:12]}` / process suite "
                      f"`{process['capture']['suite_source'][:12]}` / core `{process['capture']['source'][:12]}`. "
                      + ", ".join(map(rfc_link, run["rfc"])) + ".", "",
                      run["requirement"] + " " + run["applicability"], "",
                      run["procedure"] + " " + run["expected"], "",
                      run["limitations"] + " See `aiocoap_client_state.rows` for datagrams and client events."])
        table(lines, ["Server", "Readbacks", "Echo retries", "Wrong-key client result", "Elapsed ms"],
              ((name, run["verdict"][name], sum(packet["direction"] == "request" and bytes.fromhex(packet["hex"])[1] == 2
                    for packet in row["traces"][0]) - 1,
                row["results"][2]["message"], round(row["results"][2]["elapsed_ns"] / 1e6, 3))
               for name, row in run["rows"].items()))
        lines.extend([run["development"], ""])
    if "aiocoap_state" in report:
        from hashlib import sha256
        import check_aiocoap_state
        run = report["aiocoap_state"]
        process = report["process_campaign"]
        check_aiocoap_state.verify(run["rows"], process["build"]["binary_hashes"])
        if sha256(json.dumps(run, sort_keys=True).encode()).hexdigest() != (
            "276854016237e63952c603f6a87ed3b2d5c829f25be4750c0a5e8cb29ded8df3"
        ):
            raise ValueError("unexpected aiocoap state capture")
        lines.extend(["## OSCORE state preservation on aiocoap", "",
                      f"{run['id']} / runner `{run['runner'][:12]}` / process suite "
                      f"`{process['capture']['suite_source'][:12]}` / core `{process['capture']['source'][:12]}`. "
                      + ", ".join(map(rfc_link, run["rfc"])) + ".", "",
                      run["requirement"] + " " + run["applicability"], "",
                      run["procedure"] + " " + run["expected"], "",
                      run["limitations"] + " See `aiocoap_state.rows` for datagrams and process events."])
        table(lines, ["Client", "Server state", "Writes", "Protected readbacks", "Client saw after 4.00"],
              ((name, run["verdict"][name], len(row["updates"]),
                ", ".join(bytes.fromhex(e["payload_hex"]).decode() for e in row["results"][3:]),
                row["results"][2].get("message", "4.00 response"))
               for name, row in run["rows"].items()))
    if "process_observe" in report:
        from hashlib import sha256
        import check_observe
        run = report["process_observe"]
        process = report["process_campaign"]
        check_observe.verify(run, process["build"]["binary_hashes"])
        if sha256(json.dumps(run, sort_keys=True).encode()).hexdigest() != (
            "3407cb9b93c68d578c70debabb67b12bafeec8bdf197dbc8eb16887dadefd18e"
        ):
            raise ValueError("unexpected Observe capture")
        lines.extend(["## Observe cancellation on process servers", "",
                      f"{run['id']} / runner `{run['runner'][:12]}` / process suite "
                      f"`{process['capture']['suite_source'][:12]}` / core `{process['capture']['source'][:12]}`. "
                      "Unprotected loopback. " + ", ".join(map(rfc_link, run["rfc"])) + ".", "",
                      run["procedure"] + " " + run["expected"], "",
                      "Both live runs used NON notifications. Quiet windows bound observed silence only. "
                      "They cannot prove internal state removal. Confirmable receipts were checked "
                      "synthetically. See `process_observe.rows` for socket identities and packet timing. "
                      "The coap-rs PUT fixture needs a separate procedure."])
        table(lines, ["Server", "Status", "Initial serials", "Quiet windows (ms)", "Final GET"], (
            (row["ready"]["stack"], row["status"], row["result"]["observe"],
             [round(e["elapsed"] / 1e6, 2) for e in row["trace"] if e["action"] == "quiet"],
             row["result"]["final"]) for row in run["rows"].values()
        ))
    if "process_upload" in report:
        from hashlib import sha256
        import upload_trace
        run = report["process_upload"]
        process = report["process_campaign"]
        upload_trace.verify(run["rows"], process["build"]["binary_hashes"])
        if sha256(json.dumps(run, sort_keys=True).encode()).hexdigest() != (
            "57bf4e5915ae8b05f8aff0c8ddb60ed450a49d8049d569f2f514416a5101e2c9"
        ):
            raise ValueError("unexpected upload capture")
        lines.extend(["## Atomic Block1 POST on process servers", "",
                      f"{run['id']} / runner `{run['runner'][:12]}` / process suite "
                      f"`{process['capture']['suite_source'][:12]}` / core `{process['capture']['source'][:12]}`. "
                      "Unprotected loopback. " + ", ".join(map(rfc_link, run["rfc"])) + ".", "",
                      "Procedure. " + run["procedure"] + ". " + run["expected"], "",
                      "M clear on a non-final response signals per-block enactment. This fails the "
                      "atomic profile even when the application counters show deferred processing. "
                      "A smaller block preference can be valid outside this fixed-size fixture. "
                      "The counter check tolerates M clear to observe recovery. "
                      "See `process_upload.initial` for the stop-on-first-mismatch run and "
                      "`process_upload.rows` for complete traces. No common client or pair grades change."])
        table(lines, ["Server", "Exchanges", "Atomic profile", "Application", "Observation"], (
            (row["ready"]["stack"], len(row["events"]), row["verdict"][0],
             row["counters"][0], row["verdict"][1]) for row in run["rows"].values()
        ))
    if "process_tokens" in report:
        from hashlib import sha256
        import check_tokens
        run = report["process_tokens"]
        check_tokens.verify_record(report)
        if sha256(json.dumps(run, sort_keys=True).encode()).hexdigest() != "f09aad9f3390d5d23d97e9373b8ce278ce43a8b8502c5611cd8fe8b8b1f085e1":
            raise ValueError("unexpected native token record")
        receipt = report["process_campaign"]["capture"]
        lines.extend(["## Extended tokens with native clients", "",
                      f"{run['id']} **{run['status']}** / runner `{run['runner'][:12]}` / "
                      f"peer suite `{receipt['suite_source'][:12]}` / core `{receipt['source'][:12]}`. "
                      + ", ".join(map(rfc_link, run["rfc"])) + ".", "", run["applicability"], "",
                      run["requirement"], "", run["procedure"], "", run["expected"], ""])
        table(lines, ["Client", "Server", "Token bytes", "GETs", "Compact recoveries"], [
            (client, server, "9, 12, 13, 32", 4, 4)
            for client, server in (("libcoap", "Coaptic"), ("Coaptic", "libcoap"))])
        values = [bytes.fromhex(c["fresh"]["payload_hex"]).decode() for c in run["rows"]["protected"]["cases"]]
        lines.extend(["Authenticated readbacks were " + ", ".join(values) + ". "
                      + run["limits"], "", "Inspect `process_tokens.rows` and `check_tokens.verify_record`.", ""])
    if "selected_observe" in report:
        from hashlib import sha256
        import check_selected
        run = report["selected_observe"]
        rows = check_selected.verify(run, report["process_campaign"])
        if sha256(json.dumps(run, sort_keys=True).encode()).hexdigest() != "608ec542c87d0b2e09cef93b591337f44ec3a2cec9e070dd03350e556dda042d":
            raise ValueError("unexpected selected Observe capture")
        lines.extend(["## Independent selected Observe cancellation", "",
                      f"{run['id']} **{run['status']}** / pacing **{run['pacing']}** / suite 24e0c97. "
                      + ", ".join(map(rfc_link, run["rfc"])) + ".", "", run["requirement"], "",
                      run["procedure"], "", run["expected"], "", run["outcome"], ""])
        table(lines, ["Arm", "Server", "Selector", "Changed read", "First gap ms", "After cancel ms"],
              [(name, peer, mode, "4.00" if code == 128 else "2.05", f"{first/1e6:.4f}", f"{after/1e6:.4f}")
               for name, peer, mode, code, first, after in rows])
        lines.extend([run["build"], "", run["limits"], "",
                      "Inspect `selected_observe.{base,fixed}.rows` with `check_selected.verify`.", ""])
    if "server_soak" in report:
        from hashlib import sha256
        import soak_audit
        run = report["server_soak"]
        if sha256(json.dumps(run, sort_keys=True).encode()).hexdigest() != "bad76cfd940e43aba9d7065eb5676ad2471f3d49ab080e5c8f71c7a0d30e4ed9":
            raise ValueError("unexpected server soak")
        result = soak_audit.verify(run, report["discovery_run"])
        policy = run["plan"]["policy"]
        lines.extend(["## Thirty-minute server stability", "",
                      f"{policy['id']} / suite {run['plan']['source'][:12]} / "
                      f"Coaptic {run['plan']['core']['candidate_commit'][:12]}. "
                      + ", ".join(map(rfc_link, run["rfc"])) + ".", "",
                      run["obligation"], "", policy["profile"] + ". " + policy["schedule"], "",
                      policy["expected"], "", "Interrupted attempt **PARTIAL**. "
                      + run["interrupted"]["reason"], "",
                      f"Repeat duration {run['finish']['duration_ns']/1e9:.3f} s. "
                      "Recovery reads are included in useful reads. Abandoned downloads earn no useful credit.", ""])
        table(lines, ["Server", "Grade", "Useful", "Downloads", "Abandoned", "Recovery", "Errors",
                      "Over 100 ms", "Late", "Short gaps"],
              [(key, row["status"], *(row[k] for k in ("verified", "blocks", "abandoned",
                 "recovered", "failures", "slow", "late", "short_gaps"))) for key, row in result.items()])
        table(lines, ["Server", "First p95 ms", "Last p95 ms", "Drift ms", "Block p95 ms",
                      "Max ms", "Peak private growth B", "Peak working set B", "CPU delta s"],
              [(key, *(round(row[k]/1e6, 4) if row[k] is not None else "n/a" for k in
                ("first_p95_ns", "last_p95_ns", "drift_ns", "block_p95_ns", "max_ns")),
                row["peak_private_growth"], row["peak_rss"], round(row["cpu_seconds"], 4))
               for key, row in result.items()])
        lines.extend([run["context"], "", run["limits"], "", policy["limitations"],
                      "See `server_soak`, including the original compressed epoch files under "
                      "`interrupted.epochs` and the repeat in `epochs`. Replay with `check_soak.py`.", ""])
    if "lan_client" in report:
        from hashlib import sha256
        from statistics import median
        import check_lan_client
        run = report["lan_client"]
        identity = report["ethernet_trial"]["capture"]["events"][3][2]["run_id"]
        ops, samples = check_lan_client.verify(run, identity)
        if sha256(json.dumps(run, sort_keys=True).encode()).hexdigest() != (
            "f0f2646bbc1199f5a67e557d57e0eca00079ddf3ee26c394401c00529c9615a5"
        ):
            raise ValueError("unexpected Coaptic LAN record")
        lines.extend(["## Coaptic client to physical libcoap server", "",
                      f"{run['id']} **{run['status']}** / suite `{run['stage']['suite']['commit'][:12]}` / "
                      f"core `{run['stage']['core']['commit'][:12]}` / relay `{run['runner'][:12]}`. "
                      + ", ".join(map(rfc_link, run["rfc"])) + ".", "", run["requirement"] + " "
                      + run["applicability"], "", run["build"], "", run["procedure"] + " "
                      + run["expected"], "", run["timing"]])
        timings = []
        for path in ("identity", "test", "large"):
            values = sorted(op["elapsed_ns"]/1e6 for op in ops if op["path"] == path)
            timings.append((path, len(values), round(median(values), 3), round(values[-2], 3), round(values[-1], 3)))
        table(lines, ["Path", "Verified", "Median ms", "p95 ms", "Max ms"], timings)
        lines.extend([f"Proxy performance **{run['proxy_performance']}**. Encrypted management RTT "
                      "over 1,000 replies per device. Median probe spacing was 63.8 ms. Only C served CoAP. The slower C probes "
                      "during the three bursts merit a larger controlled comparison."])
        table(lines, ["Proxy", "Inside n", "Inside median ms", "Outside n", "Outside median ms", "Overall max ms"], samples)
        lines.extend([run["recovery"], "", run["limits"] + " See `lan_client.capture` for all traces.", ""])
    if "ethernet_trial" in report:
        from hashlib import sha256
        from statistics import median
        import check_ethernet
        run = report["ethernet_trial"]
        cap = run["capture"]
        ops = check_ethernet.verify(cap)
        if sha256(json.dumps(run, sort_keys=True).encode()).hexdigest() != (
            "706fca48fcd9d742948505641266dff9e12bd28a4d69f567f4999a2248ea4c8c"
        ):
            raise ValueError("unexpected physical record")
        lines.extend(["## Physical Ethernet GETs on one ESP32", "",
                      f"{run['id']} **{run['status']}** / libcoap server `{run['server_source'][:12]}` / "
                      f"socket client `{run['client_source'][:12]}`. " + ", ".join(map(rfc_link, run["rfc"])) + ".", "",
                      run["requirement"] + " " + run["applicability"], "", run["build"], "",
                      run["procedure"] + " " + run["expected"], "", run["timing"]])
        table(lines, ["Path", "Reply", "Verified", "Median ms", "p95 ms", "Max ms"], check_ethernet.metrics(ops))
        events = cap["events"]
        cleanup = events[-2][2]
        lines.extend([f"{len(ops)} verified reads, 6 identity checks, 444 datagrams and "
                      f"{events[-1][2]['calls']} handler calls including async reentry. "
                      f"Platform minimum free heap {cleanup['min_b']} B. Task stack low watermark "
                      f"{cleanup['stack_free_b']} B free of {cleanup['stack_b']} B. The stack is allocated from heap.", "",
                      run["health"]])
        table(lines, ["Proxy", "Before ms", "Trial idle ms", "Service ms", "After ms", "OTA misses per 40 probes"],
              ((label, *(round(median(n for t, n in cap["health"][phase]["samples"][label]
                          if phase != "during" or 0 < t < events[-1][0]) / 1e6, 3)
                          for phase in ("before", "idle", "during", "after")),
                " / ".join(str(sum(n == "TimeoutError" for _, n in cap["transitions"][phase][i]))
                           for phase in ("deploy", "restore"))) for i, label in enumerate("ABC")))
        lines.extend(["Median management RTT, 24 / 16 / 12 / 40 samples per proxy. All scanner checks passed. "
                      "Only C ran CoAP. No management sample overlapped a GET burst. Probe misses include timeouts during reboots.", "", run["recovery"], "",
                      run["limits"] + " See `ethernet_trial.capture` for receipts, datagrams and pseudonymous samples.", ""])
    if "esp32_builds" in report:
        from hashlib import sha256
        builds = report["esp32_builds"]
        if sha256(json.dumps(builds, sort_keys=True).encode()).hexdigest() != (
            "b0701346a22f93c2bdb2ed4bbb50a72d5c6729820d3ad28ede8c61a8d665d150"
        ):
            raise ValueError("unexpected ESP32 build record")
        firmware = builds["B-ETH-LIBCOAP"]
        inputs = builds["B-XTENSA-COAPTIC"]["inputs"]
        lines.extend(["## Classic ESP32 compile checks", "",
                      f"{builds['platform']}. Physical exchanges for these compile-only images **{builds['physical']}**. "
                      "Only the independent client was linked with Bluetooth forwarding. "
                      "Artifact sizes cannot be compared as runtime memory.", ""])
        table(lines, ["Case", "Suite / core", "Build", "Artifact", "Bytes", "Tools"], (
            (key, commits, "PASS", row["artifact"]["file"], row["artifact"]["bytes"], row["tools"])
            for key, commits in (
                ("B-ETH-LIBCOAP", firmware["suite"][:12]),
                ("B-XTENSA-COAPTIC", inputs["suite"]["commit"][:12] + " / " + inputs["core"]["commit"][:12]))
            for row in [builds[key]]
        ))
        lines.extend([f"Client linker image {firmware['image']:,} of {firmware['partition']:,} bytes. "
                      f"Static RAM {firmware['static_ram']:,} of {firmware['ram_limit']:,} bytes. "
                      "Heap, task headroom and live scanner performance remain unverified. "
                      "See `esp32_builds` for procedures, build inputs and output digests.", ""])
    if "group_control" in report:
        import sys
        peer_tools = str(Path(__file__).resolve().parents[2] / "tools/benchmark")
        if peer_tools not in sys.path:
            sys.path.insert(0, peer_tools)
        from group_control import verify, completion_bounds, RATE
        from statistics import median
        run = report["group_control"]
        if "seal" not in run:
            raise ValueError("unsealed grouped capture")
        verify(run)
        lines.extend(["## Same-binary grouped CON screen", "",
                      f"Driver `{run['runner']['commit']}`, suite build `{run['build']['sources']['suite']['commit']}`, "
                      f"Coaptic `{run['build']['sources']['core']['commit']}`. "
                      "Windows IPv4 loopback, async server, one client App, independent UDP sockets, "
                      "NSTART 1 per endpoint and one shared association for established OSCORE. "
                      "Each window has 32 warmups, a one-second idle sample, then 800 complete reads at "
                      "400/s nominal with a 1 s operation timeout. The same release binaries run ABBA then BAAB. "
                      "A starts one request per period and B starts two or four together at the same total rate. "
                      "The client validates each body. The driver checks completion, overlap and packet counts. "
                      "It has no external packet capture. Passing windows establish execution only. "
                      "Service time excludes initial pacing delay. Missed starts are separate from failed operations. "
                      "CPU time is quantized. Zero readings are unresolved. Client slot counts and start spacing vary with width. No cross-library ranking, stability or qualification follows.", "",
                      "Scheduled completion counts are bounds over passing windows. A read is late here "
                      "when dispatch delay plus verified service reaches the group period (width / 400 s). "
                      "A missed start guarantees a late finish. Service samples and start delays are unpaired. "
                      "The upper bound spends available delay on the longest services first. "
                      "These are pacing diagnostics, distinct from the one-second operation timeout.", "",
                      "Rate, latency, jitter and costs show median and [min, max] across passing windows. "
                      "Start misses and verified operations are totals. See `group_control.rows` for both processes, "
                      "idle and active CPU, cycle counters, latency samples, jitter, memory and phase durations.", ""])
        groups = {}
        for row in run["rows"]:
            spec = row["spec"]
            key = tuple(spec[k] for k in ("profile", "size", "security", "width"))
            groups.setdefault(key, []).append(row)

        def spread(rows, field, divisor=1):
            values = [r["summary"][field] / divisor for r in rows]
            if not values:
                return "-"
            return f"{median(values):.1f} [{min(values):.1f}, {max(values):.1f}]"

        rows = []
        for key, trials in groups.items():
            passed = [r for r in trials if r["status"] == "PASS"]
            bounds = [completion_bounds(r["raw"]["report"], key[-1] * 10**9 // RATE) for r in passed]
            interval = f"{sum(a for a, _ in bounds)} to {sum(b for _, b in bounds)}" if passed else "-"
            rows.append((*key, len(passed), len(trials) - len(passed),
                         sum(r["raw"]["report"]["completed"] for r in passed),
                         sum(r["summary"]["missed_starts"] for r in passed), interval,
                         spread(passed, "useful_per_second"), spread(passed, "p99_ns", 1000),
                         spread(passed, "jitter_ns", 1000), spread(passed, "server_cpu_ns", 1000),
                         spread(passed, "client_cpu_ns", 1000), spread(passed, "server_cycles")))
        table(lines, ["Profile", "Bytes", "Security", "Width", "Pass", "Fail", "Verified", "Missed starts", "Finished at or after next dispatch",
                      "Reads/s", "P99 us", "P99-P50 us", "Server CPU us/read", "Client CPU us/read",
                      "Server cycles/read"], rows)
        lines.extend(["The App includes its adapter and fixed pools. The borrowing loop future is separate. "
                      "Do not add these values to process memory. Heap overhead, initialization stack, "
                      "runtime and kernel storage remain incomplete.", ""])
        ledgers = [r["raw"]["server_resources"] for r in run["rows"] if r["status"] == "PASS"]
        fields = ("resource_profile", "representation_bytes", "security", "routes", "calls", "deferred",
                  "security_requests", "rx_body_slots", "tx_body_slots", "rx_body_bytes", "tx_body_bytes",
                  "app_including_adapter_bytes", "loop_future_borrowing_app_bytes")
        table(lines, ["Profile", "Bytes", "Security", "Routes", "Calls", "Deferred", "Security requests",
                      "RX bodies", "TX bodies", "RX bytes/body", "TX bytes/body", "App bytes", "Future bytes"],
              sorted({tuple(r[field] for field in fields) for r in ledgers}))
    if "paired_control" in report:
        from group_control import verify, completion_bounds, RATE, OPS
        from native_diagnostic import paired_completions
        run = report["paired_control"]
        verify(run)
        prior = report["group_control"]
        if (run["seal"] != "cda88d6f7ebad06fec46e7860d34260b2a9cb4771d0032d7bfb4c2117add89d8"
                or run["build"]["sources"]["core"] != prior["build"]["sources"]["core"]
                or run["build"]["binaries"]["server"]["sha256"] != prior["build"]["binaries"]["server"]["sha256"]
                or run["rebuild"]["previous_build_log_sha256"] != prior["rebuild"]["build_log_sha256"]):
            raise ValueError("unrecognized timing capture or server")
        lines.extend(["## Paired scheduled completions", "",
                      f"Runner and release client `{run['runner']['commit']}`. Same server binary, "
                      "core, rotated plan and loopback topology as the preceding grouped diagnostic. "
                      "The client now pairs service time and dispatch delay by Call. Timing storage "
                      "rises from 6,400 to 19,200 bytes per window. No paired timing is imputed to older runs.",
                      "", "Each p99 is the median [min, max] of the nearest-rank window p99 values. "
                      "Late counts individual verified reads at or beyond the next nominal dispatch. "
                      "The period is width / 400 seconds. Start and finish misses may overlap. "
                      "See `paired_control.rows` for per-Call timings, CPU, cycles, idle and memory. "
                      "This measures the instrumented driver. No peer ranking follows.", ""])
        grouped = {}
        late_reads = []
        for trial in run["rows"]:
            spec = trial["spec"]
            key = tuple(spec[k] for k in ("profile", "size", "security", "width"))
            grouped.setdefault(key, []).append(trial)
        rows = []
        for key, trials in grouped.items():
            passed = [r for r in trials if r["status"] == "PASS"]
            n = key[-1]
            period = n * 10**9 // RATE
            tails, misses = [], 0
            for row in passed:
                raw = row["raw"]["report"]
                samples = paired_completions(raw, RATE, n, n > 1)
                count = sum(t >= period for t in samples)
                for index, delay, service in zip(raw["dispatch_indices"], raw["start_delays_ns"],
                                                 raw["latencies_ns"], strict=True):
                    if delay + service >= period:
                        late_reads.append((*key, row["spec"]["order"], row["spec"]["slot"],
                                           index, delay, service, delay + service - period))
                low, high = completion_bounds(raw, period)
                if not low <= count <= high:
                    raise ValueError("scheduled count outside independent bounds")
                tails.append(sorted(samples)[OPS * 99 // 100 - 1] / 1000)
                misses += count
            tail = f"{median(tails):.1f} [{min(tails):.1f}, {max(tails):.1f}]" if tails else "-"
            rows.append((*key, len(trials)-len(passed), len(passed)*OPS,
                         sum(r["summary"]["missed_starts"] for r in passed), misses,
                         spread(passed, "p99_ns", 1000), tail))
        table(lines, ["Profile", "Bytes", "Security", "Width", "Failed windows", "Verified",
                      "Late starts", "Late finishes", "Service p99 us", "Scheduled p99 us"], rows)
        if late_reads:
            table(lines, ["Profile", "Bytes", "Security", "Width", "Order", "Slot", "Index",
                          "Start delay ns", "Service ns", "Over boundary ns"], late_reads)
    if "paired_host" in report:
        from hashlib import sha256
        import check_paired_host
        host = report["paired_host"]
        check_paired_host.verify(host, report["paired_control"])
        if sha256(json.dumps(host, sort_keys=True).encode()).hexdigest() != "82d920a532a4ef0a1cc7bc21d62b564beb0342b79a1e64e28b0233e4334c7016":
            raise ValueError("unexpected paired host capture")
        rows, margins = check_paired_host.tables(host)
        lines.extend(["## Paired Windows server comparison", "",
                      f"Suite `{host['build']['sources']['suite']['commit']}`, "
                      f"core `{host['build']['sources']['core']['commit']}`, "
                      f"libcoap `{host['c_build']['commit']}`. **PARTIAL**. "
                      "One Coaptic client, one outstanding CON, 400 reads/s, "
                      "1,600 verified reads per window after 32 warmups. IPv4 loopback. "
                      "ABBA then BAAB with A the async Coaptic server and B stock libcoap. "
                      "Expected piggybacked unprotected and separate CON established volatile OSCORE. "
                      "Only aggregate packet counts check exchange shape. "
                      "A late read reaches the next nominal 2.5 ms dispatch. The timeout is 1 second.", "",
                      "Signed median differences are (Coaptic / libcoap - 1) times 100. "
                      "Positive means more cost for Coaptic. Overlapping ranges leave direction unresolved. "
                      "Process CPU is quantized in 15.625 ms increments. Cycles are a separate diagnostic. "
                      "No ranking follows without matched resource ceilings, independent traffic verification "
                      "and strongest-peer selection."])
        lines.extend(["Historical CPU margins below are raw diagnostics. Sub-20-tick windows "
                      "leave the CPU comparisons unresolved.", ""])
        table(lines, ["Workload", "Raw CPU difference (unresolved)", "Server cycle difference"], margins)
        lines.extend(["Each timing and cost shows median [min, max] across windows. "
                      "Counts are totals. See `paired_host.rows` for per-request timing, verified rates, "
                      "idle and active endpoint counters, memory and packet budgets. "
                      "Idle client readings include a wait for the start command. "
                      "Zero server ticks do not establish zero cost."])
        table(lines, ["Workload", "Server", "Windows", "Late starts", "Late finishes", "Service p99 us",
                      "Scheduled p99 us", "Service p99-p50 us", "Client CPU us/read", "Server CPU us/read",
                      "Server cycles/read", "Zero CPU windows"], rows)
        late = []
        for window, trial in enumerate(host["rows"]):
            if trial["status"] != "PASS":
                continue
            samples = trial["raw"]["report"]
            for index, (delay, service) in enumerate(zip(samples["start_delays_ns"], samples["latencies_ns"], strict=True)):
                if delay + service >= host["period_ns"]:
                    late.append((window, trial["case"], trial["server"], index, delay, service,
                                 delay + service - host["period_ns"]))
        if late:
            table(lines, ["Window", "Case", "Server", "Dispatch", "Delay ns", "Service ns", "Over boundary ns"], late)
    if "dispatch_control" in report or "ack_control" in report:
        import check_dispatch
        check_dispatch.check(report)
        ack = report["ack_control"]
        run = report["dispatch_control"]
        lines.extend(["## Independent exchange checks", "",
                      f"Suite `{ack['runner']}`. Independent aiocoap 0.4.16 on "
                      "the paired host binaries after timing. 32 verified reads per case plus four warmups. "
                      "The driver authenticates protected responses and checks status, representation, "
                      "format, validator and ACK pattern. These are live counters, not replayable packet captures. "
                      "See `ack_control` for setup challenges and dependencies.", ""])
        table(lines, ["Case", "Verified reads", "Requests", "Piggyback", "Empty ACK", "Separate CON",
                      "Response ACK"], ((r["case"], r["verified_reads"], *[r["wire"][k] for k in (
                          "data_requests", "piggybacked_responses", "matching_empty_acks",
                          "separate_con_responses", "sent_response_acks")]) for r in ack["runs"]))
        lines.extend(["On a withheld final ACK, the unprotected C handler repeated the same "
                      "1,049-byte block 3 response, refused block 4 and then served blocks 0 through 3.",
                      "", "## Runtime and handler control", "",
                      f"Runner `{run['runner']}`. Same paired host executable hashes. "
                      "Unprotected piggyback CON, one outstanding GET, 400/s, 1,600 reads per window. "
                      "Four orders balance positions and predecessors within each size. Independent "
                      "32-read checks on each arm and size preceded timing. See `dispatch_control.wire` "
                      "and `dispatch_control.rows` for counts and per-window timing. "
                      "Rust startup ledgers identify the runtime. C mode follows the launch arguments "
                      "and lacks an independent startup receipt. The handler uses direct data at 64 bytes "
                      "and explicit range selection for blockwise reads. The stock handler can retain "
                      "large-transfer state. Neither C path matches bounded pool guarantees.", "",
                      "Median [min, max] over four windows. Miss counts are totals. "
                      "Compare cycle medians only for disjoint ranges. This is a diagnostic control."])
        table(lines, ["Bytes", "Server", "Windows", "Late starts", "Late finishes", "Service p99 us",
                      "Scheduled p99 us", "Client CPU us/read", "Server CPU us/read",
                      "Client cycles/read", "Server cycles/read"], check_dispatch.rows(run))
    if "c_mode_control" in report:
        import check_c_mode
        from hashlib import sha256
        run = report["c_mode_control"]
        check_c_mode.verify(run, report["paired_host"])
        if sha256(json.dumps(run, sort_keys=True).encode()).hexdigest() != "01c962a88247d067eaa5f81194d9d1c990bb0f337323c921e8558267d38ba83d":
            raise ValueError("changed C mode receipts")
        lines.extend(["## C handler startup check", "",
                      f"New fixture `{run['runner']}`, separate from all prior comparisons. "
                      "The registered callback determines the startup record before CPU sampling. "
                      "Each run checks 32 complete reads after four warmups. "
                      "This tests mode selection only. The allocation is the application body alone. "
                      "See `c_mode_control` for build identity, selected modes and verified samples."])
        table(lines, ["Handler", "Representation bytes", "Security", "Expected shape", "Reads", "Sent", "Received"],
              ((r["server_resources"]["handler"], r["report"]["bytes"], r["report"]["security"],
                r["expected_exchange"], r["report"]["completed"], r["report"]["sent_datagrams"],
                r["report"]["received_datagrams"]) for r in run["rows"]))
    if "host_control" in report:
        host = report["host_control"]
        lines.extend(["## Paced host CPU and timing", "",
                      "These server observations are **PARTIAL**. The common Coaptic client verifies "
                      "content, status and packet totals. Individual exchange shape, capacity parity, "
                      "the leading peer, device costs and stability remain unverified. "
                      "Use the rows array under host_control in results.json for raw counters and latency samples.",
                      "",
                      f"Suite `{host['build']['sources']['suite']['commit']}`, core "
                      f"`{host['build']['sources']['core']['commit']}`, stock C binary "
                      f"`{host['server_hashes']['libcoap']}`. "
                      f"{host['operations']} complete CON reads per window at {host['rate']}/s. "
                      "ABBA then BAAB per workload. A is Coaptic async and B is libcoap. "
                      "CPU includes user and kernel process time. Windows clock ticks can obscure small differences.",
                      ""])
        table(lines, ["Case", "Server", "Median CPU ns/read", "Min to max", "Service over period",
                      "Missed starts", "Comparison"], (
            (case, name, round(band["median_ns"]), f"{round(band['min_ns'])} to {round(band['max_ns'])}",
             band["service_over_period"], band["missed_starts"], comparison["status"])
            for case, comparison in host["comparison"].items()
            for name, band in comparison.get("server_cpu", {}).items()
        ))
        lines.append("The client is gated on stdin during idle. Service time excludes pacing delay. "
                     "Missed starts and long service times cannot establish scheduled completion lateness.")
        table(lines, ["Index", "Case", "Server", "Window", "Client CPU ns/read", "Server CPU ns/read",
                      "Server cycles/read", "Idle server CPU %", "Reads/s", "p99 us", "p99 minus p50 us"], (
            (index, row["case"], row["server"], row["status"], *(
                (round(m["client_cpu_ns"]), round(m["server_cpu_ns"]),
                 round(row["raw"]["windows_process_cycles"]["cost"]["server"]["cycles_per_verified_operation"])
                 if "windows_process_cycles" in row["raw"] else "unavailable",
                 round(m["server_idle_fraction"] * 100, 2), round(m["useful_per_second"], 1),
                 m["p99_ns"] / 1000, m["jitter_p99_minus_p50_ns"] / 1000)
                if m else (row.get("reason", "missing"), "-", "-", "-", "-", "-", "-")))
            for index, row in enumerate(host["rows"]) for m in [row.get("summary")]
        ))
        if host["platform"].lower().startswith("windows"):
            from process_memory import memory_rows
            lines.extend(["## Paced host process memory", "",
                          "Private bytes at the CPU gates bracket the loaded interval after warmup. "
                          "Peak working set covers process lifetime through the last sample. "
                          "Columns overlap and must not be added. All values are bytes. "
                          "The server label names the pairing even on client rows. Matched retained body "
                          "and replay capacities, stack depth and heap attribution remain open.", ""])
            table(lines, ["Case", "Server", "Measured endpoint", "Repeats", "Start median",
                          "End min", "End median", "End max", "Max peak working set"], memory_rows(host))
            lines.extend(["Coaptic server inline sizes in `host_control.rows[].raw.server_resources` include "
                          "UDP scratch inside the adapter inside the App. The loop future borrows the App. "
                          "These sizes do not describe the complete runtime. No equivalent C ledger was collected.", ""])
    if "reuse" in report:
        from stability_audit import regrade
        reuse = report["reuse"]
        grades = regrade(reuse, report)
        lines.extend(["## Five-minute unprotected server reuse", "",
                      f"Runner `{reuse['source']}`, Coaptic `{reuse['build']['core']['candidate_commit']}`. "
                      "Ten 30-second epochs. One client serially rotates among five co-resident servers, "
                      "using fresh sockets, 20 small reads, a burst of four 1024-byte reads in 64-byte blocks, "
                      "an idle gap and two recovery reads per epoch. Results cover this short screen only. "
                      "No link outage, CPU ranking, matched-memory or sustained qualification is inferred.", "",
                      "See `reuse.policy` for frozen limits and `reuse.observations` for packets, "
                      "clock samples, process CPU and private memory. Growth is the maximum sampled "
                      "increase over the end of the first epoch. Drift compares steady p95 in the final "
                      "two epochs with the first two. Times in ns and memory in bytes.", ""])
        table(lines, ["Server", "Screen", "Verified", "Block2", "Errors", "Over 100 ms", "Late starts",
                      "Short gaps", "Block2 p95", "Steady p95 drift", "Private start", "Peak growth", "Peak working set"], (
            (key, *(row[field] for field in ("status", "verified", "block_verified", "errors", "slow",
              "late", "short_gaps", "block_p95_ns", "steady_p95_drift_ns", "private_start",
              "peak_private_growth", "peak_working_set"))) for key, row in grades.items()
        ))
    if "wait_control" in report:
        from wait_control import grade
        trial = report["wait_control"]
        decision = grade(trial)
        if trial["decision"] != decision:
            raise ValueError("wait decision differs from raw windows")
        lines.extend(["## Coaptic adapter wait control", "",
                      f"Windows loopback at validation `{trial['runner']}`, "
                      f"Coaptic `{trial['core']['candidate_commit']}`. "
                      "One debug executable, two wait strategies. Each window contains two warmups, "
                      "an idle interval and twelve verified 1024-byte reads of sixteen 64-byte blocks. "
                      "Nearest-rank p95 is the maximum of twelve. It includes Python request construction, "
                      "UDP, logging and response validation. Each measured interval covers a complete read. "
                      "The idle counter is quantized. This comparison establishes no library CPU advantage.", "",
                      "The frozen adapter criterion " + ("passed." if decision["passed"] else "failed.") +
                      " See `wait_control.policy`, `wait_control.preflight` and `wait_control.windows`."])
        table(lines, ["Window", "Strategy", "Worst read (ns)", "Idle (ns)", "Idle CPU (seconds)"], (
            (i, window["mode"], max(row["elapsed_ns"] for row in window["reads"][2:]),
             window["idle_ns"], window["after_idle"]["cpu_seconds"] - window["before_idle"]["cpu_seconds"])
            for i, window in enumerate(trial["windows"])
        ))
    if "edhoc" in report:
        import edhoc_evidence
        edhoc_evidence.verify(report["edhoc"])
        edhoc_evidence.verify_history(report["edhoc_history"], report["edhoc_history_sha256"])
        lines.extend(["## Independent EDHOC method 3", "",
                      "Windows host, Coaptic debug fixtures and libedhoc 0363bd3. "
                      "Suites 2 and 3 are raw API profiles with ordered EAD and exporter comparisons. "
                      "Suite 3 uses the fixture backend. UDP is IPv4 loopback suite 2 with aiocoap OSCORE. "
                      "See RFC 9528 Sections 3.8, 5, 6 and Appendix A.2, RFC 8613 Section 8.2, "
                      "and RFC 7252 Sections 4.2 and 5.4.1. These are selected probes. "
                      "The report validates the case inventory and summary integrity. "
                      "Rechecking authentication requires new live runs because the public summaries "
                      "omit keys, credentials and plaintext. Times include startup and negative waits. "
                      "See `edhoc.<group>.rows` for packet digests, elapsed times, checks and counters.", ""])
        for group, run in report["edhoc"].items():
            lines.extend([f"### {group} / core `{run['sources']['core']['commit'][:12]}` / "
                          f"suite `{run['sources']['companion']['commit'][:12]}`", ""])
            table(lines, ["ID", "Inputs", "Packets", "Wall ns", "Result"], (
                (row["id"], ", ".join(f"{k}={v}" for k, v in row["inputs"].items() if v is not None),
                 len(row["packets"]), row.get("wall_ns", "-"), row["status"])
                for row in run["rows"]
            ))
        lines.extend(["### Retained earlier attempts", ""])
        table(lines, ["Capture", "Core", "Suite", "Passed", "Failed", "Observation"], (
            (name, trial["core"][:12], trial["companion"][:12], trial["passed"], trial["failed"],
             trial["observation"]) for name, trial in report["edhoc_history"].items()
        ))
    if "interruption" in report:
        from interruption import verify
        campaign = report["interruption"]
        verify(campaign, report["common_recheck"])
        lines.extend(["## Block2 interruption", "",
                      f"Runner `{campaign['runner']}`, binaries from the common recheck. "
                      "The reference paused for at least 16 seconds after block zero before fetching "
                      "the other fifteen immutable ranges from the same server socket. "
                      "The separate client probe discarded requests for block one, checked the first retry "
                      "and required bounded unsuccessful exit followed by a new process reading all bytes. "
                      "Exit status alone does not identify a timeout. This tests neither resumption by "
                      "the original client nor server retention of partial state. "
                      "See `interruption.rows` and `interruption.policy`.", ""])
        table(lines, ["Endpoint", "Server", "Resume ns", "Client", "Discarded", "Restart ns", "Observation"], (
            (key, row["grades"]["server"]["status"], row["server"]["recovery_ns"],
             row["grades"]["client"]["status"], len(row["client"]["discard_ns"]),
             row["client"]["recovery_ns"], row["grades"]["client"].get("reason", ""))
            for key, row in campaign["rows"].items()
        ))
    candidate = None
    if "candidate_process" in report:
        from hashlib import sha256
        import check_candidate
        run = report["candidate_process"]
        candidate = check_candidate.verify(report)
        if sha256(json.dumps(run, sort_keys=True).encode()).hexdigest() != "e6f7b9f8559a34acb60809885ebd797486a8b3276782097cc4ebd96db89a580c":
            raise ValueError("unexpected candidate record")
        passed = sum(v == "PASS" for v in candidate.values())
        lines.extend(["## Candidate process replay", "",
                      f"{passed}/{len(candidate)} live passes at 09e8357. Build suite 24e0c97, run suite fd13ceb.",
                      "", run["requirement"], "", run["procedure"], "", run["limits"], "",
                      "The candidate and historical columns below share case IDs and row indices. "
                      "Inspect `candidate_process.capture.cases` for candidate evidence.", ""])
    if "process_campaign" in report:
        from process_audit import verify_campaign
        campaign = report["process_campaign"]
        verify_campaign(campaign)
        process = campaign["capture"]
        declared = {case["id"]: case for case in campaign["manifest"]["cases"]}
        lines.extend(["## Independent process fixtures", "",
                      f"Windows loopback at suite `{process['suite_source']}` and Coaptic `{process['source']}`. "
                      "These endpoints use coap-rs 0.28.1 and stock libcoap 4.3.5b with mbedTLS 3.6.7. "
                      "The common adapter grades above retain their original versions and coverage.", "",
                      "Indices select `process_campaign.capture.cases` in [results.json](results.json). "
                      "Find procedures, expected outcomes and gaps in `process_campaign.manifest`. "
                      "Each row uses the process runner's live verdict. Only the two independent "
                      "oscore-state rows also have offline authentication by aiocoap 0.4.16 "
                      "under [RFC 8613 section 8](https://www.rfc-editor.org/rfc/rfc8613#section-8) "
                      "and [Appendix C.1](https://www.rfc-editor.org/rfc/rfc8613#appendix-C.1). "
                      "The unprotected refusal is process evidence only. No physical restart or CPU ranking follows.", ""])
        table(lines, ["Index", "Case", "Client", "Server", "Link", "Security", "Original", "Candidate"], (
            (i, row["name"], spec["client"], spec["server"], spec["address_family"],
             spec["security"], "PASS" if row["passed"] else "FAIL",
               candidate[row["name"]] if candidate else "NOT TESTED")
            for i, row in enumerate(process["cases"]) for spec in [declared[row["name"]]]
        ))
    lines.append("## Cases and acceptance criteria")
    table(lines, ["Case", "Role", "Standard", "Requirement", "Acceptance criteria", "Open work"], (
        (case["id"], case["role"], ", ".join(map(rfc_link, [case["rfc"], *case.get("also", [])]))
         if case["rfc"] else "Benchmark profile", case["level"], case["expect"], case.get("pending", ""))
        for case in cases
    ))
    lines.extend(["## Capabilities reported in sources", "",
                  "Documented and partial cells describe capabilities reported for a version or candidate. "
                  "Unverified means no matching claim was recorded. See [sources and limitations](#sources-and-limitations)."])
    standards = report["standards"]

    def state(key, standard_id):
        return inventory[key]["coverage"].get(standard_id, {}).get("state", "unverified")

    table(lines, ["Specification", *labels.values()], (
        (f"[{item['id']}]({item['source']})", *(state(key, item["id"]) for key in labels))
        for item in standards
    ))
    lines.extend(["## Sources and limitations", ""])
    for key, impl in inventory.items():
        lines.extend([f"### {labels[key]}", "", f"[Implementation source]({impl['source']})", ""])
        for spec, entry in impl["coverage"].items():
            suffix = f" [Source]({entry['source']})" if entry.get("source") else ""
            lines.append(f"- {spec} · {entry['state']} · {entry['note']}{suffix}")
        lines.append("")
    return "\n".join(lines)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("results", type=Path)
    args = parser.parse_args()
    print(render(json.loads(args.results.read_text(encoding="utf-8"))), end="")
