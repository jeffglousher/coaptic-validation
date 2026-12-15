"""Full CoAP#4 App logs for the expanded mixed Observe fixture.

Historical collectors keep using existing.py. The caller binds the new receipt to
the source, build, command and local evidence. No verdict is inferred from a
different revision, from an inventory line, or from a separate DTLS control.
"""
from collections import Counter
from hashlib import sha256
import json

import existing
from existing import HERE, PAIRS, need
import rust_results


ORIGINAL_APP = "coap4-app/mixed-observe-1"
PREVIOUS_APP = "coap4-app/mixed-observe-2"
CURRENT_APP = "coap4-app/mixed-observe-3"
PROFILES = (ORIGINAL_APP, PREVIOUS_APP, CURRENT_APP)
# The coap-rs client now drives these cases against the Coaptic server.
ADDITIONAL = {"TD_COAP_OBS_"+n for n in ("04", "05", "07", "08", "10", "12", "13", "14")}


# Only tests exercising the grader, fixture or backend for the named exchange
# qualify its result. Independent dogfood, record-policy, X.509 and capture
# serialization tests stay in the job receipt, outside these UDP verdicts.
OBSERVE_CASES = {
    "01": ("confirmable_observe_notifications_reach_each_client_backend",),
    "02": ("non_observe_notifications_reach_each_client_backend",),
    "04": (
        "grade::observe_reset_tests::observe_server_reset_real_elapsed_recovery_and_mutation_refusal",
        "coaptic::observe_server_reset_tests::occupied_server_reset_refuses_without_replacement",
        "coaptic::observe_server_reset_tests::refresh_identity_refusal_and_same_endpoint_server_reset_recover",
    ),
    "05": (
        "grade::observe_off_tests::observe_client_off_updated_retries_stop_and_recover",
        "coaptic::observe_off_tests::invalid_source_and_owner_commands_refuse_then_recover",
        "coaptic::observe_off_tests::occupied_off_commands_preserve_queued_owner_and_emit_nothing",
    ),
    "06": (
        "observe_client_restart_resets_on_same_endpoint_and_recovers",
        "coaptic::observe_restart_tests::wrong_endpoint_and_mid_resets_preserve_live_con_observation",
    ),
    "07": (
        "observed_resource_terminal_errors_and_recovery",
        "coaptic::observe_terminal_tests::terminal_fixture_refuses_invalid_and_occupied_commands",
    ),
    "08": (
        "observed_resource_terminal_errors_and_recovery",
        "coaptic::observe_terminal_tests::terminal_fixture_refuses_invalid_and_occupied_commands",
    ),
    "09": (
        "observed_resource_updates_are_delivered_and_read_back",
        "coaptic::observe_update_tests::invalid_updates_preserve_state_and_next_server_starts_clean",
        "coaptic::observe_update_tests::occupied_update_command_refuses_without_replacing_owner",
    ),
    "10": ("same_owner_get_preserves_observation_and_explicit_cancel_stops_it",),
    "11": (
        "observe_con_and_ack_loss_preserve_nstart_and_recover",
        "coaptic::observe_loss_hook_tests::invalid_loss_owner_refuses_before_io_and_valid_owner_recovers",
        "observe_loss::tests::ack_loss_requires_owned_notification_and_exact_empty_control",
        "observe_loss::tests::notification_loss_is_owned_bounded_and_one_shot",
    ),
    "12": ("same_owner_get_preserves_observation_and_explicit_cancel_stops_it",),
    "13": (
        "observe_large_complete_block2_snapshots",
        "coaptic::observe_large_tests::explicit_large_notification_pressure_preserves_owner_and_admission_recovers",
        "coaptic::observe_large_tests::large_fixture_refusal_preserves_state_and_full_delivery_recovers",
        "coaptic::observe_large_tests::occupied_large_update_refuses_without_replacing_snapshot",
    ),
    "14": (
        "observe_pumping_covers_both_initial_sizes_and_complete_notifications",
        "coaptic::observe_pumping_tests::occupied_pumping_command_refuses_without_replacement",
        "coaptic::observe_pumping_tests::pumping_refusal_preserves_state_and_valid_update_recovers",
    ),
}


def prerequisites(case, pair, profile=CURRENT_APP):
    """Match controls to grade_td, the runner workflow and the client backend."""
    group, number = case.removeprefix("TD_COAP_").split("_")
    required = set()
    if group in ("CORE", "LINK", "BLOCK"):
        required.add("direct_core_capture_rejects_wrong_endpoint_malformed_and_missing_format")
    conditional = group == "CORE" and number in ("20", "21", "22", "23")
    # Conditional workflows return before the ordinary golden packet matcher.
    if not conditional and (group != "OBS" or number in ("01", "02")):
        required.add("grade::tests::grades_past_leading_non_coap")
        if group in ("CORE", "OBS"):
            required.add("grade::tests::echo_requires_an_observed_request")
    if group == "CORE":
        required.add("core_goldens_do_not_blanket_allow_extra")
        if conditional:
            required.add("conditional_literal_workflows_refuse_incomplete_or_unowned_evidence")
        if number == "01":
            required.add("grade::tests::grades_core_01_shape")
        if number == "31":
            required.add("grade::tests::grades_core_31_empty_con_rst_mid_echo")
    elif group == "LINK":
        if number == "09":
            required.add("runner::link_grade_tests::hierarchy_refuses_partial_duplicate_extra_and_wrong_format")
        else:
            required.add("runner::link_grade_tests::exact_discovery_refuses_missing_extra_duplicate_and_truncated_links")
        if number in ("01", "02", "07"):
            required.add("grade::tests::payload_constraints_are_conjunctive_and_malformed_hex_is_refused")
    elif group == "OBS":
        required.update(OBSERVE_CASES[number])
        owner = number in ("04", "07", "08", "09", "10", "12")
        if pair == PAIRS[0]:
            prefix = "coap_rs::observe_tests::"
            required.update(prefix + name for name in (
                "complete_notification_boundary_and_refusal_after_overflow",
                "oversized_transport_failure_empty_queue_and_drop_cancel",
                "peer_failure_cancels_and_releases_the_observe_owner",
            ))
            if owner or profile != ORIGINAL_APP:
                required.add(prefix + "same_owner_readback_refuses_invalid_requests_then_preserves_observation")
            if number in ("04", "06", "07", "08", "11", "12", "14"):
                required.add(prefix + "quiet_intervals_refuse_listener_failure_and_unexpected_delivery")
            if number in ("13", "14"):
                required.add(prefix + "block_zero_must_match_the_assembled_callback_and_is_consumed_once")
        elif owner:
            required.add("coaptic::observe_owner_tests::unsupported_same_owner_request_refuses_without_io")
            if number == "12":
                required.add("coaptic::observe_owner_tests::"
                             "cancellation_identity_refuses_before_io_then_valid_cancel_recovers")
    elif group == "DTLS":
        required.update((
            "dtls::qualification_tests::unqualified_dtls_tds_and_uncaptured_pairs_cannot_pass",
            "grade::tests::dtls_coap_expectations_reject_plaintext_injection",
            "grade::tests::dtls_success_requires_decrypted_response",
            "grade::tests::hello_scan_refuses_truncation_fragmentation_and_encrypted_records",
        ))
        if number == "01":
            required.add("dtls::qualification_tests::psk_authentication_preserves_mixed_coap_get")
            if pair == PAIRS[1]:
                required.update((
                    "dtls::coap_dtls::tests::bounded_bridge_refuses_oversize_and_releases_on_shutdown",
                    "dtls::coap_dtls::tests::responder_bound_refuses_then_recovers_after_consumption",
                ))
        if number == "03" and pair == PAIRS[0]:
            required.add("dtls::loss::dtls03_coap_rs_intact_losses_refuse_permanent_loss_and_fresh_recovery")
        if number == "03" and pair == PAIRS[2]:
            required.add("dtls::loss::dtls03_all_intact_losses_refuse_permanent_loss_and_fresh_recovery")
            required.add("dtls::loss::dtls03_final_flight_loss_recovers_same_connection")
    return required


def current_app_targets():
    """Derive test membership from a pinned green App run with the same YAML."""
    raw = (HERE/"evidence/windows-20261211/extended/plug-472b188.json").read_bytes().replace(b"\r\n", b"\n")
    need(sha256(raw).hexdigest() == "a9a10f20a3226cb43579ce6d35c60787e7e242b2b53db8f2d844e7cfd5c2b680",
         "changed reference App roster")
    run = json.loads(raw)["run"]
    need(run["inputs"]["fixtures"] == existing.fixture_hashes(), "changed CoAP#4 definitions")
    ref = run["jobs"]["app"]
    start = 0
    targets = []
    for unit in ref["units"]:
        end = start + unit["passed"]
        targets.append(set(ref["passed"][start:end]))
        start = end
    targets[0].update({
        "coap_rs::observe_tests::block_zero_must_match_the_assembled_callback_and_is_consumed_once",
        "coap_rs::observe_tests::quiet_intervals_refuse_listener_failure_and_unexpected_delivery",
    })
    return targets


def check_current_app(job):
    targets = current_app_targets()
    need(type(job["passed"]) is list and type(job["failed"]) is list
         and job.get("profile") in PROFILES and job["skipped"] == []
         and Counter(job["passed"] + job["failed"]) == Counter(t for group in targets for t in group),
         "wrong App profile, test roster or ignored test")
    need(type(job["exit"]) is int and job["exit"] == (101 if job["failed"] else 0),
         "App exit code disagrees with test results")
    counts = [{key: sum(t in target for t in job[key]) for key in ("passed", "failed", "skipped")}
              for target in targets]
    need(job["units"] == counts and all(type(n) is int for unit in job["units"] for n in unit.values()),
         "wrong App target totals")


def observations(job, defs):
    check_current_app(job)
    need({"inventory", "catalog_matches_vendored_yaml", "golden_catalog_parses_and_covers_tds",
          "out_of_scope_6lowpan_scenarios_are_explicitly_skipped", "unqualified_scenarios_cannot_report_pass"}
         <= set(job["passed"]), "failed App catalog checks")
    pending = {(item["group"], case, pair) for case, item in defs.items()
               if item["group"] != "6LoWPAN" for pair in PAIRS}
    pending.update(("CORE_01", "TD_COAP_CORE_01", pair) for pair in PAIRS)
    groups = {key[0] for key in pending}
    failed = set()
    cells = {}
    for group, case, pair, status, reason in job["pairs"]:
        key = group, case, pair
        need(key in pending, f"unknown or duplicate App cell {key}")
        pending.remove(key)
        added = pair == PAIRS[0] and case in ADDITIONAL
        if job["profile"] != ORIGINAL_APP:
            added |= pair == PAIRS[0] and case in ("TD_COAP_OBS_06", "TD_COAP_OBS_11")
            added |= pair == PAIRS[1] and case == "TD_COAP_OBS_01"
        if job["profile"] == CURRENT_APP:
            added |= pair == PAIRS[1] and case == "TD_COAP_OBS_10"
        skip = existing.skip_allowed(case, pair) and not added
        need((status == "SKIP") == skip, f"unexpected skip or unsupported result {key}")
        need(isinstance(reason, str) and (
            (status == "PASS" and not reason) or (status == "FAIL" and reason.strip())
            or (status == "SKIP" and reason.startswith("(SKIP: ") and reason.endswith(")")
                and reason[7:-1].strip())), f"invalid App result {key}")
        if status == "FAIL":
            failed.add(group)
        cells[key] = (status, reason)
    need(not pending, f"missing App cells {sorted(pending)}")
    for group in groups:
        fn = existing.app_function(group)
        need(fn in job["failed" if group in failed else "passed"], f"{fn} disagrees with App cells")
    return cells


def parse_current_app(raw, exit_code, profile=CURRENT_APP):
    """Check full dtls,oscore --show-output bytes, retaining real test failures."""
    text = raw.decode("utf8").replace("\r\n", "\n")
    job = existing.read_app(text)
    # Test names, not just totals, must match each libtest executable.
    groups = []
    names = set()
    for line in text.splitlines():
        if case := rust_results.CASE.fullmatch(line):
            names.add(case[1])
        elif rust_results.END.fullmatch(line):
            need(" 0 filtered out;" in line, "filtered App tests")
            groups.append(names)
            names = set()
    need(groups == current_app_targets(), "missing, extra or misplaced App tests")
    job.update(profile=profile, exit=exit_code, log_sha256=sha256(raw).hexdigest(),
               units=rust_results.rust_units(text))
    observations(job, existing.fixtures())
    return job


def qualify_repeat(section, case, pair, status, reason):
    profile = section["jobs"]["app"]["profile"]
    if profile == ORIGINAL_APP or not (
        (pair == PAIRS[0] and case in ("TD_COAP_OBS_06", "TD_COAP_OBS_11"))
        or (pair == PAIRS[1] and case == "TD_COAP_OBS_01")
        or (profile == CURRENT_APP and pair == PAIRS[1] and case == "TD_COAP_OBS_10")
    ):
        return status, reason
    if status == "FAIL":
        return status, reason
    trials = [t for t in section.get("observe", {}).get("rows", []) if t["case"] == case]
    if any(t["status"] == "FAIL" for t in trials):
        return "FAIL", "A repeated exchange failed. See the two capture results."
    if (Counter(t["arm"] for t in trials) != {"group": 1, "control": 1}
            or any(t["status"] != "PASS" for t in trials)):
        return "PARTIAL", "Missing or unconfirmed exchange or repeat."
    return status, reason


def td_matrix(section):
    """Build the same four-column matrix from a fresh, complete App job."""
    defs = existing.fixtures()
    engine = section["jobs"]["engine"]
    app = section["jobs"]["app"]
    pairs = observations(app, defs)
    passed = set(app["passed"])
    blocked = existing.blocked("engine", engine)
    if not blocked:
        existing.check_engine(engine, defs)
    rows = []
    for case, item in defs.items():
        group = item["group"]
        cells = []
        rows.append(dict(id=case, **item, cells=cells))
        if group == "6LoWPAN":
            cells.extend([[existing.SKIP, "6LoWPAN transport is outside these harnesses."] for _ in range(4)])
            continue
        if group == "DTLS":
            cells.append(["NOT APPLICABLE", "Engine uses memory only. No DTLS transport."])
        elif blocked:
            cells.append(["BLOCKED", engine["blocked"]])
        else:
            name = "td_coap_"+group.lower()+"_all"
            need((engine["passed"]+engine["failed"]).count(name) == 1, "missing or repeated "+name)
            cells.append(["PASS" if name in engine["passed"] else "PARTIAL",
                          "Grouped Engine assertion in "+name+". No independent socket peer."])
        for pair in PAIRS:
            status, reason = pairs[group, case, pair]
            if case == "TD_COAP_CORE_01":
                smoke, detail = pairs["CORE_01", case, pair]
                if "FAIL" in (status, smoke):
                    reason = f"CORE {status} {reason}".rstrip()+f". Smoke {smoke} {detail}".rstrip()
                    status = "FAIL"
            status, reason = qualify_repeat(section, case, pair, status, reason)
            # Retain the direct exchange and smoke outcomes in the receipt.
            # A prerequisite can qualify a pass, never erase a failure or a skip.
            if status == "PASS":
                missing = prerequisites(case, pair, app["profile"]) - passed
                if missing:
                    status = "PARTIAL"
                    reason = "Exchange passed. Required controls did not pass: " + ", ".join(sorted(missing))
            cells.append([existing.SKIP if status == "SKIP" else status,
                          reason or "App loopback exchange accepted by the fixture grader."])
    return sorted(rows, key=lambda row: (list(existing.GROUPS).index(row["group"]), row["id"]))
