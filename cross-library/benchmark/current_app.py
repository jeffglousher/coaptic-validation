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


CURRENT_APP = "coap4-app/mixed-observe-1"
# The coap-rs client now drives these cases against the Coaptic server.
ADDITIONAL = {"TD_COAP_OBS_"+n for n in ("04", "05", "07", "08", "10", "12", "13", "14")}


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
         and job.get("profile") == CURRENT_APP and job["skipped"] == []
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


def parse_current_app(raw, exit_code):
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
    job.update(profile=CURRENT_APP, exit=exit_code, log_sha256=sha256(raw).hexdigest(),
               units=rust_results.rust_units(text))
    observations(job, existing.fixtures())
    return job


def td_matrix(section):
    """Build the same four-column matrix from a fresh, complete App job."""
    defs = existing.fixtures()
    engine = section["jobs"]["engine"]
    pairs = observations(section["jobs"]["app"], defs)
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
            cells.append([existing.SKIP if status == "SKIP" else status,
                          reason or "App loopback exchange accepted by the fixture grader."])
    return sorted(rows, key=lambda row: (list(existing.GROUPS).index(row["group"]), row["id"]))
