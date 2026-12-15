"""Validate a full, serial block_sweep + plugtest Engine log with --show-output."""
from hashlib import sha256
import json
import re

import existing
from existing import need
import plug_q_view
import rust_results


def reference():
    """Bind each target to the known 13 sweep and 8 Plugtest functions."""
    path = existing.HERE/"evidence/windows-20261211/extended"/plug_q_view.FILE
    raw = path.read_bytes().replace(b"\r\n", b"\n")
    need(sha256(raw).hexdigest() == plug_q_view.SHA, "changed Engine reference")
    run = json.loads(raw)["run"]
    need(run["inputs"]["fixtures"] == existing.fixture_hashes(), "different Engine fixtures")
    return run["jobs"]["engine"]


def expected_inventory(ids):
    """Match tests/plugtest.rs. 6LoWPAN prints a single count, never per-ID results."""
    defs = existing.fixtures()
    direct = {case for case, item in defs.items() if item["group"] not in ("6LoWPAN", "DTLS")}
    dtls = sorted(case for case, item in defs.items() if item["group"] == "DTLS")
    lowpan = sum(item["group"] == "6LoWPAN" for item in defs.values())
    need(len(ids) == len(direct) and set(ids) == direct, "different Engine catalog")
    lines = [f"plugtest inventory: {len(ids)} run, {len(dtls)+lowpan} skip"]
    lines.extend(f"RUN   {defs[case]['group']} {case}" for case in ids)
    lines.extend(f"SKIP  DTLS {case}  (in-memory: no DTLS (see coaptic-validation plugtest harness "
                 "--features dtls))" for case in dtls)
    lines.append(f"SKIP  6LOWPAN {lowpan} TDs (future/backlog: 6LoWPAN)")
    return lines


def parse_current_engine(raw, exit_code):
    """Return the parsed job fields. Preserve genuine failures in their own binary."""
    text = raw.decode("utf8").replace("\r\n", "\n")
    ref = reference()
    inventory = []

    def collect(owner, line):
        if owner == "inventory":
            if line.strip():
                inventory.append(line)
        elif re.match(r"^\s*(?:RUN|SKIP|PASS|FAIL|plugtest inventory:)(?:\s|$)", line):
            need(False, "Engine inventory outside inventory stdout")

    tests, units = rust_results.parse(text, on_output=collect)
    need(type(exit_code) is int and exit_code == (101 if tests["failed"] else 0),
         "Engine exit disagrees with results")
    need(not tests["skipped"], "ignored Engine test")
    # Check names before losing the executable boundary. Counts alone allow a
    # passing function from each binary to be exchanged without changing totals.
    targets = []
    names = set()
    for line in text.splitlines():
        if case := rust_results.CASE.fullmatch(line):
            names.add(case[1])
        elif rust_results.END.fullmatch(line):
            need(" 0 filtered out;" in line, "filtered Engine tests")
            targets.append(names)
            names = set()
    need(targets == [set(ref["passed"][:13]), set(ref["passed"][13:])],
         "missing, extra or misplaced Engine tests")
    need(inventory == expected_inventory(ref["inventory"]), "incomplete or conflicting Engine inventory")
    return dict(tests, units=units, inventory=[line.split()[2] for line in inventory if line.startswith("RUN ")])
