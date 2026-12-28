"""Compare a reviewed native register with separately pinned follow-up evidence.

The input reviewers own the applicability decisions and packet oracles. This
reader verifies the join and renders local files. It never upgrades a grade.
"""

import argparse
from collections import Counter
import csv
from hashlib import sha256
import io
import json
from pathlib import Path
import re

from native_prerequisites import check_pending


CLEAN = "Clean rebuild"
BASE = "Historical role register"
OUTCOMES = {"PASS", "FAIL", "NOT TESTED", "PARTIAL", "NOT IMPLEMENTED", "BLOCKED"}


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON key")
        result[key] = value
    return result


def load(path, pin):
    raw = path.read_bytes()
    require(sha256(raw).hexdigest() == pin, "unexpected input digest")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique)


def digest(value):
    require(isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value), "missing evidence digest")


def text(value):
    return isinstance(value, str) and bool(value.strip())


def check_cell(row, index, versions, names):
    cell = row["cell"]
    actor, server = cell["actor"], cell["server"]
    require(type(cell["id"]) is int and cell["id"] == index, "wrong schedule order")
    require(cell["role"] in ("client", "server", "pair") and text(cell["case"]), "unknown role or case")
    require(actor in versions and cell["version"] == versions[actor], "wrong actor version")
    if cell["role"] == "pair":
        require(server in versions and server != actor and cell["server_version"] == versions[server],
                "wrong directed pair")
    else:
        require(server == cell["server_version"] == "", "unexpected counterparty")
    require(text(cell["expected"]) and cell["grade"] in OUTCOMES, "missing requirement or verdict")
    require(cell["grade"] != "BLOCKED", "blocked execution used as a grade")
    status = cell["disposition"]
    require(status in ("Open", "Recorded", "Approved exclusion"), "unrecognized disposition")
    require(cell["exclusion"] is (status == "Approved exclusion"), "exclusion mismatch")
    require((status == "Recorded") == (cell["grade"] != "NOT TESTED"), "untested position given credit")
    require(isinstance(cell["missing_native"], list), "invalid prerequisite list")
    if status == "Open":
        check_pending(cell)
    else:
        require(not any(cell[k] for k in ("testability", "missing_native", "execution", "capability")),
                "unexpected prerequisite on a settled position")
    require(set(row["attempts"]) == names, "incomplete attempt history")
    for name, trial in row["attempts"].items():
        require(type(trial["index"]) is int and trial["index"] == index
                and trial["pointer"] == f"#/common/{name}/rows/{index}"
                and all(trial[k] == cell[k] for k in ("actor", "server", "role", "case"))
                and trial["status"] in OUTCOMES and text(trial["reason"]), "misbound attempt")
        n = trial["datagrams"]
        require(type(n) is int and n >= 0, "invalid datagram count")
        loss = trial.get("loss")
        if cell["case"].endswith("-LOSS"):
            # The relay sees both legs. A second-request drop also needs
            # a complete first exchange. Counts alone cannot prove a retry.
            exchanges = 2 if cell["case"].endswith("BLOCK2-LOSS") else 1
            minimum = 1 + exchanges * (4 if cell["role"] == "pair" else 2)
            require(loss in ("injected", "not reached", "unverified", None)
                    and (trial["status"] != "PASS" or (loss == "injected" and n >= minimum)),
                    "missing loss evidence")
        else:
            require(loss is None, "loss marker on an unrelated case")
        kind = trial["evidence_type"]
        require((kind == "Datagrams" and n > 0) or (kind == "No datagrams" and n == 0)
                or (kind == "Local derivation" and n == 0 and cell["case"] == "S-OSCORE-KAT"
                    and cell["role"] != "pair"), "inconsistent evidence type")
        if status != "Recorded":
            require(trial["status"] in ("BLOCKED", "NOT TESTED"), "graded attempt on untested position")
        if trial["status"] == "PASS":
            if cell["case"] == "S-OSCORE-KAT":
                require(kind == "Local derivation", "derivation counted as packet exchange")
            else:
                require(kind == "Datagrams" and n >= 2, "pass without packet exchange")
    require(cell["clean"] == row["attempts"][CLEAN]["status"], "clean outcome changed")
    require(row["trials"] and all(text(t["profile"]) and text(t["reason"]) and text(t["evidence"])
                                  and t["status"] in OUTCOMES for t in row["trials"]), "incomplete observation")
    for trial in row["trials"]:
        for key in ("suite", "coaptic_core"):
            if trial.get(key) is not None:
                require(text(trial[key]), "invalid historical revision")
        if status != "Recorded":
            require(trial["status"] == "NOT TESTED", "graded observation on untested position")
    outcomes = {trial["status"] for trial in row["trials"]}
    require(cell["original"] in outcomes and cell["original"] != "BLOCKED", "unsubstantiated original grade")
    if cell["original"] != cell["grade"]:
        require(cell["original"] == "NOT TESTED" and cell["grade"] in ("PARTIAL", "FAIL")
                and cell["followup"] == cell["grade"]
                and all(text(cell[k]) for k in ("profile", "limit", "actual", "evidence")),
                "unsubstantiated historical update")
        refs = row["references"]
        require(isinstance(refs, list) and all(isinstance(x, list) and len(x) == 2 for x in refs)
                and cell["evidence"].split() == [x[0] for x in refs], "misbound historical update")
        for _, pin in refs:
            digest(pin)
    else:
        require(not cell["followup"] or cell["followup"] == cell["grade"], "contradictory historical update")
    if cell["grade"] == "PASS":
        require(outcomes <= {"PASS", "NOT TESTED"}, "mixed historical observations given pass credit")
    return cell["case"], cell["role"], actor, server


def check_review(review, row, manifest, controls, used):
    cell = row["cell"]
    require(type(review["cell"]) is int and review["cell"] == cell["id"]
            and all(review[k] == cell[k] for k in ("actor", "role", "case", "version", "expected"))
            and review["original"] == cell["grade"] and review["common"] == cell["clean"]
            and review["common_reason"] == row["attempts"][CLEAN]["reason"]
            and review["prior"] == row["trials"][1:], "review refers to a different position")
    require(review["server"] == cell["server"] and review["server_version"] == cell["server_version"],
            "wrong review direction")
    outcomes = []
    for item in review["supplements"]:
        source = item["source"]
        require(text(source) and source != BASE and item["container"] == manifest.get(source),
                "unbound follow-up source")
        digest(item["container"])
        require(isinstance(item.get("revisions", []), list) and all(map(text, item.get("revisions", []))),
                "invalid follow-up revisions")
        if item["sidecar"] is not None:
            digest(item["sidecar"])
        require(text(item["pointer"]) and (type(item["slot"]) is int or text(item["slot"]))
                and item["outcome"] in OUTCOMES and text(item["observation"]), "missing follow-up detail")
        # A single exchange can support both roles. Keep distinct pointers
        # and the common sidecar digest. Never sum these as separate trials.
        key = item["container"], item["pointer"], str(item["slot"])
        require(key not in used, "reused evidence pointer")
        used.add(key)
        if source not in controls:
            outcomes.append(item["outcome"])
    observed = set(outcomes)
    if not observed.intersection({"PASS", "PARTIAL", "FAIL"}):
        state = "pending"
    elif observed == {"PASS"}:
        state = "supported"
    elif observed == {"FAIL"}:
        state = "failed"
    else:
        state = "partial"
    require(review["state"] == state, "unsupported follow-up claim")


def omitted(cell):
    return (cell["disposition"] == "Recorded" and cell["grade"] != "PASS"
            and cell["clean"] in ("NOT TESTED", "BLOCKED"))


def check_omissions(audit, record, used):
    """Join a pinned archive review. Its observations never assign a verdict."""
    register, review = record["register"], record["review"]
    require(audit["register"] == record["register_sha256"]
            and audit["role_review"] == record["review_sha256"]
            and audit["archive"] == register["sources"] and text(audit["scope"]),
            "wrong omission review inputs")
    digest(audit["limits_plan"])
    require(audit["limits_plan"] == review["evidence"].get("Limits plan"), "wrong capacity plan")
    expected = [row for row in register["rows"] if omitted(row["cell"])]
    require(isinstance(audit["positions"], list) and len(audit["positions"]) == len(expected),
            "wrong omission roster")
    for pin in register["sources"].values():
        digest(pin)
    sources = dict(review["evidence"])
    for name, pin in (("Role review", record["review_sha256"]), ("Sequential", register["sources"]["matrix"])):
        require(sources.setdefault(name, pin) == pin, "conflicting omission source")
    subsets = set()
    locations = {(pin, pointer + "/" + slot) for pin, pointer, slot in used}
    for entry, row in zip(audit["positions"], expected, strict=True):
        cell = row["cell"]
        require(type(entry["id"]) is int and all(entry[k] == cell[k] for k in
                ("id", "actor", "version", "role", "case", "expected", "original"))
                and entry["peer"] == cell["server"] and entry["common"] == cell["clean"]
                and entry["register"] == cell["grade"] and entry["basis"] == row["basis"]
                and entry["historical_trials"] == row["trials"][1:]
                and entry["references"] == row["references"], "misbound omission")
        notes, details = entry["observations"], entry["detail"]
        require(text(entry["next"]) and isinstance(notes, list) and notes and all(map(text, notes))
                and isinstance(details, list) and (details or entry["references"] or entry["historical_trials"]),
                "missing omission evidence")
        if details:
            require(list(dict.fromkeys(t["note"] for t in details)) == notes, "unbound observation")
        for item in details:
            source, pin, locator = item["source"], item["container"], item["locator"]
            digest(pin)
            digest(item["subset_digest"])
            require(text(source) and text(locator) and source != BASE, "missing omission source")
            # Additional containers are attested only by the separately pinned
            # audit. Prevent aliases for a control or an existing review source.
            if source not in sources:
                require(pin not in sources.values(), "aliased omission source")
                sources[source] = pin
            require(sources[source] == pin, "inconsistent omission source")
            key = pin, locator
            require(key not in locations and item["subset_digest"] not in subsets, "reused omission evidence")
            locations.add(key)
            subsets.add(item["subset_digest"])


def coverage(cell, clean, follow, omission):
    """One mutually exclusive accounting row per position, independent of eligibility."""
    if cell["exclusion"]:
        return "Approved exclusion", cell["next_step"] or "Keep the scoped decision with zero pass credit."
    if cell["execution"] == "BLOCKED":
        return "No native path", cell["next_step"] or "Verify the missing native capability on the frozen build."
    if cell["execution"] == "AWAITING HARDWARE":
        return "Needs hardware", cell["next_step"] or "Obtain authorization and record physical evidence."
    if cell["clean"] == "PASS":
        if clean["evidence_type"] == "Local derivation":
            return "Local pass", "Keep the derivation separate from endpoint exchanges."
        return "Packet pass", "Retain the exchange and its exact configuration."
    if cell["clean"] == "FAIL" and clean.get("loss") == "not reached":
        return "Failed before loss", "Keep the failure. Exercise loss recovery after reaching the planned drop."
    if cell["clean"] == "FAIL":
        return "Clean failure", "Inspect the failing exchange before assigning a cause."
    if cell["clean"] in ("NOT TESTED", "BLOCKED"):
        if follow:
            if follow["state"] == "supported":
                return "Separate support", "Repeat on the common images before claiming clean coverage."
            return "Pass needs review", "Resolve the separate evidence and repeat on the common images."
        return "Nonpass omitted", (omission or {}).get("next") or cell["next_step"] or clean["reason"]
    return "Other clean result", cell["next_step"] or clean["reason"]


def reconcile(register, review, register_pin, review_pin, *, omissions=None, omissions_pin=None):
    require(register["schema"] == "native-history/1" and review["schema"] == "native-follow-up/1",
            "unsupported input format")
    digest(register_pin)
    digest(review_pin)
    manifest = review["evidence"]
    require(manifest[BASE] == register_pin, "review belongs to another register")
    for value in manifest.values():
        digest(value)
    require(isinstance(review["control_sources"], list), "invalid control source list")
    controls = set(review["control_sources"])
    require(controls <= manifest.keys() and BASE not in controls, "unknown control source")
    require(len(set(manifest.values())) == len(manifest), "duplicate source digest")
    versions = register["versions"]
    names = set(register["images"])
    require(versions and CLEAN in names and all(map(text, versions)) and all(map(text, versions.values())),
            "missing build roster")
    for profiles in register["images"].values():
        require(set(profiles) == set(versions), "missing build")
        for actor, profile in profiles.items():
            require(profile.get("version") == versions[actor], "wrong image version")
            digest(profile["sha256"])
            require(text(profile["configuration"]), "missing configuration")
    scheduled, pointers, missing = set(), set(), []
    update_digests = set()
    for i, row in enumerate(register["rows"]):
        key = check_cell(row, i, versions, names)
        require(key not in scheduled, "repeated schedule position")
        scheduled.add(key)
        if row["cell"]["original"] != row["cell"]["grade"]:
            for pointer, pin in row["references"]:
                require(pointer not in pointers and pin not in update_digests, "reused historical update")
                pointers.add(pointer)
                update_digests.add(pin)
        for trial in row["trials"]:
            require(trial["evidence"] not in pointers, "reused historical observation")
            pointers.add(trial["evidence"])
        if row["cell"]["grade"] == "PASS" and row["cell"]["clean"] != "PASS":
            missing.append(row)
    require(scheduled and len(review["rows"]) == len(missing), "wrong number of follow-up positions")
    used = set()
    for item, row in zip(review["rows"], missing, strict=True):
        check_review(item, row, manifest, controls, used)
    result = dict(schema="native-comparison/2", register_sha256=register_pin, review_sha256=review_pin,
                  register=register, review=review, omissions=omissions, omissions_sha256=omissions_pin)
    require((omissions is None) == (omissions_pin is None), "omission review needs its own digest")
    if omissions is not None:
        digest(omissions_pin)
        check_omissions(omissions, result, used)
    follow = {r["cell"]: r for r in review["rows"]}
    omitted_rows = {r["id"]: r for r in omissions["positions"]} if omissions else {}
    result["coverage"] = []
    for row in register["rows"]:
        cell = row["cell"]
        index = cell["id"]
        group, action = coverage(cell, row["attempts"][CLEAN], follow.get(index), omitted_rows.get(index))
        result["coverage"].append(dict(id=index, group=group, action=action))
    return result


def csv_data(rows):
    stream = io.StringIO(newline="")
    writer = csv.writer(stream)

    def field(value):
        if not isinstance(value, str):
            value = encode(value)
        return "'" + value if value.lstrip().startswith(("=", "+", "-", "@")) else value

    for row in rows:
        writer.writerow([field(v) for v in row])
    return stream.getvalue().encode()


def render(record):
    register, review = record["register"], record["review"]
    follow = {r["cell"]: r for r in review["rows"]}
    cells = [row["cell"] for row in register["rows"]]
    audit = record["omissions"]
    omitted_rows = {r["id"]: r for r in audit["positions"]} if audit else {}
    groups = record["coverage"]
    replay = record.get("source_replay")
    servers = record.get("observe_servers")
    decisions = record.get("decisions")
    repeat = record.get("repeat")
    supplement = record.get("supplements")
    standards = record.get("standards")
    if standards:
        import native_sources
    fields = ("id", "case", "role", "actor", "version", "server", "server_version", "grade",
              "original", "followup", "profile", "actual", "limit", "evidence", "clean", "disposition",
              "execution", "testability", "missing_native", "expected", "next_step")
    export = [[*fields, "follow_up", "common_attempts", "historical_observations", "register_references",
               "coverage", "action", "clean_loss", "omission_observations", "omission_details"]]
    if replay:
        export[0].extend(["source_replay", "clean_row_sha256", "clean_results_sha256"])
    if servers:
        export[0].extend(["observe_server_status", "observe_server_runs"])
    if decisions:
        export[0].extend(["decision_source", "blocking_endpoints", "open_review_next_step", "other_controls"])
    if repeat:
        export[0].extend(["repeat_status", "repeat_loss", "repeat_evidence"])
    if standards:
        export[0].extend(["catalog_sections", "supplemental_sections", "related_plugtests",
                          "headings_only", "section_errata"])
    if supplement:
        import native_supplements
        export[0].extend(["study_coverage", "supplement_profile", "supplement_status", "supplement_trials", "supplement_sources"])
    evidence = [["cell", "source", "use", "outcome", "observation", "container", "pointer", "slot", "sidecar"]]
    for row in register["rows"]:
        cell = row["cell"]
        item = follow.get(cell["id"], {})
        group = groups[cell["id"]]
        omitted_row = omitted_rows.get(cell["id"], {})
        export.append([*(cell[key] for key in fields), item.get("state", ""),
                       row["attempts"], row["trials"], row["references"], group["group"], group["action"],
                       row["attempts"][CLEAN].get("loss") or "", omitted_row.get("observations", []), omitted_row.get("detail", [])])
        if replay:
            proof = replay["checks"][cell["id"]]
            require(proof["index"] == cell["id"], "replay order changed")
            export[-1].extend([proof["outcome"], proof["row_sha256"], replay["results"]])
        if servers:
            comparison = servers["checks"].get(str(cell["id"]))
            export[-1].extend([comparison["status"], comparison["rows"]] if comparison else ["", ""])
        if decisions:
            review_row = decisions["checks"].get(str(cell["id"]))
            if review_row:
                export[-1].extend([review_row["kind"], review_row["missing"], review_row["next_step"],
                                   review_row["controls"]])
            else:
                exclusion = cell["id"] in decisions["approved"]
                export[-1].extend(["Approved exclusion" if exclusion else "Recorded", "", "", ""])
        if repeat:
            sample = repeat["checks"].get(str(cell["id"]))
            export[-1].extend([sample["status"], sample["loss"], sample] if sample else ["", "", ""])
        if standards:
            export[-1].extend(native_sources.columns(standards["cases"][cell["case"]], standards))
        if supplement:
            extra = supplement["checks"].get(str(cell["id"]))
            if extra:
                export[-1].append("Separate run on matching images")
                source = "outage" if extra["profile"] == "R-INTERRUPTION" else "endurance"
                export[-1].extend([extra["profile"], extra["status"], extra["trials"], supplement[source]])
            else:
                group = ("Recorded outside both studies" if cell["id"] in supplement["outside"]
                         else "Original clean run" if cell["clean"] in ("PASS", "FAIL") else cell["disposition"])
                export[-1].extend([group, "", "", "", ""])
        for trial in item.get("supplements", []):
            usage = "control" if trial["source"] in review["control_sources"] else "follow-up"
            evidence.append([cell["id"], trial["source"], usage, trial["outcome"], trial["observation"],
                             trial["container"], trial["pointer"], trial["slot"], trial["sidecar"]])
    lines = ["# Native coverage comparison", "",
             "[Interactive comparison](index.html) · [Record](record.json) · [Positions](cells.csv) · "
             "[Follow-up evidence](evidence.csv)", "",
             f"The register has {len(cells)} positions. The follow-up review covers {len(follow)} historical "
             "passes missing from the clean rebuild. One capture may support both endpoints. "
             "Separate observations leave both earlier grades unchanged.", "",
             "## Execution coverage", "",
             "Each scheduled position appears once here. A local derivation uses no endpoint packets. "
             "Separate support leaves the clean rebuild unchanged.", "",
             "| Coverage | Positions |", "|---|---:|"]
    for group, count in sorted(Counter(r["group"] for r in groups).items()):
        lines.append(f"| {group} | {count} |")
    lines += [f"| **Total** | **{len(groups)}** |", "",
              (f"Separate omission review attached for {len(omitted_rows)} positions. "
               "These observations confer no clean credit." if audit else "No separate omission review supplied."),
              "", "## Overlapping views", "", "| View | Status | Positions |", "|---|---|---:|"]
    for label, values in (("Register", [c["grade"] for c in cells]), ("Clean rebuild", [c["clean"] for c in cells]),
                          ("Disposition", [c["execution"] or c["disposition"] for c in cells]),
                          ("Follow-up", [r["state"] for r in follow.values()])):
        for status, count in sorted(Counter(values).items()):
            lines.append(f"| {label} | {status} | {count} |")
    if supplement:
        lines.extend(native_supplements.markdown(supplement))
    if replay:
        lines.extend(["", "## Clean source replay", "", replay["scope"], "",
                      f"Suite `{replay['suite']}` and Coaptic `{replay['core']}`", "",
                      f"Clean results SHA-256 `{replay['results']}`", "",
                      "| Evidence check | Positions |", "|---|---:|"])
        for name, count in sorted(replay["counts"].items()):
            lines.append(f"| {name} | {count} |")
        lines.extend(["", "Record only means no packet or vector result was replayed for that position."])
    if repeat:
        samples = repeat["checks"]
        lines.extend(["", "## Reverse UDP repeat", "", repeat["scope"], "",
                      f"{len(samples)} positions, {len(repeat['controls'])} separate client controls and "
                      f"{repeat['processes']} process identities. Matching packet bytes can occur on different sockets. "
                      "The position CSV records those groups.", "",
                      f"Repeat manifest SHA-256 `{repeat['manifest']}`", "",
                      "| Clean | Clean drop | Repeat | Repeat drop | Positions |", "|---|---|---|---|---:|"])
        counts = Counter((x["prior"], x["prior_loss"], x["status"], x["loss"]) for x in samples.values())
        for (old, old_loss, new, loss), count in sorted(counts.items()):
            lines.append(f"| {old} | {old_loss} | {new} | {loss} | {count} |")
        lines.extend(["", "A failure before the drop provides no recovery result. "
                      "The following list includes every failure in either run.", ""])
        for key, trial in sorted(samples.items(), key=lambda item: int(item[0])):
            if "FAIL" in (trial["prior"], trial["status"]):
                lines.append(f"- [{key}](index.html#cell-{key}) · Clean {trial['prior']} · "
                             f"Clean reason · {trial['prior_reason']} · Clean drop · {trial['prior_loss']} · "
                             f"Repeat {trial['status']} · Repeat reason · {trial['reason']} · Repeat drop · {trial['loss']}")
    if servers:
        lines.extend(["", "## Separate Observe server runs", "", servers["scope"], "",
                      "| Cell | Server | Run | Strict grade | Wire review | Diagnostic | Missing ACKs | Review note |",
                      "|---|---|---:|---|---|---|---:|---|"])
        for key, check in servers["checks"].items():
            for trial in check["rows"]:
                lines.append(f"| [{key}](index.html#cell-{key}) | {check['actor']} | {trial['run']} | "
                             f"{trial['grade']} | {trial['wire']} | {trial['diagnostic']} | "
                             f"{len(trial['result']['missing_ack_mids'])} | {trial['note']} |")
        for i, run in enumerate(servers["runs"], 1):
            lines.extend(["", f"Run {i} seal SHA-256 `{run['seal']}`"])
    if decisions:
        lines.extend(["", "## Open prerequisites", "", decisions["scope"], "",
                      f"Approval record SHA-256 `{decisions['pins']['approval']}`", "",
                      f"Approved exclusions outside this list · {len(decisions['approved'])}", ""])
        for label, count in sorted(decisions["counts"].items()):
            lines.append(f"- {label} · {count}")
        lines.extend(["", "| Cell | Scheduled direction | Case | Missing native feature or physical test | "
                      "Other controls (zero credit) |", "|---|---|---|---|---|"])
        for cell in cells:
            check = decisions["checks"].get(str(cell["id"]))
            if check:
                missing = ", ".join(f"{x['implementation']} {x['version']} ({x['role']}) {x['feature']}"
                                    for x in check["missing"]) or "Physical test"
                controls = ", ".join(f"{t['kind']} · {t['actor']} · {t['profile']} ({t['links']})"
                                     for t in check["controls"])
                values = [check["direction"], cell["case"], missing]
                require(all(re.fullmatch(r"[\w. ()→·,-]+", v) for v in values), "invalid prerequisite label")
                lines.append(f"| [{cell['id']}](index.html#cell-{cell['id']}) | " + " | ".join(values + [controls]) + " |")
    lines.extend(["", "These views overlap. The table gives no new endpoint or readiness verdict.",
                  "", "## Positions", "", "| Cell | Workload | Role | Implementation | Server | Register | "
                  "Clean rebuild | Follow-up | Coverage |", "|---|---|---|---|---|---|---|---|---|"])
    for c in cells:
        values = [c[k] for k in ("case", "role", "actor", "server", "grade", "clean")]
        require(all(re.fullmatch(r"[\w. -]*", value) for value in values), "invalid table label")
        lines.append(f"| [{c['id']}](index.html#cell-{c['id']}) | " + " | ".join(values)
                     + " | " + follow.get(c["id"], {}).get("state", "—")
                     + " | " + groups[c["id"]]["group"] + " |")
    if standards:
        lines.extend(native_sources.overview(standards))
    updates = [c for c in cells if c["original"] != c["grade"]]
    if updates:
        lines += ["", "## Historical updates", "",
                  "These updates belong to the register. The separate follow-up review leaves them unchanged."]
        for c in updates:
            lines += ["", f"### Position {c['id']} · {c['original']} → {c['grade']}", ""]
            for label, field in (("Profile", "profile"), ("Observed", "actual"), ("Limits", "limit"),
                                 ("Evidence", "evidence")):
                # Indent every line as code so evidence text cannot supply Markdown or HTML.
                lines += ["**" + label + "**", ""]
                lines.extend("    " + line for line in c[field].splitlines())
                lines.append("")
    data = encode(record)
    template = Path(__file__).with_suffix(".html").read_text(encoding="utf-8")
    require(template.count("@@RECORD@@") == 1, "invalid template")
    html = template.replace("@@RECORD@@", data.replace("<", "\\u003c"))
    files = {"record.json": data.encode(), "summary.md": ("\n".join(lines) + "\n").encode(),
             "cells.csv": csv_data(export), "evidence.csv": csv_data(evidence), "index.html": html.encode()}
    if standards:
        files["references.csv"] = csv_data(native_sources.passages(standards))
    return files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("register", type=Path)
    parser.add_argument("review", type=Path)
    parser.add_argument("--register-sha256", required=True)
    parser.add_argument("--review-sha256", required=True)
    parser.add_argument("--omissions", type=Path)
    parser.add_argument("--omissions-sha256")
    parser.add_argument("--source-matrix", type=Path)
    parser.add_argument("--rebuild", type=Path)
    parser.add_argument("--repeat", nargs=5, metavar=("DIRECTORY", "PLAN_PIN", "MANIFEST_PIN", "PYTHON", "LAUNCHER"))
    parser.add_argument("--observe-run", action="append", nargs=2, metavar=("DIRECTORY", "SEAL_SHA256"),
                        help="sealed Observe server run, starting with the role review reference")
    parser.add_argument("--decisions", nargs=4, type=Path, metavar=("ARCHIVE", "APPROVAL", "REGISTER", "OPEN"))
    parser.add_argument("--approval-sha256")
    parser.add_argument("--supplements", nargs=7,
                        metavar=("FIRST", "FIRST_SEAL", "SECOND", "SECOND_SEAL", "SOAK", "CAPTURE", "RUNNER"))
    parser.add_argument("--standards", nargs=2, type=Path, metavar=("ORIGINALS", "INDEX"))
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    if (args.omissions is None) != (args.omissions_sha256 is None):
        parser.error("supply --omissions and --omissions-sha256 together")
    if (args.source_matrix is None) != (args.rebuild is None):
        parser.error("supply --source-matrix and --rebuild together")
    omissions = load(args.omissions, args.omissions_sha256) if args.omissions else None
    record = reconcile(load(args.register, args.register_sha256), load(args.review, args.review_sha256),
                       args.register_sha256, args.review_sha256,
                       omissions=omissions, omissions_pin=args.omissions_sha256)
    if args.source_matrix is not None:
        from native_replay import verify
        record["source_replay"] = verify(record["register"], args.source_matrix, args.rebuild, load)
        record["schema"] = "native-comparison/3"
    if args.observe_run:
        if args.source_matrix is None:
            parser.error("Observe server replay requires --source-matrix and --rebuild")
        from native_observe import verify as verify_servers
        record["observe_servers"] = verify_servers(record, args.observe_run, load)
        record["schema"] = "native-comparison/4"
    if args.decisions is not None or args.approval_sha256 is not None:
        if not args.decisions or not args.approval_sha256 or args.source_matrix is None:
            parser.error("decision review requires --decisions, --approval-sha256, --source-matrix and --rebuild")
        from native_decisions import verify as verify_decisions
        record["decisions"] = verify_decisions(record["register"], args.source_matrix, args.decisions,
                                               args.approval_sha256, load)
        record["schema"] = "native-comparison/5"
    if args.repeat:
        if args.source_matrix is None:
            parser.error("reverse repeat requires --source-matrix and --rebuild")
        from native_repeat import verify as verify_repeat
        folder, plan, manifest, python, launcher = args.repeat
        record["repeat"] = verify_repeat(record["source_replay"], args.rebuild, Path(folder), plan, manifest,
                                         Path(python), Path(launcher), load)
        record["schema"] = "native-comparison/6"
    if args.standards:
        from native_sources import verify as verify_sources
        record["standards"] = verify_sources(record["register"], *args.standards)
        record["schema"] = "native-comparison/7"
    if args.supplements:
        if not args.repeat:
            parser.error("supplemental schedules require --repeat and its clean source inputs")
        from native_supplements import verify as verify_supplements
        record["supplements"] = verify_supplements(record, args.rebuild, args.supplements, load)
        record["schema"] = "native-comparison/8"
    files = render(record)
    if not args.verify:
        args.out.mkdir()
        for name, content in files.items():
            with (args.out / name).open("xb") as output:
                output.write(content)
    require({p.name for p in args.out.iterdir()} == files.keys(), "wrong output inventory")
    for name, content in files.items():
        path = args.out / name
        require(not path.is_symlink() and path.read_bytes() == content, f"changed output {name}")
    print("Verified local native comparison. No new endpoint grade.")


if __name__ == "__main__":
    main()
