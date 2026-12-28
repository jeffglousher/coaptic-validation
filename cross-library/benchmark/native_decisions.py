"""Reconcile the frozen five-peer decisions with their original input files."""
from collections import Counter
from hashlib import sha256
import json
import re

from native_prerequisites import attributed
from native_replay import same
from replay import require


FIELDS = set("actor actual case clean disposition evidence exclusion expected followup grade historical "
             "id limit original prerequisite profile reason references role server server_version version".split())
PREFIXES = ("#/keys/records/", "#/q/paired/data/", "#/q/terminal/data/", "#/q/observer/data/")
SCOPE = ("These are reviewed prerequisites for the frozen builds. Each position counts once. "
         "Either or both endpoints may lack capabilities. A scheduled participant need not be the blocker. "
         "Hardware cases still require authorization. Exclusions have no pass credit. "
         "Source agreement does not prove capability absence or authenticate approval.")


def resolve(archive, pointer):
    """Only resolve in-memory references within the four follow-up collections."""
    require(pointer.startswith(PREFIXES), "unexpected reference collection")
    value = archive
    for part in pointer[2:].split("/"):
        require(not re.search(r"~(?![01])", part), "malformed pointer")
        if type(value) is list:
            require(re.fullmatch("0|[1-9][0-9]*", part) and int(part) < len(value), "bad evidence index")
            value = value[int(part)]
        else:
            require(type(value) is dict, "invalid evidence container")
            value = value[part.replace("~1", "/").replace("~0", "~")]
    require(value, "empty historical evidence")
    raw = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return sha256(raw.encode()).hexdigest()


def check_exclusion(cell, approval):
    require(approval["approved"] is True and cell["exclusion"] is True and cell["grade"] == "NOT TESTED"
            and cell["disposition"] == "Approved exclusion" and same(approval["id"], cell["id"])
            and approval["basis"] == cell["reason"] and approval["preserve"] == cell["boundary"]
            and approval["rationale"] == cell["finding"] and approval["reopen"] == cell["next_step"],
            "wrong approval scope")


def check_open(cell, entry):
    fields = ("id", "case", "role", "grade", "execution", "testability", "capability", "group",
              "expected", "references")
    direction = f"{cell['actor']} {cell['version']}"
    if cell["role"] == "pair":
        direction += f" \u2192 {cell['server']} {cell['server_version']}"
    else:
        direction += f" \u00b7 {cell['role']}"
    require(all(same(entry[k], cell[k]) for k in fields) and entry["direction"] == direction
            and entry["coaptic"] is ("coaptic" in (cell["actor"], cell["server"]))
            and entry["blockers"] == cell["missing_native"] and entry["applicability"] == cell["boundary"]
            and entry["reason"] == cell["finding"] and cell["exclusion"] is False
            and cell["disposition"] == "Open" and type(entry["linked"]) is list
            and len(entry["linked"]) == len(set(entry["linked"])), "different open decision")
    missing = attributed(cell)
    participants = {t["implementation"] for t in missing}
    action = "Physical test" if not missing else "Both peers" if len(participants) == 2 else "One peer"
    return dict(kind=action, direction=direction, missing=missing, next_step=entry["next_step"])


def control_links(cell, controls):
    """Match the adjacent control category and direction, never its grade."""
    matches = {
        "S-OSCORE-INTEROP": ("Different stock version", cell["actor"], cell["server"], ""),
        "S-OSCORE-KAT": ("Package only", "", "", cell["actor"]),
        "S-PERSISTENCE": ("Host control only", "", "", cell["actor"]),
    }
    return {key for key, item in controls.items()
            if (item["kind"], item["client"], item["server"], item["participant"]) == matches.get(cell["case"])}


def describe_controls(cell, entry, controls):
    keys = control_links(cell, controls)
    require(set(entry["linked"]) == keys, "wrong adjacent controls")
    groups = Counter()
    for key in keys:
        item = controls[key]
        actor = item["participant"] or f"{item['client']} → {item['server']}"
        require(re.fullmatch(r"[\w. ()→·,/-]+", item["profile"]), "invalid control profile")
        groups[item["kind"], actor, item["profile"]] += 1
    return [dict(kind=k, actor=a, profile=p, links=n) for (k, a, p), n in sorted(groups.items())]


def by_id(rows):
    require(type(rows) is list and all(type(r["id"]) is int for r in rows), "non-integer decision index")
    result = {r["id"]: r for r in rows}
    require(len(result) == len(rows), "duplicate decision")
    return result


def verify_rows(history, original, archive, approval, register, opened):
    excluded = by_id(approval["approved_exclusions"])
    pending = by_id(opened["rows"])
    require(len(excluded) == 32 and len(pending) == 48 and not excluded.keys() & pending.keys(),
            "invalid decision census")
    checks = {}
    linked, trials, refs = set(), set(), set()
    require(len(history["rows"]) == 370 and len(original) == 483
            and same(original[370:], history["other"]), "unexpected schedule or additional history")
    for i, (row, prior, approved, cell) in enumerate(zip(
            history["rows"], archive["rows"], approval["rows"], register["rows"], strict=True)):
        require(set(approved) == FIELDS and same(approved, {k: cell[k] for k in FIELDS})
                and same(cell, row["cell"]) and type(cell["id"]) is type(prior["id"]) is int
                and cell["id"] == prior["id"] == i and prior["pointer"] == cell["historical"]
                and same(original[i], {k: prior[k] for k in original[i]})
                and all(same(row[k], prior[k]) for k in ("attempts", "basis", "obligation", "trials")),
                "changed scheduled decision or evidence")
        for trial in prior["trials"]:
            key = trial["evidence"]
            require(key and key not in trials, "reused observation")
            trials.add(key)
        references = []
        for pointer in cell["evidence"].split():
            require(pointer not in refs, "reused follow-up")
            refs.add(pointer)
            references.append([pointer, resolve(archive, pointer)])
        require(references == row["references"], "different follow-up evidence")
        require(cell["exclusion"] is (i in excluded) and (cell["disposition"] == "Open") == (i in pending),
                "decision moved or omitted")
        if i in excluded:
            check_exclusion(cell, excluded[i])
        if i in pending:
            entry = pending[i]
            checks[str(i)] = check_open(cell, entry)
            checks[str(i)]["controls"] = describe_controls(cell, entry, opened["controls"])
            linked.update(entry["linked"])
    require(len(trials) == 506 and len(refs) == 90 and linked == opened["controls"].keys(),
            "incomplete trials, references or controls")
    return checks


def verify(history, matrix_path, files, approval_pin, load):
    pins = history["sources"]
    matrix = load(matrix_path, pins["matrix"])
    archive_path, approval_path, register_path, open_path = files
    archive = load(archive_path, pins["archive"])
    approval = load(approval_path, approval_pin)
    register = load(register_path, pins["register"])
    opened = load(open_path, pins["open"])
    require(archive["schema"] == "open-positions/1" and approval["schema"] == "native-decisions/1"
            and register["schema"] == "native-register/2" and opened["schema"] == "open-paths/2"
            and approval_pin == register["inputs"]["native-approved-32-1"]
            and opened["native"] == pins["register"] and pins["archive"] == register["baseline"]
            and pins["matrix"] == archive["matrix"] == register["matrix"]
            and history["versions"] == archive["versions"] == register["versions"]
            and same(history["revisions"], register["archived"]) and same(archive["archived"], register["archived"])
            and not archive["approved_exclusions"], "different decision sources")
    require(all(same(approval[k], register[k]) for k in (
        "approval", "approved_exclusions", "archived", "audit", "baseline", "matrix", "versions",
        "qualification", "readiness")) and all(history[k] == register[k] for k in ("qualification", "readiness")),
        "different authority, source or readiness")
    checks = verify_rows(history, matrix["historical"]["rows"], archive, approval, register, opened)
    return dict(scope=SCOPE, pins=dict(pins, approval=approval_pin), checks=checks,
                approved=sorted(by_id(approval["approved_exclusions"])),
                counts=dict(Counter(r["kind"] for r in checks.values())))
