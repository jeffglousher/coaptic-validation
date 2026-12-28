"""Join frozen native workloads to exact original sections, without assigning grades."""
import json
from pathlib import Path

import audit_sources as sources
from audit_errata import require


NOTES = "743ff1f2f2340987c07090b48cda8325b513befed3d78786f3b151dc7bf815d7"
PLAN = "291e7bc6b659bad2542aad6a40d0cfa189dce190c74888f30aac9e3fc41eb7fb"
CONTEXT = {
    "7252/5.9.2.5": "Defines 4.04 Not Found. The choice of a missing resource belongs to the fixture.",
    "7641/3": "Client requirements are in the subsections. Check registration and notification handling separately.",
    "7641/4": "Server requirements are in the subsections. Check registration and notification generation separately.",
    "8613/B.1": "For a context derived once, check lost mutable state. See B.1.1 to B.1.3 for sequence numbers, "
                "the replay window and notifications.",
    "8613/C.1": "Introduces the eight-byte salt vector. Compare the client and server values in C.1.1 and C.1.2.",
    "9175/3": "Introduces Request-Tag. The subsections distinguish individual operations on a resource.",
    "9175/3.2": "A client tag separates request bodies. Concurrent processing is optional. "
                "Integrity protection is needed for protection against block interchange.",
    "9177/4": "Introduces both Q-Block options. Check each option and transfer direction in its own subsection.",
    "9668/3.2": "Client processing is defined under this heading. Check request processing and block-wise transfers separately.",
    "9668/3.3": "Server processing is defined under this heading. Check request processing and block-wise transfers separately.",
}
SCOPE = ("The suite interprets passages from the cited sections. A passage may concern another role or "
         "condition. The cell states the actual test obligation. Related Plugtests have their own fixtures "
         "and schedule. These references give no execution, exclusion or pass credit.")


def reviewed_notes():
    notes = json.loads(Path(__file__).with_name("native_sections.json").read_bytes())
    require(sources.fingerprint(notes) == NOTES, "different review notes")
    return notes


def check_plan(rows, cases):
    # Include both endpoints, expected result and applicability. Leave outcomes
    # out of this identity so a changed observation cannot change the rule.
    fields = ("id", "case", "role", "actor", "server", "version", "server_version", "expected", "references")
    identity = []
    for row in rows:
        cell, basis = row["cell"], row["basis"]
        require(cell["case"] in cases, "unknown workload")
        case = cases[cell["case"]]
        roles = ("client", "server") if case["role"] == "both" else (case["role"],)
        require(cell["role"] in roles and cell["references"].split() == case["refs"]
                and all(basis[k] == case[k] for k in ("refs", "related", "role")), "changed case applicability")
        identity.append([cell[k] for k in fields] + [basis, row["obligation"]])
    require(sources.fingerprint(identity) == PLAN, "different native obligations or direction")


def sections(review, notes):
    index = {}
    used = set()
    for ref, entry in review["sections"].items():
        if not entry["cases"]:
            continue
        points = []
        for key, point in review["positions"].items():
            if point["section"] == ref:
                require(key in notes, "missing review note for " + key)
                used.add(key)
                points.append(dict(key=key, **point, **notes[key]))
        points.sort(key=lambda p: (p["first"], p["column"] or 0, p["key"]))
        corrections = {k: v for k, v in review["verified"].items() if v["section"] == ref}
        index[ref] = dict(first=entry["first"], last=entry["last"], cases=entry["cases"],
                          points=points, verified=corrections, context=CONTEXT.get(ref) if not points else None)
    require(used == notes.keys(), "unmatched review notes")
    return index


def verify(register, folder, feed):
    with feed.open("rb") as stream:
        review = sources.review(folder, stream.read(sources.errata.MAX_BYTES + 1))
    cases = review["cases"]
    check_plan(register["rows"], cases)
    index = sections(review, reviewed_notes())
    require(set(index) == {ref for case in cases.values() for ref in case["refs"]}, "missing case section")
    require({ref for ref, item in index.items() if not item["points"]} == CONTEXT.keys(),
            "different section context")
    related = {td for case in cases.values() for td in case["related"]}
    schedule = [row for row in review["schedule"] if row[0] in related]
    require({r[0] for r in schedule} == related, "missing related direction")
    return dict(schema="native-sources/1", scope=SCOPE, plan_sha256=PLAN, notes_sha256=NOTES,
                feed_sha256=review["feed_sha256"], map_sha256=review["map_sha256"],
                descriptions_sha256=review["descriptions_sha256"], cases_sha256=review["cases_sha256"],
                errata_review_sha256=review["review_sha256"], directions_sha256=review["directions_sha256"],
                originals=review["originals"], cases=cases, sections=index, schedule=schedule)


def columns(case, sources):
    entries = sources["sections"]
    return [case["catalog"], case["supplemental"], case["related"],
            [ref for ref in case["refs"] if not entries[ref]["points"]],
            [eid for ref in case["refs"] for eid in entries[ref]["verified"]]]


def passages(data):
    yield ["section", "text", "original_sha256", "heading", "last_line", "cases", "section_errata", "position",
           "first", "last", "column", "word", "kind", "role", "interpretation", "limit", "explicit", "overlap"]
    for ref, row in sorted(data["sections"].items()):
        source = data["originals"]["RFC" + ref.split("/")[0]]
        base = [ref, sources.source(ref), source, row["first"], row["last"], row["cases"], sorted(row["verified"])]
        if not row["points"]:
            yield base + ["", "", "", "", "", "Section context", "", row["context"] or "", "", "", ""]
        for p in row["points"]:
            yield base + [p["key"], p["first"], p["last"], p["column"] or "", p["term"], p["kind"],
                          p["role"], p["interpretation"], p["limit"], p["correction"] or "", p["overlap"]]


def overview(data):
    sections = data["sections"]
    gaps = [ref for ref, entry in sorted(sections.items()) if not entry["points"]]
    count = sum(len(entry["points"]) for entry in sections.values())
    lines = ["", "## Original references", "", data["scope"], "",
             f"[Review {count} passages across {len(sections) - len(gaps)} sections](references.csv). "
             "Line numbers count from one in the original plain text. Section errata can concern a different "
             "passage. The CSV separates explicit corrections from overlapping lines.", "",
             f"Section context without an individual passage ({len(gaps)})", "",
             *[f"- {ref} · {sections[ref]['context']}" for ref in gaps], "",
             "| Workload | Catalog sections | Additional sections | Related Plugtests |", "|---|---|---|---|"]
    for name, case in sorted(data["cases"].items()):
        links = [", ".join(case[key]) for key in ("catalog", "supplemental", "related")]
        lines.append("| " + " | ".join([name, links[0] or "Suite policy", *links[1:]]) + " |")
    return lines
