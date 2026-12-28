"""Bind CoAP catalog references and reviewed locations to original RFC text."""
import argparse
from collections import Counter
import csv
from hashlib import sha256
import io
import json
from pathlib import Path
import re

import audit_errata as errata
from audit_errata import require
from plugtest_census import schedule


HERE = Path(__file__).resolve().parent
MAP_PIN = "4ff70b67b5ffe945112bf59f3ca928b407a9b3f99f3f8a68790382bb400c69f5"
CITATIONS = "cfd2cec83c47c0b809257c3f0bf1a278483eac6d2f32d35c198bcd8d76457639"
DIRECTIONS = "d7cd5b3a28f7413bd77c9c6255e622e19d3d036a8c97a0eb1f1a6dc531fe9133"
DESCRIPTIONS = "6ae985cd140f2a9f7bb23ace2a4696c34e6bcb5903423ead3d7d2a15f107abc1"
DEFINITIONS = "c49fe9198b1eb34c8afda28599555748700841bfa00a34b1fa76607ee918d32e"
TITLE = re.compile(r"^(?:Appendix )?((?:[A-Z]|\d+)(?:\.\d+)*)(?:\.|:)\s+\S")
WORD = re.compile(r"\b(?:MUST|SHALL|SHOULD|REQUIRED|RECOMMENDED|MAY|OPTIONAL)\b")
SCOPE = ("These are reference locations, not independent requirements or endpoint results. "
         "A word can occur in a quotation, example or vocabulary list. A matching line or section "
         "does not imply that an erratum applies to every case in it.")


def fingerprint(value):
    return sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def catalog():
    raw = (HERE / "rfc_source_map.json").read_bytes().replace(b"\r\n", b"\n")
    require(sha256(raw).hexdigest() == MAP_PIN, "different standards map")
    index = json.loads(raw)
    require(sorted(index["originals"]) == errata.documents(), "different RFC roster")
    # Use the actual description names and the independent scheduled census.
    folder = HERE.parents[1] / "tests/plugtest/td-coap4"
    files = {p.name: p.read_text(encoding="utf8") for p in sorted(folder.glob("*.yml"))}
    require(fingerprint(files) == DESCRIPTIONS, "different Plugtest text")
    ids = [name for text in files.values()
           for name in re.findall(r"^((?:TD_6LoWPAN|TD_COAP)_[A-Z0-9_]+):", text, re.M)]
    require(len(ids) == len(set(ids)) == 88 and set(ids) == index["plug"].keys(), "changed Plugtest descriptions")
    directed = [row for rows in schedule().values() for row in rows]
    require(len(directed) == len(set(directed)) == 177
            and fingerprint(sorted(directed)) == DIRECTIONS
            and {row[0] for row in directed} == {k for k in ids if k.startswith("TD_COAP_")},
            "changed CoAP schedule")
    cases = json.loads((HERE / "cases.json").read_bytes())["cases"]
    require(len(cases) == 30 and {c["id"] for c in cases} == index["cases"].keys(), "changed case roster")
    # A citation dropped from the catalog must not survive as an apparent supplement.
    require(fingerprint({c["id"]: [c["rfc"], c.get("also", [])] for c in cases}) == CITATIONS,
            "changed catalog citations")
    require(fingerprint(cases) == DEFINITIONS, "changed case definitions")
    for case in cases:
        item = index["cases"][case["id"]]
        cited = [s.replace("#section-", "/").replace("#appendix-", "/")
                 for s in [case["rfc"], *case.get("also", [])] if s]
        require(item["role"] == case["role"] and cited == item["refs"][:len(cited)]
                and bool(item["refs"]) == (case["id"] not in ("R-CAPACITY", "R-SOAK"))
                and set(item["related"]) <= index["plug"].keys(), "changed case source or role")
        item["catalog"] = cited
        item["supplemental"] = item["refs"][len(cited):]
    return index, directed


def phrase(lines, line, match):
    """Preserve NOT on either side of a single soft line break."""
    term = match[0]
    if term == "RECOMMENDED":
        before = lines[line][:match.start()]
        if not before.strip() and line:
            before = lines[line - 1] + " "
        if re.search(r"\bNOT\s+$", before):
            return "NOT RECOMMENDED"
    if term in ("MUST", "SHALL", "SHOULD"):
        after = lines[line][match.end():]
        if not after.strip() and line + 1 < len(lines):
            after = " " + lines[line + 1]
        if re.match(r"\s+NOT\b", after):
            return term + " NOT"
    return term


def scan(number, lines):
    headings = {}
    positions = []
    current = number + "/"
    for i, line in enumerate(lines):
        title = TITLE.match(line)
        if line == "Acknowledgements" or (title and "|" not in line):
            current = number + "/" + (title[1] if title else line)
            headings.setdefault(current, []).append(i + 1)
        for count, match in enumerate(WORD.finditer(line), 1):
            key = f"{number}-{i+1}-{count}"
            positions.append((key, current, match.start() + 1, phrase(lines, i, match)))
    return headings, positions


def bounds(ref, headings, length):
    doc, section = ref.split("/")
    starts = headings.get(ref, []) if section else [1]
    require(len(starts) == 1, "absent or ambiguous heading " + ref)
    first = starts[0]
    end = min((n for name, hits in headings.items() if name.startswith(doc + "/")
               for n in hits if n > first), default=length + 1)
    return first, end - 1


def places(index, folder):
    texts, headings, markers = {}, {}, []
    for doc, pin in index["originals"].items():
        path = folder / (doc.lower() + ".txt")
        require(path.is_file() and not path.is_symlink() and path.stat().st_size <= 2**21, "missing original " + doc)
        raw = path.read_bytes()
        require(sha256(raw).hexdigest() == pin, "changed original " + doc)
        number = doc[3:]
        texts[number] = raw.decode("utf-8-sig").split("\n")
        titles, words = scan(number, texts[number])
        headings.update(titles)
        markers.extend(words)
    require(len(markers) == 2831 and fingerprint(sorted(markers)) == index["markers_sha256"],
            "different keyword locations or negation")
    positions = {}
    for key, section, column, term in markers:
        line = int(key.split("-")[1])
        positions[key] = dict(section=section, first=line, last=line, column=column, term=term)
    for section, spans in index["passages"].items():
        for first, last in spans:
            key = f"{section}/{first}-{last}"
            require(key not in positions, "duplicate passage")
            positions[key] = dict(section=section, first=first, last=last, column=None, term="")
    require(len(positions) == 3328, "incomplete review locations")
    return texts, headings, positions


def references(index, texts, headings, positions):
    groups = {"cases": {k: v["refs"] for k, v in index["cases"].items()},
              "plug": index["plug"], "profiles": index["profiles"]}
    refs = {ref for group in groups.values() for values in group.values() for ref in values}
    reviewed = refs | set(index["extra"])
    sections = {}
    for ref in sorted(reviewed | {item["section"] for item in positions.values()}):
        number = ref.split("/")[0]
        first, last = bounds(ref, headings, len(texts[number]))
        broader = sorted(k for k in reviewed if ref.startswith(k + "."))
        placement = ("Exact section" if ref in refs else "Additional reference" if ref in reviewed
                     else "Broader section only" if broader else "Outside section list")
        links = {k: sorted(name for name, values in group.items() if ref in values) for k, group in groups.items()}
        sections[ref] = dict(first=first, last=last, placement=placement, broader=broader, **links)
    require(len(sections) == 869 and fingerprint({k: [v["first"], v["placement"]] for k, v in sections.items()})
            == index["sections_sha256"], "different section placement")
    for pos in positions.values():
        group = sections[pos["section"]]
        require(group["first"] <= pos["first"] <= pos["last"] <= group["last"], "passage crosses heading")
    return sections


def locate(key, original, lines, first, last):
    """Locate a verified original uniquely. Do not relax differences other than reviewed gaps."""
    pieces, numbers = [], []
    for line in range(first, last + 1):
        part = "".join(lines[line - 1].split())
        pieces.append(part)
        numbers.extend([line] * len(part))
    source = "".join(pieces)
    target = "".join(original.split())
    if key == "8589":
        require(target.startswith("...") and len(target) == 140, "different ellipsis")
        target = target[3:]
    # One report skips registry prose, another spans a page break.
    gaps = {"4954": (382, "40ba04dc03df4ab4300fc8df544691b567eb91292b239774652d88a1f7a0ebf4"),
            "8433": (102, "3596858aa8932bc94d7291092000fd306c035ad61d28ea54067b9ea34ccf1fe6")}
    cut, gap = gaps.get(key, (None, None))
    hits = []
    for part in [target[:cut], target[cut:]] if cut else [target]:
        start = source.find(part)
        require(part and start >= 0 and source.find(part, start + 1) < 0, "absent or ambiguous original " + key)
        if hits:
            require(end < start and sha256(source[end:start].encode()).hexdigest() == gap, "changed omitted span")
        end = start + len(part)
        hits.append([numbers[start], numbers[end - 1]])
    return hits


def corrections(doc, feed, texts, headings, positions, links):
    errata.compare(doc, feed)
    originals = {row["errata_id"]: row["orig_text"] for row in json.loads(feed)}
    findings = {}
    for row in doc["items"]:
        if row["errata_status_code"] != "Verified":
            continue
        key = row["errata_id"]
        number = row["doc-id"][3:]
        section = number + "/" + row["section"].removeprefix("Appendix ").rstrip(".")
        lines = texts[number]
        start, stop = bounds(section, headings, len(lines))
        hits = locate(key, originals[key], lines, start, stop)
        candidates = sorted(k for k, v in positions.items() if v["section"] == section and
                            any(v["first"] <= last and v["last"] >= first for first, last in hits))
        explicit = sorted(k for k, value in links.items() if value == key)
        # Erratum 3761 clarifies the description following the optional choice.
        # Keep a reviewed link distinct from a coincidence of line numbers.
        adjacent = {"6655-187-1"} if key == "3761" else set()
        require(set(explicit) - set(candidates) == adjacent and
                all(positions[k]["section"] == section and positions[k]["term"] for k in explicit),
                "different reviewed correction scope")
        findings[key] = dict(section=section, spans=hits, overlapping=candidates, explicit=explicit,
                             adjacent=sorted(adjacent),
                             content_sha256=row["content_sha256"], review=row["review"])
    require(len(findings) == 20 and len(links) == 8 and set(links.values()) <= findings.keys(),
            "changed verified errata mapping")
    return findings


def review(folder, feed):
    index, directed = catalog()
    doc = errata.reviewed()
    texts, headings, positions = places(index, folder)
    sections = references(index, texts, headings, positions)
    verified = corrections(doc, feed, texts, headings, positions, index["corrections"])
    for key, point in positions.items():
        point["correction"] = index["corrections"].get(key)
        point["overlap"] = sorted(eid for eid, row in verified.items() if key in row["overlapping"])
    return dict(schema="rfc-source-review/1", scope=SCOPE, map_sha256=MAP_PIN, feed_sha256=sha256(feed).hexdigest(),
                cases_sha256=DEFINITIONS, descriptions_sha256=DESCRIPTIONS, directions_sha256=DIRECTIONS,
                review_sha256=errata.SEAL, originals=index["originals"], cases=index["cases"], plug=index["plug"],
                profiles=index["profiles"], schedule=[list(t) for t in directed], sections=sections,
                positions=positions, verified=verified, statuses=dict(Counter(r["errata_status_code"] for r in doc["items"])))


def source(ref):
    return "https://www.rfc-editor.org/rfc/rfc" + ref.split("/")[0] + ".txt"


def csv_table(rows):
    stream = io.StringIO(newline="")
    csv.writer(stream).writerows(rows)
    return stream.getvalue().encode()


def render(record):
    sections = record["sections"]
    topics = [["section", "source", "first", "last", "placement", "broader", "cases", "plugtests", "profiles"]]
    for ref, row in sorted(sections.items()):
        topics.append([ref, source(ref), row["first"], row["last"], row["placement"],
                       *[" | ".join(row[key]) for key in ("broader", "cases", "plug", "profiles")]])
    words = [["position", "section", "source", "first", "last", "column", "phrase", "explicit_correction",
              "overlapping_corrections", "placement"]]
    # Preserve source order after a round trip through canonical JSON.
    def location(pair):
        key, point = pair
        return int(point["section"].split("/")[0]), point["first"], point["column"] or 0, key

    for key, point in sorted(record["positions"].items(), key=location):
        ref = point["section"]
        words.append([key, ref, source(ref), point["first"], point["last"], point["column"], point["term"],
                      point["correction"], " ".join(point["overlap"]), sections[ref]["placement"]])
    lines = ["# Original RFC references", "", record["scope"], "",
             "[Source locations](positions.csv) · [Section links](sections.csv) · [Record](record.json)", "",
             "## Relationship to the section list", "",
             "A broader reference reaches a parent section only. Outside entries remain available for review. "
             "A missing link cannot establish non-applicability. Blank keyword cells identify contextual passages.",
             "", "| Placement | Sections |", "|---|---:|"]
    counts = Counter(row["placement"] for row in sections.values())
    lines.extend(f"| {key} | {n} |" for key, n in sorted(counts.items()))
    lines += ["", "## Common cases", "", "Related descriptions can have different fixtures, roles or requirements. "
              "The record keeps the CoAP schedule and the separate link-layer descriptions. It contains no trial grades.",
              "", "| Case | Role | Catalog sections | Additional sections | Related Plugtests |", "|---|---|---|---|---|"]
    for name, case in sorted(record["cases"].items()):
        refs = ", ".join(case["catalog"]) or "Suite policy"
        extra = ", ".join(case["supplemental"])
        lines.append(f"| {name} | {case['role']} | {refs} | {extra} | {', '.join(case['related'])} |")
    lines += ["", "## Verified corrections", "",
              "The original lines use one-based LF numbering. The review links the optional choice near "
              "erratum 3761 to its following clarification. The quoted lines remain separate.",
              "", "| Erratum | Section | Original lines | Explicit links | Review |", "|---|---|---|---|---|"]
    for key, row in sorted(record["verified"].items(), key=lambda pair: int(pair[0])):
        span = ", ".join(f"{a}–{b}" for a, b in row["spans"])
        lines.append(f"| [{key}](https://www.rfc-editor.org/errata/eid{key}) | "
                     f"[{row['section']}]({source(row['section'])}) | {span} | "
                     f"{', '.join(row['explicit'])} | {row['review']} |")
    lines += ["", f"Input index SHA-256 \x60{record['feed_sha256']}\x60", ""]
    return {"record.json": (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode(),
            "sections.csv": csv_table(topics), "positions.csv": csv_table(words),
            "summary.md": "\n".join(lines).encode()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("originals", type=Path)
    parser.add_argument("--index", type=Path, required=True, help="RFC Editor errata JSON")
    parser.add_argument("--out", type=Path)
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    if args.verify and args.out is None:
        parser.error("supply --out for verification")
    with args.index.open("rb") as stream:
        record = review(args.originals, stream.read(errata.MAX_BYTES + 1))
    if args.out is not None:
        files = render(record)
        if not args.verify:
            args.out.mkdir()
            for name, data in files.items():
                with (args.out / name).open("xb") as stream:
                    stream.write(data)
        require({p.name for p in args.out.iterdir()} == files.keys(), "different output inventory")
        for name, data in files.items():
            path = args.out / name
            require(not path.is_symlink() and path.is_file() and path.read_bytes() == data, "changed output " + name)
    print(len(record["sections"]), "sections,", len(record["positions"]), "locations,",
          len(record["verified"]), "verified corrections. No endpoint verdict.")


if __name__ == "__main__":
    main()
