"""Compare the RFC Editor index with the reviewed CoAP standards snapshot."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re
import urllib.request

HERE = Path(__file__).resolve().parent
URL = "https://www.rfc-editor.org/api/v1/errata.json"
SEAL = "aa06b8e83e8217dfaa3e81c1b9c927a2ffa47d9a52e1be6227b49e5a4f05398d"
MAX_BYTES = 16 * 1024**2
FIELDS = ("doc-id", "errata_id", "errata_status_code", "section", "errata_type_code", "update_date")
# Transport, link, legacy group, registries and test vectors beyond the capability table.
ADDITIONAL = {4861, 4944, 6282, 6347, 6655, 6775, 7250, 7251, 7390, 8505, 9147, 9423, 9529, 9876}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def documents():
    standards = json.loads((HERE / "capabilities.json").read_bytes())["standards"]
    ids = [row["id"].replace(" ", "") for row in standards]
    require(len(ids) == len(set(ids)) and all(re.fullmatch(r"RFC[1-9][0-9]*", i) for i in ids),
            "check capability standards")
    return sorted(set(ids) | {f"RFC{i}" for i in ADDITIONAL})


def reviewed():
    raw = (HERE / "rfc_errata.json").read_bytes().replace(b"\r\n", b"\n")
    require(sha256(raw).hexdigest() == SEAL, "changed review snapshot")
    doc = json.loads(raw)
    require(doc["feed"] == URL and doc["scope"] == documents(), "review changed standards scope")
    items = doc["items"]
    require(len({r["errata_id"] for r in items}) == len(items) == 71
            and all(r["doc-id"] in doc["scope"] for r in items), "incomplete review")
    check_notes(items)
    return doc


def check_notes(items):
    states = {"Verified", "Reported", "Held for Document Update", "Rejected"}
    for item in items:
        note = item.get("review")
        require(item["errata_status_code"] in states, "unknown errata status")
        require(isinstance(note, str) and note.strip() and note.isprintable() and "|" not in note,
                "missing or invalid review for " + item["errata_id"])


def publication(item):
    number = item["doc-id"][3:]
    section = item["section"].rstrip(".")
    url = f"https://www.rfc-editor.org/rfc/rfc{number}.html"
    # The RFC 4861 contents link to appendix anchors absent from the HTML.
    if number == "4861" and section in ("Appendix C", "In Appendix F, it says:"):
        page = 89 if section == "Appendix C" else 94
        return f"RFC 4861 p. {page}", f"{url}#page-{page}"
    if section == "Abstract":
        return f"RFC {number} abstract", url
    kind = "appendix" if section[0].isupper() else "section"
    return f"RFC {number} {section}", f"{url}#{kind}-{section}"


def markdown(doc):
    lines = ["# CoAP errata review", "",
             f"Snapshot {doc['checked']} across {len(doc['scope'])} RFCs. "
             "The RFC Editor supplies each status. The suite supplies the test notes.", "",
             "Apply verified corrections where relevant. Reported and held changes remain advisory. "
             "Rejected changes add no requirements. No entry establishes an endpoint result.", ""]
    rows = sorted(doc["items"], key=lambda r: (int(r["doc-id"][3:]), int(r["errata_id"])))
    lines += ["Original text | Erratum | RFC Editor status | Suite test note", "---|---|---|---"]
    for item in rows:
        label, source = publication(item)
        key = item["errata_id"]
        report = f"https://www.rfc-editor.org/errata/eid{key}"
        lines.append(f"[{label}]({source}) | [{key}]({report}) | {item['errata_status_code']} | {item['review']}")
    return "\n".join(lines)


def project(rows, scope):
    """Bind the content of each report without exporting names or free text."""
    require(isinstance(rows, list) and rows, "empty RFC Editor index")
    records = {}
    seen = set()
    for row in rows:
        require(isinstance(row, dict) and isinstance(row.get("doc-id"), str)
                and re.fullmatch(r"RFC[1-9][0-9]*", row["doc-id"]), "invalid document identifier")
        key = row.get("errata_id")
        require(isinstance(key, str) and re.fullmatch("[1-9][0-9]*", key) and key not in seen,
                "duplicate or invalid erratum identifier")
        seen.add(key)
        if row["doc-id"] not in scope:
            continue
        text = [row[k] for k in ("orig_text", "correct_text", "notes")]
        encoded = json.dumps(text, ensure_ascii=False, separators=(",", ":")).encode()
        records[key] = {k: row[k] for k in FIELDS}
        records[key]["content_sha256"] = sha256(encoded).hexdigest()
    return records


def compare(doc, data, *, exact=False):
    require(0 < len(data) <= MAX_BYTES, "check index size")
    if exact:
        require(sha256(data).hexdigest() == doc["sha256"] and len(data) == doc["bytes"],
                "different archived index")
    observed = project(json.loads(data), set(doc["scope"]))
    expected = {r["errata_id"]: {k: r[k] for k in (*FIELDS, "content_sha256")}
                for r in doc["items"]}
    changed = [k for k in observed.keys() | expected.keys() if observed.get(k) != expected.get(k)]
    require(not changed, "review changed errata " + ", ".join(sorted(changed, key=int)))


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    mode = cli.add_mutually_exclusive_group()
    mode.add_argument("--live", action="store_true", help="compare the current RFC Editor index")
    mode.add_argument("--index", type=Path, help="verify the exact archived full index")
    mode.add_argument("--markdown", action="store_true", help="print the offline review with source links")
    args = cli.parse_args()
    doc = reviewed()
    if args.markdown:
        print(markdown(doc))
        return
    label = "Offline snapshot " + doc["checked"]
    if args.live:
        with urllib.request.urlopen(URL, timeout=25) as response:
            require(response.status == 200 and response.geturl() == URL, "changed index endpoint")
            raw = response.read(MAX_BYTES + 1)
        compare(doc, raw)
        label = "Live scoped match " + sha256(raw).hexdigest()
    elif args.index:
        with args.index.open("rb") as stream:
            raw = stream.read(MAX_BYTES + 1)
        compare(doc, raw, exact=True)
        label = "Exact index match " + doc["sha256"]
    counts = Counter(r["errata_status_code"] for r in doc["items"])
    print(label, len(doc["scope"]), "RFCs", len(doc["items"]), "errata", dict(sorted(counts.items())))
    print("Source review only. No endpoint verdict.")


if __name__ == "__main__":
    main()
