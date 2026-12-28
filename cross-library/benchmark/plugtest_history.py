"""Compare pinned hosted Plugtest archives in the supplied column order."""
import argparse
import csv
from html import escape
import io
import json
from pathlib import Path
import zipfile
import zlib

import plugtest_census as census
from observe_block_replay import LIMIT, require


VERSIONS = {"2": dict(legacy_dtls=True), "4": dict(pre_update=True),
            "6": dict(pre_cancel=True), "8": dict(pre_reset=True), "10": dict(pre_loss=True), "12": dict(pre_refresh=True), "14": dict(pre_terminal=True), "16": {}}
FAMILY = {"CORE": "base", "BLOCK": "block", "OBS": "block", "LINK": "link", "DTLS": "dtls"}
SCOPE = ("Hosted harness receipts for the default Coaptic and coap-rs directions. "
         "These archives do not establish a peer build identity, packet-level compliance, "
         "performance or product qualification. Other implementations and the coap-rs "
         "self-pair are outside this schedule.")
NOTES = {
    "PASS": "The harness accepted this exchange.",
    "FAIL": "The harness reported a failure. Check the run log before assigning a cause.",
    "WRONG_TOKEN_LENGTH": "The request missed the token precondition. No server credit.",
    "EMPTY_CAPTURE": "The harness recorded no packet evidence.",
    "UNEXPECTED_SKIP": "The harness reported an unexpected skip. Check dispatch and fixture eligibility.",
    "SKIP": "The fixture is unavailable in this roster. No credit.",
    "MISSING": "No matching receipt. No credit.",
}


TOKEN_NOTE = "Historical CORE_10 and CORE_12 receipts alone cannot prove token length."
DIRTY_NOTE = ("A dirty flag describes the suite checkout. It does not identify which files changed. "
              "Check the job's preparation steps before reproducing it.")


def caveat(row):
    return TOKEN_NOTE if row["id"] in ("TD_COAP_CORE_10", "TD_COAP_CORE_12") else ""


def run_url(run):
    number, attempt = run["acquisition"].split(".")
    return f"https://github.com/jeffglousher/coaptic-validation/actions/runs/{number}/attempts/{attempt}"


def highlights(data):
    """List short histories directly, without reducing a run to one score."""
    changes = [r for r in data["rows"] if r["changed"]]
    eligibility = [r for r in changes if len({v["fixture"] for v in r["results"]}) > 1]
    verdicts = [r for r in changes if len({v["status"] for v in r["results"]
                                          if v["fixture"] == "Required"}) > 1]
    lines = [f"{len(eligibility)} positions changed fixture eligibility. "
             f"{len(verdicts)} had differing receipt statuses across required runs. These counts can overlap."]
    for row in changes[:8]:
        path = " → ".join(f"{x['status']} ({x['fixture'].lower()})" for x in row["results"])
        lines.append(f"{row['id'][8:]} · {row['client']} → {row['server']} · {path}")
    if len(changes) > 8:
        lines.append(f"{len(changes) - 8} more changed positions appear in the table.")
    return lines


def compare(inputs):
    """Use independently supplied pins. Never consume an unaudited inventory JSON."""
    require(2 <= len(inputs) <= 8, "supply two to eight archives")
    runs = []
    seen = set()
    versions = {}
    roster = census.schedule()
    rows = [dict(id=td, client=c, server=s, group=g, results=[])
            for g, slots in roster.items() for td, c, s in slots]
    for raw, pin, suite, library, identity, version in inputs:
        require(version in VERSIONS and identity is not None, "hosted receipts required")
        checked = census.audit(raw, pin, suite, library, acquisition=identity, **VERSIONS[version])
        require(checked["bound_groups"], "archive has no bound groups")
        require(identity not in seen, "repeated run and attempt")
        require(not runs or library == runs[0]["library"], "Coaptic source differs")
        require(versions.setdefault(suite, version) == version, "conflicting fixture versions")
        seen.add(identity)
        column = chr(ord("A") + len(runs))
        runs.append(dict(column=column, acquisition=identity, suite=suite, library=library,
                         version=version, dirty=checked["suite_dirty"], archive_sha256=pin,
                         groups=checked["groups"], counts=checked["counts"]))
        for row, actual in zip(rows, checked["rows"], strict=True):
            require(all(row[k] == actual[k] for k in ("id", "client", "server")), "position mismatch")
            gap = census.skip_allowed(row["id"], row["server"], generation=int(version) - 1)
            row["results"].append(dict(status=actual["status"], fixture="Unavailable" if gap else "Required"))
    for row in rows:
        # Compare the entire path. A failure between two passes is still a change.
        row["changed"] = any(r != row["results"][0] for r in row["results"][1:])
    return dict(schema="plugtest-history/1", scope=" ".join((SCOPE, TOKEN_NOTE, DIRTY_NOTE)), runs=runs, rows=rows,
                changed=sum(row["changed"] for row in rows))


def source(row, run):
    file = FAMILY[row["group"]]
    return ("https://github.com/jeffglousher/coaptic-validation/blob/"
            f"{run['suite']}/tests/plugtest/td-coap4/{file}.yml")


def export_csv(data):
    stream = io.StringIO()
    table = csv.writer(stream, lineterminator="\n")
    table.writerow(["id", "client", "server", "changed", "column", "run", "attempt",
                    "suite", "library", "suite_dirty", "receipt_version", "fixture", "status",
                    "archive_sha256", "group_sha256", "test_description", "workflow", "limitation"])
    for r in data["rows"]:
        for run, result in zip(data["runs"], r["results"], strict=True):
            table.writerow([r["id"], r["client"], r["server"], r["changed"], run["column"],
                            *run["acquisition"].split("."), run["suite"], run["library"], run["dirty"],
                            run["version"], result["fixture"], result["status"], run["archive_sha256"],
                            run["groups"][r["group"]], source(r, run), run_url(run), caveat(r)])
    return stream.getvalue()


def counts(run):
    return " · ".join(f"{n} {k}" for k, n in sorted(run["counts"].items()))


def markdown(data):
    lines = ["# Plugtest comparison", "", data["scope"], "",
             f"{data['changed']} of {len(data['rows'])} positions changed verdict or fixture eligibility.",
             "Columns follow input order. Every count includes the full schedule.", "", *highlights(data), ""]
    for run in data["runs"]:
        lines.extend([f"## {run['column']} · [run {run['acquisition']}]({run_url(run)})", "", counts(run), "",
                      f"Suite `{run['suite']}` · dirty `{run['dirty']}` · receipt {run['version']}",
                      f"Coaptic `{run['library']}`", f"Archive SHA-256 `{run['archive_sha256']}`", ""])
    lines += ["[Full records](record.json) · [All positions](positions.csv)", "",
              "| Case | Client → server | " + " | ".join(r["column"] for r in data["runs"]) + " |",
              "|---|---|" + "---|" * len(data["runs"])]
    for r in data["rows"]:
        cells = [v["status"] + (" (unavailable)" if v["fixture"] == "Unavailable" else "")
                 for v in r["results"]]
        lines.append(f"| {r['id']} | {r['client']} → {r['server']} | " + " | ".join(cells) + " |")
    return "\n".join(lines) + "\n"


def card(row, run, cell):
    status = cell["status"]
    tone = {"PASS": "pass", "MISSING": "gap", "SKIP": "gap"}.get(status, "error")
    group = run["groups"][row["group"]] or "No group file"
    identity = f"{row['id']} · {row['client']} → {row['server']} · {run['column']}"
    return f"""<td><span class="mobile" aria-hidden="true">{run['column']} · {run['suite'][:8]}</span><details><summary class="{tone}"><span class="sr">{identity} </span>{status}</summary>
    <p>{identity}</p><p>{NOTES[status]} {caveat(row)}</p><p>Fixture · {cell['fixture']}</p>
    <p>Run {run['acquisition']} · receipt {run['version']}</p>
    <p>Group SHA-256<br><code>{group}</code></p>
    <a href="{source(row, run)}">CoAP#4 file · search for {row['id']}</a>
    <a href="{run_url(run)}">Workflow attempt {run['acquisition']}</a>
    <a href="#source-{run['column']}">Source inputs {run['column']}</a></details></td>"""
def page(data):
    runs = data["runs"]
    rows = data["rows"]
    headings = "".join(f'<th scope="col">{r["column"]} · {r["suite"][:8]}</th>' for r in runs)
    sources = []
    for r in runs:
        sources.append(f"""<article id="source-{r['column']}">
        <h2>{r['column']} · suite {r['suite'][:8]} · <a href="{run_url(r)}">run {r['acquisition']}</a></h2>
        <p>{counts(r)}</p><details><summary>Source and evidence</summary>
        <p>Suite <code>{r['suite']}</code> · dirty {r['dirty']} · receipt {r['version']}</p>
        <p>Coaptic <code>{r['library']}</code></p>
        <p>Archive SHA-256 <code>{r['archive_sha256']}</code></p>
        <p>Missing group files or individual receipts are shown as MISSING.</p></details></article>""")
    body = []
    for row in rows:
        cells = "".join(card(row, run, v) for run, v in zip(runs, row["results"], strict=True))
        states = " ".join(v["status"] for v in row["results"])
        body.append(f"""<tr data-state="{states}" data-client="{row['client']}" data-server="{row['server']}"
        data-group="{row['group']}" data-change="{int(row['changed'])}">
        <th scope="row">{row['id'][8:]}{' · changed' if row['changed'] else ''}<br>{row['client']} → {row['server']}</th>{cells}</tr>""")
    filters = []
    for key, title, options in [("group", "Group", FAMILY), ("client", "Client", ("coaptic", "coap-rs")),
                                ("server", "Server", ("coaptic", "coap-rs")), ("state", "Verdict", NOTES),
                                ("change", "Change", {"1": "Changed", "0": "Unchanged"})]:
        choices = "".join(f'<option value="{item}">{options[item] if key == "change" else item}</option>'
                          for item in options)
        filters.append(f'<label>{title}<select id="{key}"><option value="">All</option>{choices}</select></label>')
    options = "".join(f'<option value="{i}">{r["column"]} · {r["suite"][:8]}</option>'
                      for i, r in enumerate(runs))
    filters.append(f'<label>Match verdict in<select id="revision"><option value="">Any column</option>{options}</select></label>')
    return f"""<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Plugtest comparison</title><style>{STYLE}</style>
<main><h1>Plugtest comparison</h1>
<p>{escape(data['scope'])}</p>
<p><strong>{data['changed']} of {len(rows)} positions changed verdict or fixture eligibility.</strong>
Columns follow input order. A newly observed failure may reflect new coverage.
</p>
{''.join('<p>' + escape(line) + '</p>' for line in highlights(data))}
<a href="#filters">Jump to filters</a>
<nav><a href="summary.md">Markdown</a> · <a href="positions.csv">CSV</a> · <a href="record.json">JSON</a></nav>
<h2>Full schedule · all directions</h2>{''.join(sources)}
<h2>Find a position</h2><p>Filters affect rows only. Match verdict in a single column or across the full history. Select a verdict for its fixture requirement,
test description and evidence. A skip or missing result earns no credit.</p>
<form id="filters">{''.join(filters)}<button type="button" id="changes">Show changes</button><button type="reset">Reset</button></form>
<output tabindex="-1" id="shown" aria-live="polite">{len(rows)} positions</output>
<div class="scroll" role="region" tabindex="0" aria-label="Scrollable comparisons">
<table><caption>Client → server · supplied run order</caption>
<thead><tr><th scope="col">Case and direction</th>{headings}</tr></thead>
<tbody>{''.join(body)}</tbody></table></div></main>
<script>{SCRIPT}</script></html>"""


STYLE = """
*{box-sizing:border-box}body{font:1rem/1.5 system-ui,sans-serif;background:#f5f7fb;color:#193049;
 margin:auto;max-width:86rem;padding:clamp(10px,3vw,2rem)}h1,h2{line-height:1.25}h2{font-size:1.12rem}
p{max-width:86ch}a{color:#124f87}article,form{background:white;border:1px solid #c8d5df;
 padding:12px;margin:10px 0;border-radius:8px}article h2,article p{margin:4px 0}
article,details,code,summary{overflow-wrap:anywhere}summary{cursor:pointer;color:#104e76;text-decoration:underline}
form{display:flex;flex-wrap:wrap;gap:10px;align-items:end}select,button{display:block;font:inherit;
 color:inherit;max-width:100%;padding:6px;background:white;border:1px solid #697f93;border-radius:5px}
button{cursor:pointer}label{min-width:0}output{font-weight:bold}
.scroll{overflow:auto;max-height:38rem;border:1px solid #bacbd6;margin-top:8px;background:white}
table{width:100%;border-spacing:0}caption{text-align:left;padding:8px}
th,td{border-bottom:1px solid #d3dee8;text-align:left;padding:8px;vertical-align:top}
thead th{background:#173750;color:white;position:sticky;top:0;z-index:2}
tbody th{background:#edf3f8;font-weight:550;position:sticky;left:0;z-index:1;min-width:10rem}
td{min-width:10rem;max-width:24rem}td details[open]{width:min(20rem,70vw)}td a{display:block}
td summary{padding:5px;font-size:.93rem;font-weight:600;border-radius:5px;scroll-margin-top:5rem}
.pass{color:#074c3a;background:#e1f5ea}.gap{color:#5b4619;background:#fff1ce}
.error{color:#88242a;background:#ffe4e0}:focus-visible{outline:3px solid #6c43a9;outline-offset:2px}
.sr{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%)}
.mobile{display:none}
[hidden]{display:none!important}
@media(max-width:650px){
 .scroll{max-height:none;overflow:visible;background:transparent;border:0}
 table,caption,tbody,tr,td,tbody th{display:block;width:100%;max-width:none}
 thead{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%)}
 tbody th{position:static}tr{border:1px solid #bdcbd8;margin:8px 0;background:white}
 td{display:grid;grid-template-columns:7rem minmax(0,1fr);align-items:baseline;gap:4px}
 td details[open]{width:100%;grid-column:1/-1}td:has(details[open]){grid-template-columns:1fr}
 .mobile{display:block;font-size:.85rem}td,th{padding:8px}
}
"""
SCRIPT = """
const rows = Array.from(document.querySelectorAll("tbody tr"));
const controls = Array.from(document.querySelectorAll("select"));
function update() {
  let visible = 0;
  for (const row of rows) {
    const col = document.getElementById("revision").value;
    row.hidden = controls.some(c => {
      if (!c.value || c.id === "revision") return false;
      if (c.id !== "state") return row.dataset[c.id] !== c.value;
      const values = row.dataset.state.split(" ");
      return col ? values[Number(col)] !== c.value : !values.includes(c.value);
    });
    if (!row.hidden) visible++;
  }
  document.getElementById("shown").textContent = visible + " of " + rows.length + " positions";
}
for (const c of controls) c.addEventListener("change", update);
document.getElementById("changes").addEventListener("click", () => {
  for (const c of controls) c.value = c.id === "change" ? "1" : "";
  update();
  document.getElementById("shown").focus();
});
document.querySelector("form").addEventListener("reset", () => {
  for (const c of controls) c.value = "";
  update();
});
update();
"""


def write(data, output):
    files = {"record.json": json.dumps(data, sort_keys=True, indent=2) + "\n",
             "positions.csv": export_csv(data), "summary.md": markdown(data), "index.html": page(data)}
    output.mkdir()
    for name, text in files.items():
        with (output / name).open("xb") as stream:
            stream.write(text.encode("utf-8"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", nargs=6, action="append", required=True,
                        metavar=("ZIP", "SHA256", "SUITE", "LIBRARY", "RUN.ATTEMPT", "VERSION"))
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    try:
        require(2 <= len(args.run) <= 8, "archive count")
        inputs = []
        for filename, *pins in args.run:
            with Path(filename).open("rb") as stream:
                inputs.append((stream.read(LIMIT + 1), *pins))
        data = compare(inputs)
        write(data, args.out)
    except (EOFError, KeyError, OSError, RuntimeError, ValueError, TypeError, zipfile.BadZipFile, zlib.error):
        parser.exit(2, "Check archive pins, run identities, hosted versions, and unused output directory.\n")
    print(f"{data['changed']} of {len(data['rows'])} positions changed.")
    return int(any(set(r["counts"]) - {"PASS", "SKIP"} for r in data["runs"]))


if __name__ == "__main__":
    raise SystemExit(main())
