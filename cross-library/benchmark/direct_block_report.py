"""Offline views of the verified direct-blocks/1 fixture record."""
import csv
from html import escape
import io
import json


FILTERS = {
    "case": "Plugtest", "client": "Client", "server": "Server",
    "profile": "Profile", "order": "Order", "status": "Fixture",
}
FIELDS = [*FILTERS, "harness", "method", "upload_payload_bytes", "retrieval_payload_bytes",
          "response_bytes", "block_size", "exchanges",
          "issues", "open_step", "optional", "capture", "receipt"]
REFERENCES = (
    ("RFC 7959, blockwise transfers", "https://www.rfc-editor.org/rfc/rfc7959.html#section-2"),
    ("RFC 7252, Location-Path", "https://www.rfc-editor.org/rfc/rfc7252.html#section-5.10.7"),
)
PROFILES = ("48 direct transfers cover six cases. The 16 supplemental transfers repeat BLOCK_02 and "
            "BLOCK_05 with 3,000-byte replies instead of 2,000 bytes, exercising a non-final retrieval. "
            "Forward and reverse describe execution order. Each profile uses the same four client and "
            "server pairings in both orders.")
SIZES = ("Block size is negotiated. Upload counts the original payload once. Retrieval counts additional "
         "request payload sent while getting response blocks. Neither count includes headers.")
LIMIT = ("The fixed atomic profile expects 2.31 Continue with M set. A stateless PUT using 2.04 "
         "is outside this replay. The creation fixture pins the second Location-Path segment to ps. "
         "The original description allows a server-chosen segment.")
STEP = ("See tests/plugtest/td-coap4/block.yml in the recorded suite revision. "
        "The optional creation GET is distinct from server indication of a complete resource.")


def render(data):
    rows = data["rows"]
    buf = io.StringIO(newline="")
    writer = csv.writer(buf)
    writer.writerow(FIELDS)
    md = ["# Direct blockwise transfers", "", data["scope"], "", PROFILES, "", SIZES, "", LIMIT, "", STEP, "",
          "[Filter transfers](index.html) / [Full record](record.json) / [Transfers](transfers.csv)", "",
          " / ".join(f"[{label}]({url})" for label, url in REFERENCES), "",
          f"Suite `{data['suite']}` and Coaptic `{data['library']}`", ""]
    md.extend(f"- {name} - {rule}" for name, rule in sorted(data["criteria"].items()))
    md.extend(["", "| Case | Client | Server | Profile | Order | Exchanges | Block size | Upload bytes | Retrieval bytes | Fixture | Differences | Unverified | Optional |",
               "|---|---|---|---|---|---:|---:|---:|---:|---|---|---|---|"])
    for row in rows:
        values = dict(row, issues=", ".join(row["issues"]))
        writer.writerow([values[k] for k in FIELDS])
        cells = [row["case"][-8:], row["client"], row["server"], row["profile"], row["order"],
                 str(row["exchanges"]), str(row["block_size"]), str(row["upload_payload_bytes"]),
                 str(row["retrieval_payload_bytes"]), row["status"], values["issues"], row["open_step"], row["optional"]]
        md.append("| " + " | ".join(cells) + " |")
    return {"record.json": (json.dumps(data, sort_keys=True, indent=2) + "\n").encode(),
            "summary.md": ("\n".join(md) + "\n").encode(), "transfers.csv": buf.getvalue().encode(),
            "index.html": page(data).encode()}


def page(data):
    rows = data["rows"]
    parts = ["""<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Direct blockwise transfers</title>
<style>
body{font:1rem/1.5 system-ui;color:#142d35;background:#f7faf9;margin:auto;max-width:86rem;padding:1rem}
p{max-width:80ch} h1{line-height:1.2} nav,form:not([hidden]){display:flex;gap:1rem;flex-wrap:wrap;align-items:end}
a,summary{color:#075374} summary{cursor:pointer;text-decoration:underline}
select,button{display:block;font:inherit;background:white;color:inherit;border:1px solid #567671;padding:.35rem}
:focus-visible{outline:3px solid #963905;outline-offset:2px}
section{overflow:auto}table{width:100%;border-collapse:collapse;background:white}
th,td{padding:.6rem;text-align:left;border-bottom:1px solid #bcd2cc;vertical-align:top}
caption{text-align:left;font-weight:bold;padding:.75rem 0}thead{background:#173f44;color:white}
td:last-child{min-width:17rem;max-width:35rem}tr[data-status=FAIL] strong{color:#94270e}
tbody tr:nth-child(even){background:#edf5f3}details{overflow-wrap:anywhere}pre{white-space:pre-wrap}
output{display:block;margin-top:1rem}code{overflow-wrap:anywhere}
</style><main><h1>Direct blockwise transfers</h1>""", f"<p>{escape(data['scope'])}</p>",
             '<nav><a href="summary.md">Summary</a><a href="transfers.csv">CSV</a>'
             '<a href="record.json">Full record</a>']
    parts.extend(f'<a href="{url}">{label}</a>' for label, url in REFERENCES)
    parts.extend(["</nav>", f"<p>{PROFILES}</p><p>{SIZES}</p><p>{LIMIT}</p><p>{STEP}</p>",
                  "<details><summary>Source, binary and input identities</summary>"])
    for key in ("suite", "tree", "library", "interop", "plan", "build", "finish"):
        parts.append(f"<p>{key} <code>{escape(data[key])}</code></p>")
    parts.append('</details><noscript>All rows are visible. Filters require JavaScript.</noscript><form hidden>')
    for key, label in FILTERS.items():
        parts.append(f'<label>{label}<select name="{key}"><option value="">All</option>')
        for value in sorted({row[key] for row in rows}):
            parts.append(f"<option>{escape(value)}</option>")
        parts.append("</select></label>")
    parts.append(f"""<button type="reset">Clear filters</button></form>
<output aria-live="polite">{len(rows)} transfers</output>
<section tabindex="0" aria-label="Transfers by direction, scroll horizontally for details">
<table><caption>Each row is one scheduled transfer. Expand its evidence for exact observations.</caption>
<thead><tr><th scope="col">Case</th><th scope="col">Client to server</th>
<th scope="col">Profile and order</th><th scope="col">Negotiated block size</th>
<th scope="col">Fixture</th><th scope="col">Evidence and limitations</th></tr></thead><tbody>""")
    for row in rows:
        attrs = " ".join(f'data-{k}="{escape(row[k])}"' for k in FILTERS)
        parts.append(f'<tr {attrs}><th scope="row">{escape(row["case"][-8:])}</th>'
                     f'<td>{escape(row["client"])} to {escape(row["server"])}</td>'
                     f'<td>{escape(row["profile"])}<br>{escape(row["order"])}</td>'
                     f'<td>{row["block_size"]}</td><td><strong>{escape(row["status"])}</strong></td><td>')
        if row["upload_payload_bytes"]:
            parts.append(f'<p>Upload {row["upload_payload_bytes"]} bytes. '
                         f'Retrieval {row["retrieval_payload_bytes"]} bytes.</p>')
        for issue in row["issues"]:
            parts.append(f"<p>{escape(data['criteria'][issue])}</p>")
        if row["open_step"]:
            parts.append(f'<p>{escape(row["open_step"])}</p>')
        if row["optional"]:
            parts.append(f'<p>{escape(row["optional"])}</p>')
        label = ", ".join([row["case"], row["client"] + " to " + row["server"], row["profile"], row["order"]])
        parts.append(f'<details><summary aria-label="{row["method"]}, {row["exchanges"]} exchanges, {escape(label)}">'
                     f'{row["method"]}, {row["exchanges"]} exchanges</summary>'
                     f'<pre>{escape(json.dumps(row, indent=2, sort_keys=True))}</pre></details></td></tr>')
    parts.append("""</tbody></table></section></main>
<script>
const form = document.querySelector('form'), filters = [...form.querySelectorAll('select')];
const rows = [...document.querySelectorAll('tbody tr')];
function update() {
  let count = 0;
  for (const row of rows) {
    row.hidden = !filters.every(f => !f.value || f.value === row.dataset[f.name]);
    if (!row.hidden) count++;
  }
  document.querySelector('output').textContent = count + ' of ' + rows.length + ' transfers shown';
}
form.addEventListener('change', update);
form.addEventListener('reset', () => queueMicrotask(update));
form.hidden = false;
update();
</script></html>
""")
    return "\n".join(parts)
