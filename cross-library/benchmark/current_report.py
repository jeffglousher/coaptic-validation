"""Build or replay a private view of the verified CoAP campaigns and historical ledger."""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
from html import escape
import json
from pathlib import Path
from types import SimpleNamespace

import current_cli_observe as cli
import current_features as features
import current_plug as plug
import current_token_service as tokens
from existing import HERE, PAIRS, need

BASE = HERE/"evidence/windows-20261211/extended"
PIN = "aff8b05ebf8d40473bb74c7c7586d038813475fa0b1ff7e315e3b80c53d15cc1"


def historical():
    data = (BASE/"progress.json").read_bytes().replace(b"\r\n", b"\n")
    need(sha256(data).hexdigest() == PIN, "different historical ledger")
    source = json.loads(data)
    return dict(digest=PIN, **{k: source[k] for k in ("versions", "rows", "servers", "open")})


def load(folder, plug_dir, core):
    record, rows = plug.review(plug_dir)
    need((plug_dir/"matrix.md").read_bytes() == plug.render(record, rows).encode(), "changed Plugtest matrix")
    features.verify(folder/"features")
    host = json.loads((folder/"features/record.json").read_bytes())
    revision = host["plan"]["core"]
    token = json.loads((folder/"tokens.json").read_bytes())
    tokens.verify(token, folder/"tokens.jsonl")
    observe = json.loads((folder/"cli.json").read_bytes())
    args = SimpleNamespace(source=folder/"peer", core=core, build_log=folder/"peer.jsonl",
                           libcoap=HERE.parent/"target/interop-stock/Release/peer-libcoap.exe")
    _, proof = cli.identity(args)
    cli.verify(observe, proof)
    need(proof["prepared"]["core"]["commit"] == token["identity"]["core"] == revision,
         "mixed core builds in host tests")
    need(proof["prepared"]["suite"]["commit"] == token["identity"]["suite"] == host["plan"]["suite"],
         "mixed validation builds in host tests")
    files = {"Plugtest": plug_dir/"record.json", "Features": folder/"features/record.json",
             "Cancellation": folder/"cli.json", "Token capacity": folder/"tokens.json"}
    links = {k: dict(url=v.resolve().as_uri(), sha256=plug.digest(v)) for k, v in files.items()}
    return dict(schema="private-coap-view/1", readiness="PARTIAL", qualification="NOT TESTED",
                historical=historical(), links=links, archive=(BASE/"index.html").as_uri(),
                plug=dict(plan=record["plan"], rows=rows, repeats=record["observe"],
                          jobs={k: dict(passed=len(v["passed"]), failed=v["failed"])
                                for k, v in record["jobs"].items()}),
                host=dict(plan=host["plan"], results={k: {p: v["results"][p] for p in ("passed", "failed")}
                                                     for k, v in host["jobs"].items()}),
                observe=[dict(arm=x["arm"], **x["result"]) for x in observe["rows"]],
                tokens=token["verdicts"])


def txt(value):
    return escape(str(value))


def verdict(status, detail=""):
    body = f'<strong data-grade="{txt(status)}">{txt(status)}</strong>'
    return f"<details><summary>{body}</summary>{txt(detail)}</details>" if detail else body


def table(headers, rows):
    return ('<div class="scroll"><table><thead><tr>'+"".join(f"<th>{txt(h)}</th>" for h in headers)
            +"</tr></thead><tbody>"+"".join("<tr>"+"".join(f"<td>{v}</td>" for v in row)+"</tr>"
                                            for row in rows)+"</tbody></table></div>")


def history_table(data):
    grid = defaultdict(lambda: defaultdict(list))
    for row in data["rows"]:
        key = row["scheduled"], row["case"], row["role"]
        target = " → "+row["server"] if row["server"] else ""
        rfc = row["rfc"] or "Fixture control"
        if isinstance(rfc, list):
            rfc = ", ".join(rfc)
        info = row["requirement"]+" · "+rfc+" · "+str(row["obligation"])
        for trial in row["trials"]:
            info += "\n"+" · ".join(str(trial[k]) for k in ("profile", "status", "reason", "evidence"))
        grid[key][row["actor"]].append(txt(target)+" "+verdict(row["status"], info))
    headers = ["Requirement", *[f"{k} {v}" for k, v in data["versions"].items()]]
    return table(headers, [[txt(k[1])+"<br>"+txt(k[2])+("" if k[0] else " · additional"),
                            *["<hr>".join(by.get(a, ["—"])) for a in data["versions"]]]
                           for k, by in grid.items()])


def performance(data):
    header = data["servers"]
    groups = defaultdict(dict)
    for row in header["rows"]:
        need(row["actor"] not in groups[row["profile"]], "duplicate benchmark")
        groups[row["profile"]][row["actor"]] = row
    need(len(groups) == 8 and all(v.keys() == data["versions"].keys() for v in groups.values()),
         "missing historical benchmark")
    out = []
    for profile, actors in groups.items():
        row = next(iter(actors.values()))
        for metric in ("n", "misses", "hz", "scheduled", "p99", "jitter", "server_cpu",
                       "zeros", "driver_cpu", "rss", "private"):
            line = [txt(row["name"])+" · "+txt(profile)+"<br>"+txt(header["metrics"][metric])]
            for actor in data["versions"]:
                values = actors[actor]["values"][metric]
                cell = txt(values[0])
                if len(values) == 3:
                    cell += f"<small>{txt(values[1])} – {txt(values[2])}</small>"
                line.append(cell)
            out.append(line)
    return table(["Workload · metric", *data["versions"]], out)


STYLE = """
body{font:15px/1.5 system-ui;color:#172c35;background:#f4f7f8;margin:0 auto;max-width:1500px;padding:24px}
a,h2{color:#005969}h1{font-size:32px;line-height:1.1}h2{margin:28px 0 5px}
nav{position:sticky;top:0;background:#172c35;color:white;padding:12px;z-index:4}
nav a{color:#bdedf2;margin-right:18px}input,select{padding:7px;max-width:90%;border:1px solid #888}
table{border-collapse:separate;border-spacing:0;width:100%;background:white;font-size:14px}
.scroll{max-height:64vh;overflow:auto;border:1px solid #cbd6d8}th,td{padding:9px 12px;border-bottom:1px solid #dde6e8;text-align:left;vertical-align:top;min-width:106px}
th{position:sticky;top:0;background:#e2eef0;z-index:2}td:first-child,th:first-child{position:sticky;left:0;background:#e9f2f3;max-width:30vw;font-weight:600}
th:first-child{z-index:3}strong{font-size:13px}small{display:block;color:#536570}
[data-grade="FAIL"]{color:#ad251e}[data-grade="PASS"]{color:#00694d}[data-grade="PARTIAL"]{color:#945000}
summary{cursor:pointer}details[open]{white-space:pre-line;min-width:230px;overflow-wrap:anywhere}
hr{border:0;border-top:1px solid #edf1f2}code{overflow-wrap:anywhere}section{scroll-margin-top:82px}
@media(max-width:650px){body{padding:8px}nav{position:static}td,th{padding:6px}td:first-child{overflow-wrap:anywhere}}
"""
FILTER = """
function filter(){
  const text=document.querySelector('input').value.toUpperCase(), grade=document.querySelector('select').value;
  for(const r of document.querySelectorAll('tbody tr')){
    let states=Array.from(r.querySelectorAll('[data-grade]'),n=>n.dataset.grade);
    r.hidden=!r.textContent.toUpperCase().includes(text)||(grade!==''&&states.length>0&&!states.includes(grade));
  }
}
document.querySelector('input').oninput=filter;document.querySelector('select').onchange=filter;
"""


def render(doc):
    h = doc["historical"]
    p = doc["plug"]
    host = doc["host"]
    links = " · ".join(f'<a href="{txt(item["url"])}">{txt(label)}</a>' for label, item in doc["links"].items())
    parts = ['<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">',
             '<title>CoAP validation · Private comparison</title><style>'+STYLE+'</style><body>',
             '<h1>CoAP validation</h1>',
             f'<p>Suite <b>{doc["readiness"]}</b> · Coaptic qualification <b>{doc["qualification"]}</b> · Private evidence</p>',
             '<nav><a href="#plug">Plugtest</a><a href="#host">Host</a><a href="#five">Five stacks</a>'
             '<a href="#timing">Benchmarks</a><input aria-label="Search rows" placeholder="Case or result"> '
             '<select aria-label="Filter verdict rows"><option value="">All grades</option>'+
             "".join("<option>"+s+"</option>" for s in ("FAIL","PARTIAL","NOT TESTED","NOT IMPLEMENTED",
                                                        "BLOCKED","NOT APPLICABLE","PASS"))+"</select></nav>",
             f'<p><a href="matrix.json">Combined record</a> · {links} · <a href="{txt(doc["archive"])}">Full historical evidence</a></p>',
             '<section id="plug"><h2>CoAP#4 · Windows loopback</h2>',
             f'<p>Core {p["plan"]["core"][:12]} · validation {p["plan"]["suite"][:12]} · coap-rs 0.28.1. '
             'Engine assertions run in memory. Self-pairs are controls. DTLS uses the shared adapter.</p>']
    counts = Counter(s for r in p["rows"] if r["group"] != "6LoWPAN" for s,_ in r["cells"][1:])
    parts += ["<p>"+" · ".join(f"{v} {k}" for k,v in sorted(counts.items()))+
              " across 177 App directions. The 29 link-layer scenarios remain separate. Expand grades for details.</p>",
              table(["Case","Engine", *PAIRS],
                    [[txt(r["id"])+"<small>"+txt(r["objective"])+"</small>",
                      *[verdict(s, why) for s,why in r["cells"]]] for r in p["rows"]]),
              '<p>'+txt(p["repeats"]["limits"])+'</p>',
              table(["Observe", "Run", "Exchange", "Wire", "Deliveries"],
                    [[txt(r["case"]), txt(r["arm"]), verdict(r["status"], r.get("limitation") or r["reason"]),
                      txt(r["wire"]), txt(r.get("deliveries","—"))] for r in p["repeats"]["rows"]]),
              '</section><section id="host"><h2>Coaptic host checks</h2>',
              f'<p>Core {host["plan"]["core"][:12]} · validation {host["plan"]["suite"][:12]}. '
              'Feature runs overlap. Each list was checked against its executable. No filters or ignored tests.</p>',
              table(["Profile","Passed","Failed","Result"],
                    [[txt(k),v["passed"],v["failed"],verdict("FAIL" if v["failed"] else "PASS")]
                     for k,v in host["results"].items()]),
              '<h3>Observe cancellation and token capacity</h3>',
              table(["Client → server","Fixture","Result"],
                    [["Coaptic → "+txt(x["arm"]), "Cancel, wait, register again", verdict(x["status"],x.get("reason",""))]
                     for x in doc["observe"]]+
                    [["Wire fixture → "+txt(k), "Declared capacity · discovery "+txt(x.get("discovery","BLOCKED")),
                      verdict(x["status"],x.get("reason",""))] for k,x in doc["tokens"].items()]),
              '</section><section id="five"><h2>Five stacks · historical schedule</h2>',
              '<p>370 original obligations and 113 additional profiles across multiple revisions. '
              'Pair cells name the destination. A dash means no scheduled comparison here. '
              'Expand a grade for requirements and evidence pointers. Current results do not replace earlier losses.</p>',
              history_table(h),'</section><section id="timing"><h2>Five-server measurements · historical</h2>',
              f'<p>Core {h["servers"]["core"][:12]} · validation {h["servers"]["suite"][:12]}. '
              'Unprotected UDP loopback. Five rotations. Median and range for distributions. Work and misses are totals. '
              'One-second loads include adapter cost. CPU below timer resolution can read zero. '
              'Service guarantees differ, so these measurements do not establish a ranking.</p>',
              performance(h),'</section><script>'+FILTER+'</script></body></html>']
    return "\n".join(parts)+"\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("create", "verify"))
    for key in ("folder", "plug", "core"):
        parser.add_argument("--"+key, type=Path, required=True)
    args = parser.parse_args()
    doc = load(args.folder, args.plug, args.core)
    output = args.folder/"comparison"
    if args.action == "create":
        output.mkdir()
        plug.save(output/"matrix.json", doc)
        (output/"index.html").write_text(render(doc), encoding="utf8", newline="\n")
    saved = json.loads((output/"matrix.json").read_bytes())
    need(json.loads(json.dumps(doc)) == saved and render(saved).encode() == (output/"index.html").read_bytes(),
         "combined record or view drift")
    print("Verified", output/"index.html")
