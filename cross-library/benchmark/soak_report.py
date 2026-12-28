"""Export one independently pinned R-SERVER-1800 replay. No live endpoints."""
import argparse
import csv
from hashlib import sha256
from html import escape
import io
import json
import math
from pathlib import Path
import re

import soak_audit as audit
from replay import require
from server_soak import COUNT, PEERS, PERIOD, POLICY, slots

LIMITS = ("One shared Windows host, unprotected IPv4 loopback and one serial reference client. "
          "Durations include reference work. CPU counters can be coarse. Setup and client CPU "
          "are outside the samples. No ranking, qualification or inference about a later build.")
GROUPS = ("steady", "burst", "recovery download", "recovery control")
EXPECTED = (20, 4, 1, 1)


def percentile(values, percent):
    """Nearest rank over verified completions only."""
    return sorted(values)[math.ceil(len(values) * percent / 100) - 1] if values else None


def summarize(operations):
    result = {}
    for group, per_period in zip(GROUPS, EXPECTED, strict=True):
        selected = [op for op in operations if op["group"] == group]
        times = [op["ns"] for op in selected if op["outcome"] == "verified"]
        result[group] = dict(planned=per_period * COUNT, attempted=len(selected),
                             completed=len(times), p50_ns=percentile(times, 50),
                             p95_ns=percentile(times, 95), p99_ns=percentile(times, 99),
                             max_ns=max(times, default=None))
    return result


def period(index, row):
    operations = []
    end = None
    for slot, (op, spec) in enumerate(zip(row["reads"], slots(), strict=True)):
        second, phase, large = spec
        group = phase
        if phase == "recovery":
            group += " download" if large else " control"
        outcome = "abandoned" if phase == "abandon" else "verified"
        slip = op["start_ns"] - index * PERIOD - second * 10**9
        gap = op["start_ns"] - end if second == 28 else None
        operations.append(dict(slot=slot, group=group, ns=op["elapsed_ns"],
                               start_ns=op["start_ns"], slip_ns=slip, gap_ns=gap,
                               datagrams=len(op["datagrams"]),
                               outcome="error" if "error" in op else outcome))
        end = op["start_ns"] + op["elapsed_ns"]
    # Copy only the fields validated by grade(). Never export the workers or packets.
    return dict(number=index + 1, before=row["before"], after=row["after"], operations=operations)


def check_totals(ops, verdict):
    expected = dict(verified=sum(o["outcome"] == "verified" for o in ops),
                    abandoned=sum(o["outcome"] == "abandoned" for o in ops),
                    failures=sum(o["outcome"] == "error" for o in ops),
                    recovered=sum(o["group"].startswith("recovery") and o["outcome"] == "verified"
                                  for o in ops),
                    blocks=sum(o["group"] in ("burst", "recovery download")
                               and o["outcome"] == "verified" for o in ops),
                    late=sum(o["slip_ns"] > POLICY["slip_ns"] for o in ops),
                    slow=sum(o["ns"] > POLICY["service_ns"] for o in ops),
                    short_gaps=sum(o["gap_ns"] is not None and o["gap_ns"] < POLICY["gap_ns"]
                                   for o in ops))
    require(expected.items() <= verdict.items(), "summary and verified operations disagree")


def record(root, common, pin, runner):
    result = audit.replay(root, pin, common=common)
    plan = result["plan"]
    require(plan["source"] == runner, "wrong acquisition revision")
    for name, digest in plan["drivers"].items():
        data = Path(__file__).with_name(name).read_bytes().replace(b"\r\n", b"\n")
        require(digest in {sha256(raw).hexdigest() for raw in (data, data.replace(b"\n", b"\r\n"))},
                "different acquisition driver")
    # Bind the exported samples to exactly the archive the verifier graded.
    files = audit.archive(root)
    require(audit.seal(files) == pin, "capture changed during replay")
    peers = {}
    for key in PEERS:
        version = plan["versions"][key]
        require(re.fullmatch(r"(?:libcoap )?[0-9]+(?:\.[0-9]+){2}", version), "unexpected version")
        peers[key] = dict(version=version, image=plan["hashes"][key], periods=[])
    if result["periods"]:
        for key, worker in audit.worker_map(files, plan).items():
            if worker["pid"] != worker["launcher"]:
                peers[key]["child_image"] = worker["image"]
    for i in range(result["periods"]):
        epoch = audit.epoch(files[f"{i:02}.json.gz"])
        for key, peer in peers.items():
            peer["periods"].append(period(i, epoch[key]))
    for key, peer in peers.items():
        ops = [op for sample in peer["periods"] for op in sample["operations"]]
        verdict = result["rows"].get(key)
        require(bool(verdict) == (result["state"] == "COMPLETE"), "incomplete verdict set")
        if verdict:
            check_totals(ops, verdict)
        peer.update(verdict=verdict, latency=summarize(ops),
                    datagrams=sum(op["datagrams"] for op in ops))
    return dict(schema="server-soak/1", policy=POLICY, limits=LIMITS, capture=pin,
                common=plan["capture"], runner=runner, drivers=plan["drivers"],
                suite=plan["suite"]["commit"], coaptic=plan["core"]["candidate_commit"],
                adapter=plan["adapter"], state=result["state"], reason=result.get("reason"),
                duration_ns=result.get("duration_ns"), periods=result["periods"], peers=peers)


def csv_bytes(rows):
    stream = io.StringIO(newline="")
    csv.writer(stream, lineterminator="\n").writerows(rows)
    return stream.getvalue().encode()


def operations_csv(data):
    fields = ("slot", "group", "outcome", "start_ns", "ns", "slip_ns", "gap_ns", "datagrams")
    if "variation" in data:
        fields += ("position", "offset_ns", "change_ns")
    yield ("server", "period", *fields)
    for key, peer in data["peers"].items():
        for p in peer["periods"]:
            for op in p["operations"]:
                yield (key, p["number"], *(op[f] for f in fields))


def samples_csv(data):
    fields = ("private", "rss", "peak_wset", "cpu_seconds")
    yield ("server", "period", "phase", *fields)
    for key, peer in data["peers"].items():
        for p in peer["periods"]:
            for phase in ("before", "after"):
                yield (key, p["number"], phase, *(p[phase][f] for f in fields))


def ms(ns):
    return "—" if ns is None else f"{ns / 1e6:.6f}".rstrip("0").rstrip(".")


def summary_rows(peer):
    v = peer["verdict"]
    extra = "variation" in peer
    yield "Version", peer["version"]
    yield "Verdict", v["status"] if v else "No verdict"
    yield "Recorded datagrams", str(peer["datagrams"])
    if v:
        for field, label in (("verified", "Useful reads / 1,560"), ("blocks", "Downloads / 300"),
                             ("abandoned", "Abandoned / 60"), ("recovered", "Verified recovery reads / 120" if extra else "Recovery / 120"),
                             ("failures", "Errors"), ("slow", "Over 100 ms"), ("late", "Over 1 s late"),
                             ("short_gaps", "Under 6 s quiet")):
            yield label, str(v[field])
        yield "Diagnostics to review", "Yes" if v.get("diagnostic_review") else "No"
        yield "First steady p95 (ms)", ms(v["first_p95_ns"])
        yield "Last steady p95 (ms)", ms(v["last_p95_ns"])
        yield ("Last minus first steady p95 (ms)" if extra else "Steady p95 change (ms)"), ms(v["drift_ns"])
        yield "Download p95 (ms)", ms(v["block_p95_ns"])
        yield "First end private (B)", f"{v['private_at_first_end']:,}"
        yield "Peak private growth (B)", f"{v['peak_private_growth']:,}"
        yield "Peak working set (B)", f"{v['peak_rss']:,}"
        yield "Server CPU (s)", str(v["cpu_seconds"])
        cpu = v["cpu_seconds"] * 1000
        yield "CPU / useful read (ms)", f"{cpu / v['verified']:.6f}" if v["verified"] else "—"

    if "variation" in peer:
        a = peer["variation"]
        rate = a["reads_per_second"]
        yield "Verified reads/s over run", "—" if rate is None else f"{rate:.6f}"
        for label in ("steady", "burst"):
            item = a[label]
            yield label.title() + " adjacent pairs", str(item["pairs"])
            yield label.title() + " adjacent absolute change p95 (ms)", ms(item["change_p95_ns"])
        yield "Measured spans / 60", str(a["recoveries"])
        yield "Short gaps in sampled periods", str(a["short_gaps"])
        yield "Recovery span p95 (ms)", ms(a["recovery_p95_ns"])
        yield "Flat CPU windows", f"{a['flat_windows']} / {len(a['windows'])}" if a["windows"] else "—"
        value = a["smallest_increase_seconds"]
        yield "Smallest CPU increase (ms)", f"{value * 1000:.6g}" if value is not None else "—"
        for key, label in (("private_change", "Private"), ("rss_change", "RSS")):
            yield label + " end change (B)", "—" if a[key] is None else f"{a[key]:+,}"


def table(data):
    yield ["Server", *PEERS]
    for line in zip(*(summary_rows(data["peers"][k]) for k in PEERS), strict=True):
        yield [line[0][0], *(value for _, value in line)]


def heading(data):
    reason = data["reason"] or "See each server verdict"
    return f"{data['state']} · {data['periods']} of {COUNT} periods · {reason}"


def markdown(data):
    rows = list(table(data))
    lines = ["# Server endurance", "", heading(data), "", LIMITS, "", POLICY["expected"], "",
             " | ".join(rows[0]), " | ".join(["---"] + ["---:"] * len(PEERS))]
    lines.extend(" | ".join(row) for row in rows[1:])
    lines += ["", "Recovery reads and downloads are included in useful reads. Abandonments "
              "are intentional. CPU includes all server work between samples. A zero delta may "
              "be below the counter resolution. The peak working set can include startup.", "",
              "[Details](index.html) · [Record](record.json) · [Operations](operations.csv) · "
              "[Process samples](samples.csv)", "", f"Capture `{data['capture']}`", ""]
    for key, peer in data["peers"].items():
        if "child_image" in peer:
            lines.extend([f"{key} launcher `{peer['image']}` · sampled UDP child `{peer['child_image']}`", ""])
    if "variation" in data:
        lines.extend(["## Variation within the schedule", "", *[s + "\n" for s in data["variation"]],
                      "[Dispatch positions](rotation.csv) · [CPU and recovery windows](windows.csv)", ""])
    return "\n".join(lines).encode()


STYLE = """
:root{color-scheme:light dark;--ink:#182c3c;--muted:#465969;--paper:#fff;
--panel:#f1f5f7;--edge:#ccd6dc;--accent:#00605c;--warn:#922d12}
@media(prefers-color-scheme:dark){:root{--ink:#eef5f7;--muted:#bbcdd6;--paper:#101a23;
--panel:#192a36;--edge:#425563;--accent:#75ddce;--warn:#ffb596}}
body{background:var(--paper);color:var(--ink);font:100%/1.5 system-ui,sans-serif;
max-width:73rem;margin:auto;padding:1.2rem}h1{margin:.4rem 0}h2{font-size:1.2rem}
p{max-width:84ch}a,summary,strong{color:var(--accent)}summary{cursor:pointer;font-weight:650}
[hidden]{display:none!important}nav,form{display:flex;flex-wrap:wrap;gap:1rem;margin:1rem 0}select{font:inherit;padding:.24rem}
:focus-visible{outline:3px solid var(--accent);outline-offset:3px}
.scroll{overflow:auto;margin:.6rem 0 1.3rem;max-width:100%}table{border-collapse:separate;border-spacing:0;
width:100%;text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap;font-size:.92rem}
th,td{padding:.38rem .64rem;border-bottom:1px solid var(--edge)}
thead th{background:var(--panel)}tr>:first-child{text-align:left;position:sticky;left:0;
background:var(--paper)}caption{text-align:left;white-space:normal;color:var(--muted);margin-bottom:.5rem}
[data-status=FAIL],[data-status=PARTIAL]{color:var(--warn);font-weight:bold}
details{border-top:1px solid var(--edge);padding:.85rem 0}code{overflow-wrap:anywhere}
svg{width:100%;max-width:50rem;color:var(--accent);display:block;background:var(--panel)}
small{color:var(--muted)}.plots{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(17rem,100%),1fr));gap:1rem}
@media(max-width:36rem){body{padding:.8rem}tr>:first-child{white-space:normal;min-width:7rem}}
"""

FILTER = """
const server = document.querySelector('#server'), verdict = document.querySelector('#verdict');
function show() {
  let visible = 0;
  document.querySelectorAll('details[data-key]').forEach(panel => {
    const key = panel.dataset.key;
    const on = (!server.value || server.value === key) &&
      (!verdict.value || verdict.value === panel.dataset.grade);
    document.querySelectorAll('[data-key="'+key+'"]').forEach(el => el.hidden = !on);
    if (on) visible++;
  });
  document.querySelector('#count').textContent = visible ? visible + ' of 5 servers' : 'No matching server';
}
server.onchange = verdict.onchange = show;
document.querySelector('form').hidden = false;
show();
"""


def html_table(caption, rows, peers=False):
    name = escape(caption)
    lines = [f'<div class="scroll" role="region" aria-label="{name}" tabindex="0">',
             f'<table><caption>{name}</caption><thead>']
    for i, row in enumerate(rows):
        lines.append("<tr>")
        for j, value in enumerate(row):
            tag = "th" if not i or not j else "td"
            scope = ' scope="col"' if not i else (' scope="row"' if not j else "")
            key = f' data-key="{PEERS[j-1]}"' if j and peers else ""
            status = f' data-status="{value}"' if value in ("FAIL", "PARTIAL") else ""
            lines.append(f'<{tag}{scope}{key}{status}>{escape(str(value))}</{tag}>')
        lines.append("</tr>" if i else "</tr></thead><tbody>")
    return "".join(lines) + "</tbody></table></div>"


def trends(peer):
    for sample in peer["periods"]:
        ops = sample["operations"]
        steady = [o["ns"] for o in ops if o["group"] == "steady" and o["outcome"] == "verified"]
        recovery = ops[-2]
        yield (sample["number"], percentile(steady, 95),
               recovery["ns"] if recovery["outcome"] == "verified" else None,
               sample["after"]["private"], sum(o["outcome"] == "error" for o in ops),
               sum(o["ns"] > POLICY["service_ns"] for o in ops))


def plot(label, series, ceiling, unit):
    # Leave absent and failed samples blank. All peers use the same axes.
    if all(value is None for value in series):
        return f"<div>{label}<br><small>No verified samples</small></div>"
    top = ms(ceiling) if unit == "ms" else f"{ceiling:,}"
    dots = []
    for i, value in enumerate(series):
        if value is not None:
            x = 5 + 10 * i
            y = 104 - 100 * value / max(1, ceiling)
            dots.append(f'<circle cx="{x}" cy="{y:.3f}" r="3.5"/>')
    return (f'<div>{label}<br><small>0 to {top} {unit} · periods 1–60</small>'
            '<svg aria-hidden="true" viewBox="0 0 600 108" fill="currentColor">' +
            "".join(dots) + "</svg></div>")


def details(key, peer, points, ceilings):
    status = peer["verdict"]["status"] if peer["verdict"] else "No verdict"
    out = [f'<details data-key="{key}" data-grade="{status}"><summary>{key} · {status}</summary>',
           f'<p>Executable SHA-256 <code>{peer["image"]}</code></p>']
    if "child_image" in peer:
        out[-1] = (f'<p>Launcher SHA-256 <code>{peer["image"]}</code></p>'
                   f'<p>Sampled UDP child SHA-256 <code>{peer["child_image"]}</code></p>')
    elif "variation" in peer and peer["periods"]:
        out.append("<p>CPU and memory samples cover the launched UDP process.</p>")
    times = [["Read", "Planned", "Tried", "Verified", "p50", "p95", "p99", "Max"]]
    for group, r in peer["latency"].items():
        times.append([group, r["planned"], r["attempted"], r["completed"],
                      *(ms(r[f]) for f in ("p50_ns", "p95_ns", "p99_ns", "max_ns"))])
    out.append(html_table("Verified read durations in ms, nearest rank", times))
    if points:
        out.append('<div class="plots">')
        download = "Replacement download" if "variation" in peer else "Recovery download"
        for j, label in enumerate(("Steady p95", download, "End private"), 1):
            out.append(plot(label, [p[j] for p in points], ceilings[j-1], "B" if j == 3 else "ms"))
        out.append("</div>")
        values = [["Period", "Steady p95 (ms)", "Replacement download (ms)" if "variation" in peer else "Recovery (ms)", "End private (B)", "Errors", "Slow"]]
        for i, steady, recovery, private, errors, slow in points:
            values.append([i, ms(steady), ms(recovery), f"{private:,}", errors, slow])
        out.append(html_table("Period values. Gaps lack a verified sample. Slow includes abandonment.", values))
    if "variation" in peer:
        values = [["Period", "CPU change (ms)", "Gap (ms)", "Under 6 s", "Span status", "Control read", "Recovery span (ms)"]]
        for w in peer["variation"]["windows"]:
            values.append([w["period"], f"{w['cpu_seconds'] * 1000:.6g}", ms(w["gap_ns"]),
                           "Yes" if w["short_gap"] else "No", w["span_status"], w["control"], ms(w["recovery_ns"])])
        out.append(html_table("CPU window and recovery including quiet time", values))
    return "".join(out) + "</details>"


def selector(name, title, values):
    choices = "".join(f"<option>{v}</option>" for v in values)
    return f'<label>{title} <select id="{name}"><option value="">All</option>{choices}</select></label>'


def rotation_tables(data):
    from soak_variation import GROUPS
    out = ["<h2>Variation within the schedule</h2>",
           '<p><a href="rotation.csv">Dispatch positions</a> · <a href="windows.csv">CPU and recovery windows</a></p>',
           *(f"<p>{escape(line)}</p>" for line in data["variation"]),
           '<p>Slip and offset cover all attempts. Service covers verified useful reads. Slow and late count all attempts, '
           'including intentional abandonment. Bars use one zero-based scale for slip within each workload.</p>',
           '<div id="phase-control" hidden>' + selector("phase", "Workload", GROUPS) + '</div>']
    for group in GROUPS:
        samples = [[r for r in data["peers"][key]["variation"]["rotation"] if r["group"] == group]
                   for key in PEERS]
        ceiling = max((r["slip_p95_ns"] or 0 for batch in samples for r in batch), default=0)
        out.append(f'<section data-phase="{group}"><h3>{group.capitalize()}</h3>')
        if ceiling:
            out.append(f"<p>Dispatch slip p95 by position · 0 to {ms(ceiling)} ms</p>")
            out.append('<div class="plots">')
            for key, batch in zip(PEERS, samples, strict=True):
                out.append(f'<div data-key="{key}" aria-hidden="true">{key}<svg viewBox="0 0 280 118">')
                for j, item in enumerate(batch):
                    value = item["slip_p95_ns"]
                    if value is not None:
                        h = 92 * value / ceiling
                        x = 12 + 54*j
                        out.append(f'<rect x="{x}" y="{94-h:.2f}" width="40" height="{h:.2f}" fill="currentColor"/>'
                                   f'<text x="{x+20}" y="112" text-anchor="middle" fill="currentColor">{j+1}</text>')
                out.append("</svg></div>")
            out.append("</div>")
        values = [["Position · measure", *PEERS]]
        for j, batch in enumerate(zip(*samples, strict=True), 1):
            for field, label in (("attempts", "Attempts"), ("verified", "Verified reads"), ("abandoned", "Abandoned"),
                                 ("errors", "Errors"), ("late", "Late"), ("slow", "Slow"),
                                 ("slip_p95_ns", "Slip p95 (ms)"), ("offset_p95_ns", "Offset p95 (ms)"),
                                 ("service_p95_ns", "Service p95 (ms)")):
                cells = [ms(r[field]) if field.endswith("_ns") else r[field] for r in batch]
                values.append([f"{j} · {label}", *cells])
        out.append(html_table(group.capitalize() + " · first through fifth server in each slot", values, peers=True))
        out.append("</section>")
    return out


PHASE_FILTER = """
const phase = document.querySelector('#phase');
phase.onchange = () => document.querySelectorAll('[data-phase]').forEach(
  el => el.hidden = !!phase.value && el.dataset.phase !== phase.value);
document.querySelector('#phase-control').hidden = false;
phase.onchange();
"""


def html(data):
    points = {k: list(trends(data["peers"][k])) for k in PEERS}
    ceilings = [max((r[i] for group in points.values() for r in group if r[i] is not None), default=0)
                for i in (1, 2, 3)]
    out = ['<!doctype html><html lang="en"><meta charset="utf-8">',
           '<meta name="viewport" content="width=device-width, initial-scale=1">',
           f'<title>Server endurance</title><style>{STYLE}</style><body><main>',
           '<strong>R-SERVER-1800 · UDP</strong><h1>Server endurance</h1>',
           f'<strong>{heading(data)}</strong><p>{LIMITS}</p>',
           '<nav><a href="summary.md">Markdown</a><a href="record.json">Record</a>'
           '<a href="operations.csv">Operations</a><a href="samples.csv">Process samples</a></nav>',
           '<form hidden aria-label="Filter servers">', selector("server", "Server", PEERS),
           selector("verdict", "Verdict", sorted({p["verdict"]["status"] if p["verdict"] else "No verdict"
                                        for p in data["peers"].values()})),
           '<output for="server verdict" id="count" aria-live="polite"></output></form>',
           html_table("Independent budgets per server. A complete capture can contain failures.",
                      table(data), peers=True),
           '<p>Downloads and recovery reads are subsets of useful reads. Abandonments are intentional. '
           'Server CPU includes failed work. A zero delta can reflect counter resolution. '
           'Peak working set can include startup. A dash indicates missing data.</p>',
           '<h2>Evidence by server</h2>']
    for k in PEERS:
        out.append(details(k, data["peers"][k], points[k], ceilings))
    if "variation" in data:
        out.extend(rotation_tables(data))
    out += ['<h2>Workload and budgets</h2>', f'<p>{escape(POLICY["schedule"])}</p>',
            f'<p>{escape(POLICY["expected"])}</p>',
            '<p>Each download uses 16 blocks of 64 bytes. Replay checks packet identities, metadata '
            'and response bodies. The serial schedule is deterministic and uses no random seed. '
            'The aiocoap executable is the interpreter. Its adapter has a separate hash.</p>']
    for title, name in (("Acquisition suite", "runner"), ("Build suite", "suite"),
                        ("Coaptic", "coaptic"), ("Python adapter", "adapter"),
                        ("Common capture", "common"), ("Trial", "capture")):
        out.append(f'<p>{title} <code>{data[name]}</code></p>')
    script = FILTER + (PHASE_FILTER if "variation" in data else "")
    out.append(f'</main><script>{script}</script></body></html>')
    return "\n".join(out).encode()


def export(data, dest, *, verify=False):
    outputs = {"record.json": (json.dumps(data, indent=2, allow_nan=False) + "\n").encode(),
               "operations.csv": csv_bytes(operations_csv(data)),
               "samples.csv": csv_bytes(samples_csv(data)),
               "summary.md": markdown(data), "index.html": html(data)}
    if "variation" in data:
        from soak_variation import rows
        for name in ("rotation", "windows"):
            outputs[name + ".csv"] = csv_bytes(rows(data, name))
    if verify:
        require({p.name for p in dest.iterdir()} == outputs.keys(), "different export inventory")
        for name, expected in outputs.items():
            path = dest / name
            require(path.is_file() and not path.is_symlink() and path.read_bytes() == expected,
                    "different export " + name)
        return
    dest.mkdir()
    for name, content in outputs.items():
        with (dest / name).open("xb") as stream:
            stream.write(content)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--common", type=Path, required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--runner", required=True, help="pinned acquisition suite commit")
    parser.add_argument("--variation", action="store_true", help="add rotation and duration diagnostics")
    parser.add_argument("--verify", action="store_true", help="compare every existing output without writing")
    args = parser.parse_args()
    data = record(args.directory, args.common, args.sha256, args.runner)
    if args.variation:
        from soak_variation import include
        include(data)
    export(data, args.output, verify=args.verify)
    print(heading(data))
    if any(not p["verdict"] or p["verdict"]["status"] != "PASS" for p in data["peers"].values()):
        raise SystemExit(1)
