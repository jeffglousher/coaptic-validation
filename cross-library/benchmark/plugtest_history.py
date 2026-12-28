"""Compare pinned hosted Plugtest archives in the supplied column order."""
import argparse
import csv
from html import escape
import io
import json
from pathlib import Path
import zipfile
import zlib

import observe_stock_blocks as blocks
import plugtest_census as census
import token_history as token
from observe_block_replay import LIMIT, require


VERSIONS = census.HOSTED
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
    "MISSING": "No census receipt. No credit.",
}


TOKEN_NOTE = "Historical CORE_10 and CORE_12 receipts alone cannot prove token length."
DIRTY_NOTE = ("A dirty flag describes the suite checkout. It does not identify which files changed. "
              "Check the job's preparation steps before reproducing it.")


TRANSPORT_NOTE = ("In the reference suite, the hosted DTLS directions share the webrtc-dtls harness backend. "
                  "A receipt cannot demonstrate independent transport stacks or native Coaptic DTLS.")
RESOURCE_NOTE = ("The reference descriptions for DTLS_01, _03, _04 and _07 request /secure in setup but name /test in the GET check. "
                 "The suite catalog selects /secure. A pass cannot establish both paths.")
GAP_NOTE = ("Unavailable positions overlap the census totals, even when receipts are missing. "
            "They earn no pass or exclusion. Prerequisites and DTLS notes come from the reader's "
            "reference checkout. Check each linked revision for its own implementation and test wording.")
RPK = {
    "04": "Verify mutual raw key authentication and completed content delivery.",
    "05": "Check the client's refusal of an untrusted server key and the prescribed certificate_unknown alert.",
    "06": "Check the server's refusal of an untrusted client key and the prescribed certificate_unknown alert.",
    "07": "Check retransmission, mutual authentication and content after losing each handshake datagram in turn.",
}


def prerequisite(td):
    """Describe only positions already marked unavailable by the selected roster."""
    if td == "TD_COAP_OBS_02":
        return dict(kind="non", label="NON notifications",
                    reason="The stock server fixture lacks repeated NON notifications. "
                           "The registration type does not determine the notification type.",
                    needed="The suite uses a NON GET for /obs-non. CoAP#4 also permits CON registration. "
                           "Capture repeated NON notifications from the stock server. "
                           "Check token, Observe order, format and client delivery. ACK occasional CON updates.",
                    sources={"RFC 7641 §3.5": "https://www.rfc-editor.org/rfc/rfc7641.html#section-3.5"})
    if td == "TD_COAP_DTLS_02":
        return dict(kind="alert", label="Alert conflict",
                    reason="The scenario prescribes decrypt_error. For an invalid record MAC, DTLS 1.2 "
                           "recommends silent discard and requires bad_record_mac if an alert is sent.",
                    needed="Resolve the literal alert requirement before grading. Keep refusal and recovery "
                           "evidence separate. Neither silence nor a different alert satisfies this scenario.",
                    sources={"RFC 6347 §4.1.2.1": "https://www.rfc-editor.org/rfc/rfc6347.html#section-4.1.2.1",
                             "Erratum 4105 (reported)": "https://www.rfc-editor.org/errata/eid4105"})
    if td.startswith("TD_COAP_DTLS_") and td[-2:] in RPK:
        return dict(kind="rpk", label="Raw public keys",
                    reason="The shared fixture lacks raw public key negotiation. CoAP#4 specifies extension "
                           "numbers 122 and 123. IANA assigns 19 and 20 for the client and server respectively.",
                    needed="Resolve the numbering conflict and verify both certificate type extensions. "
                           "X.509 cannot substitute. " + RPK[td[-2:]],
                    sources={"RFC 7250 §7": "https://www.rfc-editor.org/rfc/rfc7250.html#section-7",
                             "IANA extension registry": "https://www.iana.org/assignments/tls-extensiontype-values/",
                             "Erratum 5013 (held)": "https://www.rfc-editor.org/errata/eid5013"})
    require(td == "TD_COAP_DTLS_03" or td.startswith("TD_COAP_OBS_"), "unmapped unavailable fixture")
    return dict(kind="earlier", label="Earlier roster",
                reason="This roster predates the required stock server fixture for this case.",
                needed="Check a later roster with the same direction. Keep the original receipt unchanged.",
                sources={})


def gap_for(row, cell):
    return row["prerequisite"] if cell["fixture"] == "Unavailable" else None


def gap_counts(data, column):
    counts = {}
    for row in data["rows"]:
        gap = gap_for(row, row["results"][column])
        if gap:
            label = gap["label"]
            counts[label] = counts.get(label, 0) + 1
    summary = " · ".join(f"{k} {v}" for k, v in counts.items())
    return f"Unavailable positions {sum(counts.values())} · {summary}"


def caveat(row):
    if row["group"] == "DTLS":
        if row["id"].endswith(("_01", "_03", "_04", "_07")):
            return TRANSPORT_NOTE + " " + RESOURCE_NOTE
        return TRANSPORT_NOTE
    return TOKEN_NOTE if row["id"] in ("TD_COAP_CORE_10", "TD_COAP_CORE_12") else ""


def run_url(run):
    number, attempt = run["acquisition"].split(".")
    return f"https://github.com/jeffglousher/coaptic-validation/actions/runs/{number}/attempts/{attempt}"


def recurring(row):
    """Keep a census problem only when it occurs in every required column of an unchanged roster row."""
    if not row["results"] or any(cell["fixture"] != "Required" for cell in row["results"]):
        return ""
    outcomes = {cell["status"] for cell in row["results"]}
    if len(outcomes) != 1 or len(row["results"]) < 2:
        return ""
    status = outcomes.pop()
    return status if status not in {"PASS", "SKIP"} else ""


def standing(data):
    groups = {}
    for row in data["rows"]:
        status = recurring(row)
        if status:
            key = status, row["client"], row["server"]
            groups.setdefault(key, []).append(row["id"][8:])
    total = sum(map(len, groups.values()))
    lines = [f"{total} positions were required and had the same census problem in every column. "
             "A missing receipt is an evidence gap. Matching outcomes do not establish the same cause."]
    for (status, client, server), cases in sorted(groups.items()):
        lines.append(f"{client} → {server} · {status} · {len(cases)} · " + ", ".join(cases))
    return lines


def highlights(data):
    """List short histories directly, without reducing a run to one score."""
    changes = [r for r in data["rows"] if r["changed"]]
    eligibility = [r for r in changes if len({v["fixture"] for v in r["results"]}) > 1]
    verdicts = [r for r in changes if len({v["status"] for v in r["results"]
                                          if v["fixture"] == "Required"}) > 1]
    lines = [f"{len(eligibility)} positions changed fixture eligibility. "
             f"{len(verdicts)} had differing census verdicts across required runs. These counts can overlap."]
    for row in changes[:8]:
        path = " → ".join(f"{x['status']} ({x['fixture'].lower()})" for x in row["results"])
        lines.append(f"{row['id'][8:]} · {row['client']} → {row['server']} · {path}")
    if len(changes) > 8:
        lines.append(f"{len(changes) - 8} more changed positions appear in the table.")
    return lines


BLOCK_SCOPE = ("Stock OBS_13 and OBS_14 counts describe the Coaptic client and coap-rs server. "
               "Scheduled registration leaves the size implicit. The 1,024-byte control is separate. "
               "Callback sizes alone cannot establish byte equality or a protocol pass.")
PROFILES = {"scheduled": "Scheduled · implicit", "explicit": "Control · 1,024 B"}


def block_profiles(raw, pin, suite, library, identity, version):
    if version != "20":
        _, files = blocks.read_archive(raw, pin, suite, library, (blocks.DIRECTORY,))
        require(not files, "stock block receipts in an earlier roster")
        return {}
    evidence = blocks.audit(raw, pin, suite, library, acquisition=identity)
    result = {}
    for item in evidence["rows"]:
        key = item["id"], evidence["client"], evidence["server"]
        result.setdefault(key, {})[item["profile"]] = dict(expected=[list(s) for s in blocks.STARTS[item["id"]]], **{
            name: item[name] for name in ("grade", "starts", "receipt_sha256")})
    return result


def sizes(seq):
    return " / ".join(map(str, seq)) or "none"


def profile_lines(cell):
    """Shared text for Markdown and HTML. Keep both starts in acquisition order."""
    if "blocks" not in cell:
        return
    for key in PROFILES:
        item = cell["blocks"][key]
        yield f"{PROFILES[key]} · {item['grade']}"
        if not item["starts"]:
            yield "No start receipt. No delivery claim."
            for i, expected in enumerate(item["expected"], 1):
                yield f"Start {i} · MISSING · Expected bytes {sizes(expected)}"
            continue
        for start in item["starts"]:
            grade = "PASS" if start["passed"] else "FAIL"
            yield (f"Start {start['initial'] + 1} · {grade} · Expected bytes {sizes(start['expected'])}"
                   f" · Callback bytes {sizes(start['deliveries'])}")
            yield (f"Published {start['published']}/3 · Matching bodies {start['matching_bodies']}/3"
                   f" · Matching formats {start['matching_formats']}/3"
                   f" · Missing deliveries {start['missing_deliveries']}/3")
            yield (f"Block2 GETs · {start['reused']} used the registration token"
                   f" · {start['distinct']} used another token · {start['unknown']} unknown")
            publisher = "verified" if start["publisher_verified"] else "unverified"
            taps = "matched" if start["taps_verified"] else "unverified"
            yield f"Publisher {publisher} · Observer taps {taps} · {start['packets']} packets"
        yield "Receipt SHA-256 " + item["receipt_sha256"]


def block_summary(run):
    values = run.get("block_receipts")
    if values is None:
        return ""
    return (f"Stock Observe · Scheduled receipts received {values['cases'] - values['scheduled_missing']}"
            f" · Missing {values['scheduled_missing']} · Failed {values['scheduled_failures']}"
            f" · Controls received {values['cases'] - values['control_missing']}"
            f" · Missing {values['control_missing']} · Failed {values['control_failures']}. "
            "Controls do not count toward scheduled verdicts.")


def block_csv(data):
    """One row per expected start, including starts with no receipt."""
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    fields = ["published", "unconfirmed_publications", "missing_deliveries", "matching_bodies",
              "matching_formats", "publisher_verified", "taps_verified", "registration_gets",
              "reused", "distinct", "unknown", "packets", "puts", "content", "continue_more", "undecodable"]
    headers = [dict(reused=blocks.SAME, distinct=blocks.OTHER, unknown=blocks.UNKNOWN).get(k, k)
               for k in fields]
    writer.writerow(["column", "run", "attempt", "suite", "library", "receipt_version", "id", "client", "server",
                     "profile", "profile_grade", "census", "start", "start_grade", "expected_bytes",
                     "callback_bytes", *headers, "receipt_sha256", "group_sha256", "archive_sha256"])
    for row in data["rows"]:
        for run, cell in zip(data["runs"], row["results"], strict=True):
            if "blocks" not in cell:
                continue
            for key in PROFILES:
                item = cell["blocks"][key]
                for index, expected in enumerate(item["expected"]):
                    start = item["starts"][index] if item["starts"] else {}
                    grade = ("PASS" if start["passed"] else "FAIL") if start else "MISSING"
                    writer.writerow([run["column"], *run["acquisition"].split("."), run["suite"],
                                     run["library"], run["version"],
                                     row["id"], row["client"], row["server"], key, item["grade"],
                                     cell["status"] if key == "scheduled" else None, index + 1, grade,
                                     json.dumps(expected), json.dumps(start["deliveries"]) if start else None,
                                     *(start.get(field) for field in fields), item["receipt_sha256"],
                                     run["groups"][row["group"]], run["archive_sha256"]])
    return out.getvalue()


def has_blocks(data):
    return any("block_receipts" in r for r in data["runs"])


def has_tokens(data):
    return any("token_receipt" in r for r in data["runs"])


def exit_status(data):
    if any(cell["token"]["label"] != token.VERIFIED for _, _, cell in token.entries(data)):
        return 1
    for run in data["runs"]:
        if set(run["counts"]) - {"PASS", "SKIP"}:
            return 1
        values = run.get("block_receipts")
        if values and any(values[k] for k in ("scheduled_missing", "scheduled_failures",
                                             "control_missing", "control_failures")):
            return 1
    return 0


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
        profiles = block_profiles(raw, pin, suite, library, identity, version)
        if profiles:
            runs[-1]["block_receipts"] = dict(
                cases=len(profiles),
                scheduled_missing=sum(case["scheduled"]["grade"] == "MISSING" for case in profiles.values()),
                scheduled_failures=sum(case["scheduled"]["grade"] == "FAIL" for case in profiles.values()),
                control_missing=sum(case["explicit"]["grade"] == "MISSING" for case in profiles.values()),
                control_failures=sum(case["explicit"]["grade"] == "FAIL" for case in profiles.values()))
        for row, actual in zip(rows, checked["rows"], strict=True):
            require(all(row[k] == actual[k] for k in ("id", "client", "server")), "position mismatch")
            gap = census.skip_allowed(row["id"], row["server"], generation=int(version) - 1)
            cell = dict(status=actual["status"], fixture="Unavailable" if gap else "Required")
            key = row["id"], row["client"], row["server"]
            if key in profiles:
                cell["blocks"] = profiles.pop(key)
            row["results"].append(cell)
        require(not profiles, "unbound stock Observe direction")
        token.attach(runs[-1], rows, raw, len(runs) - 1)
    token.mark_repeats(dict(runs=runs, rows=rows))
    for row in rows:
        # Compare the entire path. A failure between two passes is still a change.
        row["changed"] = len({(r["status"], r["fixture"]) for r in row["results"]}) > 1
        if any(cell["fixture"] == "Unavailable" for cell in row["results"]):
            row["prerequisite"] = prerequisite(row["id"])
    return dict(schema="plugtest-history/4", runs=runs, rows=rows,
                scope=" ".join((SCOPE, TOKEN_NOTE, DIRTY_NOTE, TRANSPORT_NOTE, RESOURCE_NOTE, GAP_NOTE)),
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
                    "archive_sha256", "group_sha256", "test_description", "workflow", "limitation",
                    "scheduled_grade", "scheduled_sha256", "control_grade", "control_sha256",
                    "unavailable_reason", "reference_prerequisite", "reference_next_check", "references",
                    "token_control", "token_controls_file", "same_required_problem"])
    for r in data["rows"]:
        for run, result in zip(data["runs"], r["results"], strict=True):
            gap = gap_for(r, result) or {}
            scheduled = result.get("blocks", {}).get("scheduled", {})
            control = result.get("blocks", {}).get("explicit", {})
            table.writerow([r["id"], r["client"], r["server"], r["changed"], run["column"],
                            *run["acquisition"].split("."), run["suite"], run["library"], run["dirty"],
                            run["version"], result["fixture"], result["status"], run["archive_sha256"],
                            run["groups"][r["group"]], source(r, run), run_url(run), caveat(r),
                            scheduled.get("grade"), scheduled.get("receipt_sha256"),
                            control.get("grade"), control.get("receipt_sha256"),
                            gap.get("label"), gap.get("reason"), gap.get("needed"),
                            " ".join(sorted(gap.get("sources", {}).values())),
                            result.get("token", {}).get("label"), "token-controls.csv" if "token" in result else "",
                            recurring(r)])
    return stream.getvalue()


def counts(run):
    return " · ".join(f"{n} {k}" for k, n in sorted(run["counts"].items()))


def markdown(data):
    lines = ["# Plugtest comparison", "", data["scope"], "",
             f"{data['changed']} of {len(data['rows'])} positions changed census verdict or fixture eligibility.",
             "Columns follow input order. Census totals include the full schedule.", "", *highlights(data), "",
             "## Recurring census problems", "", *standing(data), ""]
    for i, run in enumerate(data["runs"]):
        lines.extend([f"## {run['column']} · [run {run['acquisition']}]({run_url(run)})", "", counts(run), "",
                      gap_counts(data, i), "", f"Suite `{run['suite']}` · dirty `{run['dirty']}` · receipt {run['version']}",
                      f"Coaptic `{run['library']}`", f"Archive SHA-256 `{run['archive_sha256']}`", ""])
        if "block_receipts" in run:
            lines.extend([block_summary(run), ""])
    if has_tokens(data):
        lines += ["## Separate token controls", "", token.SCOPE, "", "[Token controls CSV](token-controls.csv)", ""]
        for run, row, cell in token.entries(data):
            lines.extend([f"### {row['id']} · {run['column']} · Coaptic to {row['server']} · census {cell['status']}", ""])
            lines.extend("- " + text for text in token.lines(run, cell["token"]))
            lines.append("")
    lines += ["## Unavailable positions and reference prerequisites", ""]
    for row in data["rows"]:
        if "prerequisite" not in row:
            continue
        gap = row["prerequisite"]
        tests = [f"[{run['column']}]({source(row, run)})"
                 for run, cell in zip(data["runs"], row["results"], strict=True) if gap_for(row, cell)]
        refs = [f"[{key}]({value})" for key, value in sorted(gap["sources"].items())]
        lines.extend([f"### {row['id']} · {row['client']} → {row['server']} · {gap['label']}", "",
                      "Test descriptions " + " · ".join(tests), "", gap["reason"], "", gap["needed"], ""])
        if refs:
            lines.extend([" · ".join(refs), ""])
    if has_blocks(data):
        lines.extend(["## Stock blockwise Observe", "", BLOCK_SCOPE, "", "[All starts](observe-starts.csv)", ""])
        for row in data["rows"]:
            for run, cell in zip(data["runs"], row["results"], strict=True):
                if "blocks" in cell:
                    lines.extend([f"### {row['id']} · {run['column']} · census {cell['status']}", ""])
                    lines.extend("- " + line for line in profile_lines(cell))
                    lines.append("")
    lines += ["[Full records](record.json) · [All positions](positions.csv)", "",
              "| Case | Client → server | " + " | ".join(r["column"] for r in data["runs"]) + " |",
              "|---|---|" + "---|" * len(data["runs"])]
    for r in data["rows"]:
        cells = [cell_label(v) + (" (unavailable)" if v["fixture"] == "Unavailable" else "")
                 for v in r["results"]]
        lines.append(f"| {r['id']} | {r['client']} → {r['server']} | " + " | ".join(cells) + " |")
    return "\n".join(lines) + "\n"


def profile_filter(cell):
    if "blocks" not in cell:
        return "-"
    profiles = cell["blocks"]
    keys = ["stock"]
    if profiles["scheduled"]["grade"] == "MISSING":
        keys.append("no-scheduled")
    if profiles["scheduled"]["grade"] == "FAIL":
        keys.append("failed-scheduled")
    if profiles["explicit"]["grade"] == "MISSING":
        keys.append("no-control")
    if profiles["explicit"]["grade"] == "FAIL":
        keys.append("failed-control")
    return ",".join(keys)


def cell_label(cell):
    if "blocks" not in cell:
        return cell["status"]
    scheduled = cell["blocks"]["scheduled"]["grade"]
    control = cell["blocks"]["explicit"]["grade"]
    return f"Census {cell['status']} · Scheduled {scheduled} · Control {control}"


def card(row, run, cell):
    status = cell["status"]
    tone = {"PASS": "pass", "MISSING": "gap", "SKIP": "gap"}.get(status, "error")
    details = ""
    label = cell_label(cell)
    gap = gap_for(row, cell)
    if gap:
        label += " · " + gap["label"]
        details = f"<p>{escape(gap['reason'])}</p><p>{escape(gap['needed'])}</p>"
        details += "".join(f'<a href="{escape(url)}">{escape(name)}</a>' for name, url in sorted(gap["sources"].items()))
    if "blocks" in cell:
        grades = {item["grade"] for item in cell["blocks"].values()}
        if "FAIL" in grades:
            tone = "error"
        elif "MISSING" in grades and tone == "pass":
            tone = "gap"
        for line in profile_lines(cell):
            text = escape(line)
            if line.startswith(("Scheduled ·", "Control ·", "Start ")):
                text = f"<strong>{text}</strong>"
            details += f"<p>{text}</p>"
    if "token" in cell:
        item = cell["token"]
        label = f"Census {status} · coap-rs control · {item['label']}"
        if item["label"] == token.FAILED:
            tone = "error"
        elif item["label"] != token.VERIFIED and tone == "pass":
            tone = "gap"
        details += "".join(f"<p>{escape(line)}</p>" for line in token.lines(run, item))
    group = run["groups"][row["group"]] or "No group file"
    identity = f"{row['id']} · {row['client']} → {row['server']} · {run['column']}"
    return f"""<td><span class="mobile" aria-hidden="true">{run['column']} · {run['suite'][:8]}</span><details><summary class="{tone}"><span class="sr">{identity} </span>{label}</summary>
    <p>{identity}</p><p>{NOTES[status]} {caveat(row)}</p><p>Fixture · {cell['fixture']}</p>{details}
    <p>Run {run['acquisition']} · receipt {run['version']}</p>
    <p>Group SHA-256<br><code>{group}</code></p>
    <a href="{source(row, run)}">CoAP#4 file · search for {row['id']}</a>
    <a href="{run_url(run)}">Workflow attempt {run['acquisition']}</a>
    <a href="#source-{run['column']}">Source inputs {run['column']}</a></details></td>"""


def page(data):
    runs = data["runs"]
    rows = data["rows"]
    extra = (' · <a href="observe-starts.csv">Observe starts CSV</a>' if has_blocks(data) else "")
    scope = f"<p>{BLOCK_SCOPE}</p>" if has_blocks(data) else ""
    if has_tokens(data):
        extra += ' · <a href="token-controls.csv">Token controls CSV</a>'
        scope += f"<p>{escape(token.SCOPE)}</p>"
    headings = "".join(f'<th scope="col">{r["column"]} · {r["suite"][:8]}</th>' for r in runs)
    sources = []
    for i, r in enumerate(runs):
        note = f"<p>{block_summary(r)}</p>" if "block_receipts" in r else ""
        sources.append(f"""<article id="source-{r['column']}">
        <h2>{r['column']} · suite {r['suite'][:8]} · <a href="{run_url(r)}">run {r['acquisition']}</a></h2>
        <p>{counts(r)}</p><p>{escape(gap_counts(data, i))}</p>{note}<details><summary>Source and evidence</summary>
        <p>Suite <code>{r['suite']}</code> · dirty {r['dirty']} · receipt {r['version']}</p>
        <p>Coaptic <code>{r['library']}</code></p>
        <p>Archive SHA-256 <code>{r['archive_sha256']}</code></p>
        <p>Missing group files or individual receipts are shown as MISSING.</p></details></article>""")
    body = []
    for row in rows:
        cells = "".join(card(row, run, v) for run, v in zip(runs, row["results"], strict=True))
        states = " ".join(v["status"] for v in row["results"])
        profiles = " ".join(profile_filter(v) for v in row["results"])
        gaps = " ".join((gap_for(row, v) or {}).get("kind", "-") for v in row["results"])
        checks = " ".join(token.labels(v) for v in row["results"])
        body.append(f"""<tr data-token="{checks}" data-gap="{gaps}" data-profile="{profiles}" data-state="{states}" data-client="{row['client']}" data-server="{row['server']}"
        data-repeat="{int(bool(recurring(row)))}" data-group="{row['group']}" data-change="{int(row['changed'])}">
        <th scope="row">{row['id'][8:]}{' · changed' if row['changed'] else ''}<br>{row['client']} → {row['server']}</th>{cells}</tr>""")
    filters = []
    for key, title, options in [("group", "Group", FAMILY), ("client", "Scheduled client", ("coaptic", "coap-rs")),
                                ("server", "Server", ("coaptic", "coap-rs")), ("state", "Census verdict", NOTES),
                                ("change", "Census or eligibility", {"1": "Changed", "0": "Unchanged"}),
                                ("repeat", "Required in every column", {"1": "Same census problem throughout"})]:
        choices = "".join(f'<option value="{item}">{options[item] if key in ("change", "repeat") else item}</option>'
                          for item in options)
        filters.append(f'<label>{title}<select id="{key}"><option value="">All</option>{choices}</select></label>')
    kinds = {r["prerequisite"]["kind"]: r["prerequisite"]["label"] for r in rows if "prerequisite" in r}
    choices = "".join(f'<option value="{key}">{escape(title)}</option>' for key, title in kinds.items())
    filters.append(f'<label>Unavailable fixture<select id="gap"><option value="">No restriction</option>'
                   f'<option value="all">All unavailable</option>{choices}</select></label>')
    if has_blocks(data):
        filters.append("""<label>Stock Observe<select id="profile"><option value="">All profiles</option>
        <option value="stock">Blockwise cases</option><option value="no-scheduled">Scheduled receipt missing</option>
        <option value="failed-scheduled">Scheduled profile failed</option>
        <option value="no-control">Control missing</option><option value="failed-control">Control failed</option>
        </select></label>""")
    if has_tokens(data):
        filters.append("""<label>Separate token control<select id="token"><option value="">No restriction</option>
        <option value="any">All controls</option><option value="verified">Verified exchange</option>
        <option value="failed">Control failed</option><option value="missing">Missing evidence</option>
        <option value="unavailable">No export or missing</option><option value="repeated">Repeated bytes</option>
        </select></label>""")
    options = "".join(f'<option value="{i}">{r["column"]} · {r["suite"][:8]}</option>'
                      for i, r in enumerate(runs))
    filters.append(f'<label>Match column<select id="revision"><option value="">Any column</option>{options}</select></label>')
    return f"""<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Plugtest comparison</title><style>{STYLE}</style>
<main><h1>Plugtest comparison</h1>
<p>{escape(data['scope'])}</p>
<p><strong>{data['changed']} of {len(rows)} positions changed census verdict or fixture eligibility.</strong>
Columns follow input order. A newly observed failure may reflect new coverage.
</p>
{''.join('<p>' + escape(line) + '</p>' for line in highlights(data))}
<a href="#filters">Jump to filters</a>
<h2>Recurring census problems</h2>
{''.join('<p>' + escape(line) + '</p>' for line in standing(data))}
<nav><a href="summary.md">Markdown</a> · <a href="positions.csv">CSV</a> · <a href="record.json">JSON</a>{extra}</nav>
<h2>Full schedule · all directions</h2>{''.join(sources)}
<h2>Find a position</h2>{scope}<p>A repeated problem must span all columns even when a match column is selected.
Filters affect rows only. Census verdict, profile, fixture and control must match in the same column. Select a verdict for its fixture requirement,
test description and evidence. A skip or missing result earns no credit.</p>
<form id="filters">{''.join(filters)}<button type="button" id="changes">Show census or eligibility changes</button><button type="reset">Reset</button></form>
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
td p:has(strong){border-top:1px solid #bacbd6;padding-top:6px}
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
    const verdict = document.getElementById("state").value;
    const profile = document.getElementById("profile")?.value;
    const unavailable = document.getElementById("gap").value;
    const token = document.getElementById("token")?.value;
    const checks = row.dataset.token.split(" ");
    const gaps = row.dataset.gap.split(" ");
    const profiles = row.dataset.profile.split(" ");
    const match = row.dataset.state.split(" ").some((value, i) =>
      (!col || Number(col) === i) && (!verdict || value === verdict) &&
      (!unavailable || (unavailable === "all" ? gaps[i] !== "-" : gaps[i] === unavailable)) &&
      (!token || checks[i].split(",").includes(token)) &&
      (!profile || profiles[i].split(",").includes(profile)));
    row.hidden = !match || controls.some(c =>
      !["revision", "state", "profile", "gap", "token"].includes(c.id) && c.value && row.dataset[c.id] !== c.value);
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


def write(data, output, *, verify=False):
    files = {"record.json": json.dumps(data, sort_keys=True, indent=2) + "\n",
             "positions.csv": export_csv(data), "summary.md": markdown(data), "index.html": page(data)}
    if has_blocks(data):
        files["observe-starts.csv"] = block_csv(data)
    if has_tokens(data):
        files["token-controls.csv"] = token.export(data)
    if not verify:
        output.mkdir()
        for name, text in files.items():
            with (output / name).open("xb") as stream:
                stream.write(text.encode("utf-8"))
    require(not output.is_symlink() and output.is_dir(), "invalid comparison directory")
    require({p.name for p in output.iterdir()} == files.keys(), "different comparison inventory")
    for name, text in files.items():
        path = output / name
        expected = text.encode("utf-8")
        require(not path.is_symlink() and path.is_file() and path.stat().st_size == len(expected)
                and path.read_bytes() == expected, "different comparison file " + name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", nargs=6, action="append", required=True,
                        metavar=("ZIP", "SHA256", "SUITE", "LIBRARY", "RUN.ATTEMPT", "VERSION"))
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--verify", action="store_true", help="compare all existing output bytes without writing")
    args = parser.parse_args()
    try:
        require(2 <= len(args.run) <= 8, "archive count")
        inputs = []
        for filename, *pins in args.run:
            with Path(filename).open("rb") as stream:
                inputs.append((stream.read(LIMIT + 1), *pins))
        data = compare(inputs)
        write(data, args.out, verify=args.verify)
    except (EOFError, KeyError, OSError, RuntimeError, ValueError, TypeError, zipfile.BadZipFile, zlib.error):
        parser.exit(2, "Check archive pins, run identities, hosted versions, and comparison output.\n")
    print(f"{data['changed']} of {len(data['rows'])} positions changed census verdict or fixture eligibility.")
    print(standing(data)[0])
    return exit_status(data)


if __name__ == "__main__":
    raise SystemExit(main())
