"""Accessible trial index and separate source-review and gap tables."""
from collections import Counter
from html import escape
from pathlib import Path
import re

from current_ledger import direction, joined
import native_view
import physical_lan
import fresh_sources
import response_view
import method_view
import selector_history
import independent_view
import edhoc_archive
import sequential_view
import provider_archive
import provider_examples
import retention_sources
import host_rotations
import boundary_view
import grouped_view
import serial_view
import process_dtls

FILTER = Path(__file__).with_name("current_filter.js").read_text(encoding="utf8")


def options(key, label, items):
    body = ['<option value="">All</option>']
    values=sorted(set(items)-{""})
    prefixes=Counter(item[:12] for item in values)
    for item in values:
        short=(key=="revision" and re.fullmatch(r"[0-9a-f]{40}(?:[0-9a-f]{24})?",item)
               and prefixes[item[:12]]==1)
        display = item[:12] if short else item
        body.append(f'<option value="{escape(item)}">{escape(display)}</option>')
    return f'<label>{label}<select name="{key}">'+"".join(body)+"</select></label>"


def library_revisions(row):
    if peers:=(boundary_view.revisions(row) or grouped_view.revisions(row) or serial_view.revisions(row)):
        return peers["client"]+peers["server"]
    if row["pointer"].startswith("#/rotations/windows/") and row["server"]=="libcoap":
        return [host_rotations.C,host_rotations.C_FIXTURE]
    if row["pointer"].startswith("#/lan/") and row["role"]=="pair":
        return [physical_lan.SERVER]
    if row["pointer"].startswith("#/retention/runs/"):
        return [retention_sources.REVISIONS[row["server"]]]
    if row["pointer"].startswith("#/providers/rows/"):
        return [provider_examples.upstream.VERSIONS[row["subject"].split("/")[-1]]]
    if row["pointer"].startswith("#/peer_archive/") or "#/peer_archive/" in row.get("related_tests",""):
        return provider_archive.revisions(row)
    if row["pointer"].startswith("#/sequential/first/"):
        return [sequential_view.first.run.NATIVE]
    if row["pointer"].startswith("#/sequential/direct/"):
        direct=sequential_view.direct
        builds=[direct.rs.RECEIPTS[direct.R]]
        if "aiocoap" in (row["client"],row["server"]):
            builds.append(direct.d.mapping.observe_peer.PACKAGE_SHA256)
        return builds
    if row["pointer"].startswith(("#/agreement/rows/","#/october/rows/")):
        return [edhoc_archive.candidate.PEER]
    if row["pointer"].startswith("#/profiles/rows/"):
        return [independent_view.history.HOC if row["role"]=="fixture" else independent_view.history.C]
    if row["pointer"].startswith(("#/methods/cases/","#/network/atomic/rows/","#/process/reliability/","#/process/uploads/","#/process/separate/","#/process/rows/","#/process/cap/","#/process/qloss/","#/process/dtls/","#/process/protected/")):
        revisions=[process_dtls.TREE] if row["pointer"].startswith("#/process/dtls/") else []
        if "coap-rs" in (row["client"],row["server"],row.get("fixture_peer")):
            revisions.extend([method_view.ev.RUST_CRATE,"03403bb63f8d9ba563e955c634c0b77ecec79781"])
        if "libcoap" in (row["client"],row["server"]):
            revisions.extend([method_view.ev.C_SOURCE,selector_history.C_FIXTURE])
        return revisions
    if row["pointer"].startswith("#/selectors/rows/") and row["server"]=="libcoap":
        return [method_view.ev.C_SOURCE]
    if row["pointer"].startswith("#/response/acquisition/"):
        return [response_view.SOURCES[row["server"]]]
    if row["pointer"].startswith("#/echo/"):
        if row["client"] == "aiocoap":
            return [fresh_sources.AIOCOAP]
        if row["client"] == "libcoap":
            return [fresh_sources.LIBCOAP]
    if not row["pointer"].startswith("#/native/"):
        return []
    names = {row[k] for k in ("client", "server", "subject")}
    return [v for k,v in (("go-coap",native_view.GO_REV),("libcoap",native_view.C_REV)) if k in names]


def filters(events):
    return "".join([
        '<form id="query" hidden><fieldset><legend>Filter indexed rows</legend><div class="fields">',
        options("campaign", "Campaign", (e["campaign"] for e in events)),
        options("implementation", "Implementation", (e.get(k,"") for e in events for k in ("client", "server", "subject","fixture_peer"))),
        options("role", "Role", ["client", "server", "pair", "engine", "link", "local test","fixture","provider","derivation","monitor"]),
        options("revision", "Suite, build, collector or peer revision / crate hash",
                (revision for e in events for revision in
                 [e.get(k,"") for k in ("suite", "collector", "coaptic_core", "base_suite", "client_build")]
                 +library_revisions(e))),
        options("profile", "Profile", (e["profile"] for e in events)),
        options("case", "Workload or case", (e["case"] for e in events)),
        options("verdict", "Verdict", (e["verdict"] for e in events)),
        options("stimulus", "Stimulus or loss evidence", (e["stimulus"] for e in events)),
        '<label>Search details<input type="search" name="search"></label>',
        '<button type="reset">Clear filters</button></div></fieldset></form>',
        f'<p id="count" role="status">{len(events)} indexed rows · '
        f'{sum(e["verdict"]=="NOT TESTED" for e in events)} marked NOT TESTED</p>',
    ])


def observation(e):
    fields = ("campaign", "case", "client", "server", "role", "subject", "profile", "suite", "collector", "verdict", "stimulus")
    attrs = " ".join(f'data-{key}="{escape(e[key])}"' for key in fields)
    if e.get("fixture_peer"):
        attrs += ' data-fixture="'+escape(e["fixture_peer"])+'"'
    if e["pointer"].startswith("#/rotations/windows/"):
        revision=host_rotations.C if e["server"]=="libcoap" else e["coaptic_core"]
        build=host_rotations.C_FIXTURE if e["server"]=="libcoap" else (
            host_rotations.deadline.SUITE if revision==host_rotations.deadline.CANDIDATE else host_rotations.perf.RUNNER)
        attrs += f' data-serverbuild="{escape(build)}"'
        attrs += f' data-serverrevision="{escape(revision)}"'
    for role,refs in (boundary_view.revisions(e) or grouped_view.revisions(e) or serial_view.revisions(e)).items():
        attrs += f' data-{role}refs="'+escape(" ".join(refs))+'"'
    if library_revisions(e):
        attrs += ' data-libraries="'+" ".join(library_revisions(e))+'"'
    identity = direction(e)
    context = joined([e["case"], identity, e["role"], e["profile"], e["campaign"], e["sample"]])
    detail = "".join(f'<dt>{name}</dt><dd>{escape(e[k])}</dd>' for name, k in [
        ("Expected", "expected"), ("Observed or pending", "actual"), ("Applicability", "applicability"),
        ("References", "references"), ("Related tests without grade transfer", "related_tests"),
        ("Oracle", "oracle"), ("Limits", "limits"), ("Stimulus or loss evidence", "stimulus"),
        ("Identities", "identities"), ("Suite revision", "suite"), ("Base suite revision", "base_suite"), ("Collector revision", "collector"), ("Client build revision", "client_build"),
        ("Coaptic revision", "coaptic_core"),
        ("Evidence", "evidence"), ("Matrix JSON pointer", "pointer")] if e.get(k))
    grade = escape(e["verdict"])
    return (f'<tr {attrs} data-clientbuild="{escape(e.get("client_build",""))}" data-core="{escape(e["coaptic_core"])}" data-base="{escape(e.get("base_suite",""))}"><th scope="row">{escape(e["case"])}'
            f'<small>{escape(joined([e["campaign"], e["sample"]]))}</small></th><td>{escape(identity)}<small>{escape(e["role"])}</small></td>'
            f'<td>{escape(e["profile"])}<small>{escape(e["stimulus"])}</small></td>'
            f'<td><details><summary><strong data-grade="{grade}">{grade}</strong>'
            f'<span class="sr"> · {escape(context)}</span></summary><dl>{detail}</dl></details></td></tr>')


def explorer(events):
    return "".join([
        '<section id="trials"><h2>Find a trial</h2>',
        '<p>This index includes untested plans. Rows do not count executions. Filters apply only to this table. A client or server selection also matches that side of a pair. '
        'A pair failure does not assign fault to both endpoints. Select the verdict for evidence and limits. '
        'For native timing, concurrent reads, earlier state and token trials, and the six linked OSCORE directions, a client, server or implementation selection limits revisions to that endpoint and its build. '
        'Host jobs and supporting repeats appear in the full tables below.</p>',
        filters(events),
        '<div class="scroll" role="region" aria-label="Indexed rows" tabindex="0">',
        '<table><caption>Indexed rows · overlapping attempts, no combined score</caption>',
        '<thead><tr><th scope="col">Workload</th><th scope="col">Endpoint or client → server</th>'
        '<th scope="col">Profile</th><th scope="col">Verdict and evidence</th></tr></thead><tbody>',
        "".join(map(observation, events)), '</tbody></table></div></section>',
    ])


def gaps(doc, table):
    trial = doc["common"].get("Clean rebuild", doc["common"]["Five stacks"])
    rows = []
    for case, rule in trial["rules"].items():
        selected = [r for r in trial["rows"] if r["case"] == case]
        grades = Counter(r["status"] for r in selected)
        loss = Counter(r["loss"] for r in selected)
        pending = joined(sorted({r["reason"] for r in selected if r["status"] in ("NOT TESTED", "BLOCKED")}))
        if loss["not reached"]:
            pending = joined([pending, "Client failed before loss. Recovery untested."])
        rows.append([escape(case), len(selected), grades["PASS"], grades["FAIL"], grades["NOT TESTED"],
                     grades["BLOCKED"], loss["injected"] if any(r["loss"] for r in selected) else "—",
                     loss["not reached"] if any(r["loss"] for r in selected) else "—", escape(pending or "—")])
    return "".join([
        '<section id="gaps"><h2>Scheduled versus exercised</h2>',
        '<p>Common loopback schedule only. Pending prerequisites refer to that run. The loss columns '
        'describe the same trials. A failed request can end a trial before its planned fault. No approved exclusions.</p>',
        ('<p><a href="#roles">Separate PUT and Request-Tag profiles</a> ran on dedicated adapters. '
         'They leave the common slots open.</p>' if "roles" in doc else ""),
        ('<p><a href="#extensions">Separate token profiles</a> exercise client settings and server limits. '
         'The common token slots retain their original status.</p>' if "extensions" in doc else ""),
        ('<p><a href="#observe">Separate Observe controls and directions</a> use counter applications. '
         'The common Observe slots retain their original prerequisites.</p>' if "watch" in doc else ""),
        table(["Case", "Planned", "Pass", "Fail", "Untested", "Blocked", "Loss injected",
               "Loss not reached", "Remaining prerequisite"], rows, "Current common schedule"),
        '<h3>Historical gaps</h3><p>Earlier multi-revision schedule only. Its supplemental trials cannot '
        'fill missing cases in the current run.</p>',
        table(["Case", "Untested", "Reason"], [[escape(r["case"]), r["count"], escape(r["reason"])]
              for r in doc["historical"]["open"]], "Unmeasured historical directions"),
        '</section>',
    ])


def standards(record, table, location=False, process=False):
    return ('<section id="standards"><h2>RFC Editor review</h2>'
            f'<p>{len(record["scope"])} documents checked for errata on {escape(record["checked"][:10])}. '
            'These are source interpretations. No endpoint receives a grade from this table.</p>'+
            ('<p>Also see the <a href="#tls-references">supplementary TLS texts and errata</a> and '
             '<a href="#dtls-history">DTLS attempt history</a>.</p>' if process else '')+
            table(["RFC", "Section", "Erratum", "Status", "Scope"], [
                [escape(i["doc-id"]), escape(i["section"]), f'<a href="{escape(i["url"])}">{i["errata_id"]}</a>',
                 escape(i["errata_status_code"]), escape(i["effect"])+
                 (' <a href="#location">CON trials</a> · <a href="#forms">ACK and NON trials</a>' if location and i["errata_id"] == "4949" else "")]
                for i in record["items"]],
                 "Scoped errata and fixture impact")+"</section>")
