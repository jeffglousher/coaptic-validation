"""Build or replay a private view of the verified CoAP campaigns and historical ledger."""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
from html import escape
import json
from pathlib import Path
from types import SimpleNamespace

import current_ledger as ledger
import fresh_view as fresh
import receiver_view as receivers
import location_view as locations
import forms_view as forms
import pace_view as paced
import pace_diagnostics as controls
import pace_memory
import deadline_stages
import retention_view
import retry_phase_view as phase_view
import rotation_view as rotations
import boundary_view
import grouped_view
import serial_view
import wait_view
import driver_sources
import provider_examples
import origin_view as origins
import roles_view
import roles_token_view as ext
import token_diagnostic_view as diag_view
import observe_view
import counter_view
import conditional_view as conditional
import link_view as discovery
import link_codec_view
import directory_view as directories_view
import native_view
import echo_view
import response_view
import method_view
import selector_history
import process_view
import independent_view
import edhoc_archive
import edhoc_origins
import sequential_view
import provider_archive
import earlier_host
import lan_display
import network_view
import soak_view
import client_lifetime_view as client_life
import host_attempts
import schedule_comparison
import host_contracts
import host_inventory_view as local_view
import current_explorer as explorer
import errata_review
import case_sources
import requirement_language as language
import source_view
import observe_non_receipt as non_receipt
import current_cli_observe as cli
import current_common as common
import current_features as features
import current_extra as extra
import current_upload as upload
import current_upload_view as upload_view
import current_plug as plug
import current_token_service as tokens
from existing import HERE, PAIRS, need

BASE = HERE/"evidence/windows-20261211/extended"
PIN = "aff8b05ebf8d40473bb74c7c7586d038813475fa0b1ff7e315e3b80c53d15cc1"


def historical():
    data = (BASE/"progress.json").read_bytes().replace(b"\r\n", b"\n")
    need(sha256(data).hexdigest() == PIN, "different historical ledger")
    source = json.loads(data)
    return dict(digest=PIN, **{k: source[k] for k in ("versions", "rows", "servers", "open", "archive_suite", "archive_core")})


def first_adapters(directory, revision):
    raw = (directory/"record.json").read_bytes()
    need(sha256(raw).hexdigest() == "31ad8735f4195f6047cb81c4f0514cf8d3299fc9c57e6e1fdcba46f186e3643a",
         "different original adapter receipt")
    record = json.loads(raw)
    plan, jobs = record["plan"], record["jobs"]
    need(plan["core"] == revision, "different original core")
    for name, job in jobs.items():
        for key in ("list", "run"):
            need(plug.digest(directory/(name+"-"+key+".log")) == job[key]["sha256"], "changed first attempt")
    tokio = features.check_job(directory, "tokio", jobs["tokio"])
    peers = features.check_job(directory, "peers", jobs["peers"])
    need(tokio["failed"] == 1 and peers["passed"] == 37, "different original result")
    return dict(core=revision, suite=plan["suite"], tokio=tokio, peers=peers,
                admission="BLOCKED", reason="Missing Plugtest YAML in the original source export.")


# Do not silently regenerate a smaller report when a failed attempt disappears.
# The original reviewed input list is independent of local absolute paths.
REVIEWED_FILES = {
    "Plugtest": "47e780bf26a85865b722a268b81b04112260a1c9e924ac7bbc4d36cd8a929f45",
    "Features": "b99c3bcc5e3d82d981eaaacdeb85d920e3142b42fe9263b6e22d34cdf1099d83",
    "Cancellation": "9563ae3d2c1fecc5175006489cee64c519402ddcb0a39509cc804bb8fe8a5b32",
    "Token capacity": "c1ce591e53e21e2495dce055f6b049908540c97ac3616c0704f93f1987f83d15",
    "Host adapters": "abda7a7f97817055a6676c750fb2cb7966cc11ecf29222ca7c10e27bdef53690",
    "Earlier host attempt": "31ad8735f4195f6047cb81c4f0514cf8d3299fc9c57e6e1fdcba46f186e3643a",
    "Five stacks": "1751f8f875e330a78e254ec21da7f6ac81f6e8a28ff691157c3f4c1b29e1a3d7",
    "Initial attempt": "0b5c37f10869898cbde0712577cbb3b406524dfae0170741c07a5fd674f31b91",
    "Existing jobs": "5a174ba87a96c186a76f0796dd4f456112af5061ea02c9f43333ba3b0d482702",
    "Atomic uploads": upload.REVIEWED_RECEIPT,
    **roles_view.LINKS,
    **ext.ev.LINKS,
    **diag_view.diag.LINKS,
    **observe_view.ev.LINKS,
    **counter_view.LINKS,
    **conditional.ev.LINKS,
    **discovery.ev.LINKS,
    **directories_view.LINKS,
    **native_view.ev.LINKS,
    **echo_view.LINKS,
    **response_view.ev.LINKS,
    fresh.LABEL: fresh.RESULTS,
    "Clean receipt": fresh.pins.RECEIPT,
    receivers.LABEL: receivers.PIN,
    locations.LABEL: locations.RECEIPT,
    forms.LABEL: forms.PIN,
    origins.LABEL: origins.FINISH,
    "Location build": locations.BUILD,
    **phase_view.ev.LINKS,
    retention_view.LABEL: retention_view.RECEIPT,
    **dict(zip(paced.stats.LABELS, paced.RECEIPTS, strict=True)),
}


def check_roster(plan, links, link_codec=False):
    if (plan["suite"], plan["core"]) in common.REVIEWED:
        expected = REVIEWED_FILES | (link_codec_view.ev.LINKS if link_codec else {})
        need({k: item["sha256"] for k, item in links.items()} == expected,
             "missing or changed reviewed campaign, include all attempts, --uploads, --rebuild, --location, --origin, --roles, --extensions, --observe, --conditional, --discovery, --directories, --native, --echo, --response, --pace, --retention and --phase")


def load(folder, plug_dir, core, receipts=None, uploads=None, rebuild=None, location=None, pace=None, origin=None, roles=None, extensions=None, watch_dir=None, conditional_dir=None, discovery_dir=None, matched_dir=None, native_dir=None, echo_dir=None, response_dir=None, retention_dir=None, phase_dir=None, link_codec_dir=None):
    record, rows = plug.review(plug_dir)
    need((plug_dir/"matrix.md").read_bytes() == plug.render(record, rows).encode(), "changed Plugtest matrix")
    features.verify(folder/"features")
    host = json.loads((folder/"features/record.json").read_bytes())
    revision = host["plan"]["core"]
    prior, adapters = None, None
    if (folder/"adapters").exists():
        prior = first_adapters(folder/"adapters", revision)
    if (folder/"supplement").exists():
        features.verify(folder/"supplement", adapters=True)
        adapters = json.loads((folder/"supplement/record.json").read_bytes())
        for key in ("lock", "system", "machine", "rustc", "cargo", "settings"):
            need(adapters["plan"][key] == host["plan"][key], "different adapter run "+key)
        changed = plug.git(core, "diff", "--name-only", revision, adapters["plan"]["core"]).splitlines()
        need(set(changed) <= {"PLAN.md", "tools/coaptic-tokio/src/tests.rs"}, "different product sources")
        for name, path in adapters["plan"]["directories"].items():
            need(plug.digest(core/path/"Cargo.lock") == adapters["plan"]["tool_locks"][name],
                 "changed host adapter lock")
    token = json.loads((folder/"tokens.json").read_bytes())
    tokens.verify(token, folder/"tokens.jsonl")
    observe = json.loads((folder/"cli.json").read_bytes())
    args = SimpleNamespace(source=folder/"peer", core=core, build_log=folder/"peer.jsonl",
                           libcoap=HERE.parent/"target/interop-stock/Release/peer-libcoap.exe")
    _, proof = cli.identity(args)
    cli.verify(observe, proof)
    need(proof["prepared"]["core"]["commit"] == token["identity"]["core"] == revision,
         "mixed core builds in host tests")
    token_source = common.binding(host["plan"], token["identity"], proof["prepared"]["suite"]["commit"])
    receipts = common.receipts(host["plan"], receipts)
    campaigns = {}
    files = {"Plugtest": plug_dir/"record.json", "Features": folder/"features/record.json",
             "Cancellation": folder/"cli.json", "Token capacity": folder/"tokens.json"}
    if adapters:
        files["Host adapters"] = folder/"supplement/record.json"
    if prior:
        files["Earlier host attempt"] = folder/"adapters/record.json"
    for label, name in (("Five stacks", "common-native"), ("Initial attempt", "common")):
        directory = folder/name
        need(directory.exists() == (name in receipts), "missing or unexpected common attempt")
        if name not in receipts:
            continue
        files[label] = directory/"results.json"
        campaigns[label] = common.review(directory, host["plan"], token["identity"]["binaries"]["default"], receipts[name])
    more = None
    if (folder/"existing-extra").exists():
        more = extra.verify(folder/"existing-extra", core)
        need(adapters and more["plan"]["source"] ==
             [adapters["plan"][k] for k in ("suite", "core")], "different supplemental sources")
        need(more["plan"]["toolchain"] == {k: adapters["plan"][k] for k in ("cargo", "rustc")},
             "different supplemental compilers")
        files["Existing jobs"] = folder/"existing-extra/record.json"
    atomic = None
    if uploads:
        path, digest = uploads
        directory = Path(path)
        atomic = upload.verify(directory, core, digest)
        need(atomic["core"] == (adapters["plan"]["core"] if adapters else revision),
             "different upload core")
        files["Atomic uploads"] = directory/"record.json"
    if location:
        need(rebuild, "Location trials require the clean build")
        directory = location.resolve()
        option_trials = locations.load(rebuild.resolve(), directory)
        additional = forms.load(rebuild.resolve(), directory, option_trials)
        files[forms.LABEL] = directory/"forms-1/record.json"
        files[locations.LABEL] = directory/"trials/record.json"
        files["Location build"] = directory/"build.json"
    if rebuild:
        path = rebuild.resolve()
        first = fresh.join(path, campaigns["Five stacks"], revision)
        campaigns = {fresh.LABEL: first, **campaigns}
        files[fresh.LABEL] = path/"common-native/results.json"
        files["Clean receipt"] = path/"end.json"
        receiver = receivers.live.review(path, first["plan"], receivers.PIN)
        receivers.reviewed(receiver, first["plan"])
        files[receivers.LABEL] = path/"receiver/record.json"
    if roles:
        need(rebuild and atomic, "Clean roles need both the rebuild and earlier atomic evidence")
        root=roles.resolve()
        runs=roles_view.load(rebuild.resolve(),root,atomic)
        files[roles_view.BUILD_LABEL]=root/"build.json"
        files[roles_view.FIRST]=root/"upload-1/record.json"
        files[roles_view.SECOND]=root/"terminal-1/record.json"
    if matched_dir:
        need(rebuild and discovery_dir,"require clean sources and earlier discovery trials")
        proof = json.loads((rebuild/"start.json").read_bytes())["before"]
        matched = {}
        for key,subfolder,label in (("directories","directory-1",directories_view.LABEL),
                                 ("search","search-1",directories_view.SEARCH)):
            directory = matched_dir.resolve()/subfolder
            matched[key] = directories_view.load(key,directory,proof)
            files[label] = directory/"record.json"
            files[label+" plan"] = directory/"plan.json"
    if discovery_dir:
        directories=discovery.ev.load(discovery_dir.resolve())
        files.update(discovery.ev.receipts(discovery_dir.resolve()))
    if conditional_dir:
        workflows=conditional.ev.load(conditional_dir.resolve())
        files.update(conditional.ev.receipts(conditional_dir.resolve()))
    if watch_dir:
        need(roles and rebuild, "Observe needs clean role images")
        watch=observe_view.ev.load(rebuild.resolve(),roles.resolve(),watch_dir.resolve())
        files.update(observe_view.ev.receipts(watch_dir.resolve()))
        counter=counter_view.load(rebuild.resolve(),roles.resolve(),watch_dir.resolve(),watch)
        files.update(counter_view.receipts(watch_dir.resolve()))
    if extensions:
        need(roles and rebuild, "Token images require the original role and clean rebuild folders")
        root=extensions.resolve()
        lengths=ext.ev.load(rebuild.resolve(),roles.resolve(),root,folder/"tokens.json")
        files[ext.ev.CLIENT]=root/"matched/build.json"
        files[ext.BOUNDARY]=roles.resolve()/"lengths-1/record.json"
        files[ext.MATRIX]=root/"pairs-1/record.json"
        diag = diag_view.diag
        diagnostics = diag.load(rebuild.resolve(),roles.resolve(),root,folder/"tokens.json",lengths)
        files[diag.CLIENT]=root/"reset-1/record.json"
        files[diag.DECODE]=root/"codec-1/record.json"
        files[diag.BINARIES]=root/"adapter-2/build.json"
        files[diag.REPEAT]=root/"recheck-1/record.json"
    if origin:
        need(rebuild, "Origin inputs require the clean host build")
        controls = origins.load(origin.resolve(), json.loads((rebuild/"start.json").read_bytes())["before"])
        files[origins.LABEL] = origin/"finish.json"
    if pace:
        need(rebuild, "Paced windows require the clean server proof")
        root = pace.resolve()
        clean = json.loads((rebuild/"start.json").read_bytes())["before"]
        windows = paced.load(root, clean)
        stages = deadline_stages.collect(root,windows)
        for label, directory in zip(paced.stats.LABELS, (root, root/"shifted"), strict=True):
            files[label] = directory/"finish.json"
    if phase_dir:
        phase = phase_view.ev.gather(phase_dir.resolve())
        files.update(phase_view.ev.sources(phase_dir.resolve()))
    if retention_dir:
        need(pace and rebuild, "Retention follow-up requires paced controls and their clean build")
        retention = retention_view.load(retention_dir.resolve(),clean)
        files[retention_view.LABEL] = retention_dir/"finish.json"
    if response_dir:
        need(rebuild is not None,"No-Response requires original clean build")
        proof = json.loads((rebuild/"start.json").read_bytes())["before"]
        response = response_view.ev.load(response_dir,proof,host)
        methods = method_view.ev.collect(host,response)
        contracts = host_contracts.collect(host,methods,response)
        process = process_view.inv.collect(methods,response,historical())
        files[response_view.ev.LABEL] = response_dir/"record.json"
        files[response_view.ev.LABEL+" plan"] = response_dir/"plan.json"
    if echo_dir:
        need(rebuild is not None and location is not None and
             location.resolve() == (rebuild/"location-1").resolve(), "Echo requires the original POST build")
        echo = echo_view.load(rebuild.resolve(),echo_dir.resolve())
        for kind in ("record","capture","plan"):
            files[echo_view.stock.LABEL+" "+kind] = echo_dir/"stock-1/new"/(kind+".json")
        for group,path in (("Echo",echo_dir/"trials"),(echo_view.PILOT,echo_dir/"mode-1/trials"),
                           (echo_view.MODE,echo_dir/"mode-2")):
            for kind in ("plan","record"):
                files[group+" "+kind] = path/(kind+".json")
    if native_dir:
        native = native_view.ev.load(native_dir)
        for key in native_view.ev.ORDER:
            for kind in ("plan", "record"):
                files[f"Native {key} {kind}"] = native_dir/key/(kind+".json")
    if link_codec_dir:
        link_codec = link_codec_view.ev.verify(link_codec_dir.resolve())
        files.update(link_codec_view.ev.receipts(link_codec_dir.resolve()))
    links = {k: dict(url=v.resolve().as_uri(), sha256=plug.digest(v)) for k, v in files.items()}
    check_roster(host["plan"], links, bool(link_codec_dir))
    related = common.local_checks(host["jobs"]["core-all"]["results"], campaigns["Five stacks"])
    if response_dir:
        local_jobs=local_view.inv.collect(folder,links)
        earlier=earlier_host.collect(BASE,PIN,local_jobs)
    return dict(schema="private-coap-view/51", providers=provider_examples.collect(PIN), **({"link_codec":link_codec} if link_codec_dir else {}), **({"phase":phase} if phase_dir else {}), **({"retention":retention} if retention_dir else {}), **(dict(response=response,methods=methods,
                 local_jobs=local_jobs,**earlier,host_packets=host_attempts.proof(files,links,campaigns),
                 contracts=contracts,selectors=selector_history.collect(),process=process,profiles=independent_view.collect(),
                 sequential=sequential_view.collect(BASE,PIN),peer_archive=provider_archive.collect(BASE,PIN),
                 agreement=edhoc_archive.collect(BASE,PIN),october=edhoc_origins.collect()) if response_dir else {}), **({"echo":echo} if echo_dir else {}), **({"native":native} if native_dir else {}), **(matched if matched_dir else {}), **({"discovery":directories} if discovery_dir else {}),
                **({"conditional":workflows} if conditional_dir else {}),
                **({"watch":watch,"counter":counter} if watch_dir else {}),
                **({"extensions":lengths,"diagnostics":diagnostics} if extensions else {}),
                 **({"roles":runs} if roles else {}), **({"origin": controls} if origin else {}), **({"paced": windows,"deadline_stages":stages} if pace else {}),
                 **({"location": option_trials, "forms": additional} if location else {}),
                **({"receiver": receiver} if rebuild else {}), errata=errata_review.expanded(), basis=case_sources.current(),
                language=language.current(), non=non_receipt.reviewed(),
                **({"atomic": atomic} if atomic else {}), existing=more, related=related, common=campaigns, prior=prior,
                token_source=token_source, readiness="PARTIAL", qualification="NOT TESTED",
                historical=historical(), links=links, archive=(BASE/"index.html").as_uri(),
                plug=dict(plan=record["plan"], rows=rows, repeats=record["observe"],
                          jobs={k: dict(passed=len(v["passed"]), failed=v["failed"])
                                for k, v in record["jobs"].items()}),
                host=dict(plan=host["plan"], results={k: {p: v["results"][p] for p in ("passed", "failed")}
                                                     for k, v in host["jobs"].items()}),
                adapters=None if not adapters else
                dict(plan=adapters["plan"], results={
                    k: {p: v["results"][p] for p in ("passed", "failed")} for k, v in adapters["jobs"].items()}),
                observe=[dict(arm=x["arm"], **x["result"]) for x in observe["rows"]],
                tokens=token["verdicts"])


def txt(value):
    return escape(str(value))


def verdict(status, detail="", *, context=""):
    body = f'<strong data-grade="{txt(status)}">{txt(status)}</strong>'
    name = f'<span class="sr">{txt(context)} · </span>' if context else ""
    return f"<details><summary>{name}{body}</summary>{txt(detail)}</details>" if detail else body


def table(headers, rows, caption=None):
    caption = txt(caption or " · ".join(headers))
    body = []
    for row in rows:
        need(len(row) == len(headers), "wrong table width")
        cells = "".join(f"<td>{value}</td>" for value in row[1:])
        body.append(f'<tr><th scope="row">{row[0]}</th>{cells}</tr>')
    return (f'<div class="scroll" role="region" aria-label="{caption}" tabindex="0"><table>'
            f'<caption>{caption}</caption><thead><tr>'+"".join(f'<th scope="col">{txt(h)}</th>' for h in headers)
            +"</tr></thead><tbody>"+"".join(body)+"</tbody></table></div>")


def common_table(trial, label="Common", basis=None):
    grid = defaultdict(dict)
    for r in trial["rows"]:
        key = (r["case"], ledger.case_role(r["case"],r["role"]), r["server"])
        rule = trial["rules"][r["case"]]
        info = [rule["expect"], rule["level"], "Original · "+(rule["rfc"] or "Fixture control"),
                *source_view.detail(basis, r["case"]), r["reason"]]
        if r["status"] == "FAIL":
            info += ["Client sent Block2 M=1. Server behavior is ungraded."]
        if r["loss"]:
            info += ["Loss injection "+r["loss"]]
        info += [str(r["datagrams"])+" datagrams", "results.json#/results/"+str(r["index"])]
        for actor in (r["actor"], r["server"]):
            if actor:
                image = trial["images"][actor]
                info.append(ledger.joined([actor, image["version"], image.get("sha256"), image.get("configuration")]))
        participant = r["actor"]+(" client to "+r["server"]+" server" if r["server"] else " "+r["role"])
        grid[key][r["actor"]] = verdict(r["status"], "\n".join([label, *info]),
                                        context=" · ".join([label, r["case"], participant]))
    actors = list(trial["images"])
    heading = ["Case · role or destination"]+[txt(k)+" "+txt(trial["images"][k]["version"]) for k in actors]
    return table(heading, [[txt(case)+"<small>"+txt(("→ "+dest) if dest else role)+"</small>",
                            *[cells.get(actor, "—") for actor in actors]]
                           for (case, role, dest), cells in grid.items()], label+" · endpoints and local derivations")


def related_tests(checks):
    rows = []
    for row in checks:
        names = [verdict(item["status"], row["target"]+" · "+item["name"]) for item in row["tests"]]
        rows.append([txt(row["case"]), txt(row["scope"]), "".join(names) or verdict(row["status"]),
                     txt(row["directions"]), verdict("NOT TESTED", row["pending"])])
    return ('<h3>Coaptic tests related to pending comparisons</h3>'
            '<p>Each local grade expands to the exact test and executable from the all-feature run. '
            'The last two columns refer only to the common five-stack schedule. '
            'Separate Plugtest and historical runs retain their own results.</p>'+
            table(["Requirement", "Local coverage and limits", "Local tests", "Open directions", "Common run"], rows))


def common_section(doc):
    output = ['<section id="live"><h2>Five stacks · current UDP loopback</h2>',
              '<p>The earlier attempts identify four prebuilt peers by version and hash. Only Coaptic also had '
              'a matching release build transcript. No performance ranking follows from these results.</p>']
    if fresh.LABEL in doc["common"]:
        output.append(fresh.directions(doc["common"][fresh.LABEL], table, verdict, doc["basis"]))
        output.append(receivers.render(doc["receiver"], table, verdict))
    for i, (label, trial) in enumerate(doc["common"].items()):
        counts = " · ".join(str(n)+" "+txt(k) for k,n in trial["counts"].items())
        if i:
            output.append("<details><summary>Earlier attempt · "+txt(label)+" · "+counts+"</summary>")
        output.append("<h3>"+txt(label)+" · "+txt(trial["generated"])+"</h3>")
        if not i:
            output.append("<p>"+counts+"</p>")
        if trial["counts"].get("FAIL"):
            output.append("<p>The Go client set M on its second Block2 request. "
                          "Those failures occurred before any scheduled loss. "
                          "They establish neither server failure nor recovery behavior.</p>")
        plan = trial.get("plan", doc["host"]["plan"])
        output.append(f'<p>Coaptic {txt(plan["core"])} · validation {txt(plan["suite"])}</p>')
        output.append("<p>In this case table, the columns identify the endpoint under test or the client "
                      "in a pair. Arrows in the row labels point to servers. A dash marks an unscheduled "
                      "self-pair. Expand a grade for the requirement and packet index.</p>")
        output.append(common_table(trial, label, doc["basis"]))
        if i:
            output.append("</details>")
    return "".join(output)+"</section>"


def history_table(data):
    grid = defaultdict(lambda: defaultdict(list))
    for row in data["rows"]:
        key = row["scheduled"], row["case"], ledger.case_role(row["case"],row["role"])
        target = " → "+row["server"] if row["server"] else ""
        rfc = row["rfc"] or "Fixture control"
        if isinstance(rfc, list):
            rfc = ", ".join(rfc)
        info = row["requirement"]+" · "+rfc+" · "+str(row["obligation"])
        for trial in row["trials"]:
            info += "\n"+ledger.joined([trial[k] for k in ("profile", "status", "reason", "evidence")]
                                        + [trial.get("suite"), trial.get("coaptic_core")])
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
        for metric in ("n", "misses", "hz", "scheduled", "p50", "p95", "p99", "jitter", "server_cpu",
                       "zeros", "driver_cpu", "idle", "server_cycles", "driver_cycles", "rss", "private"):
            line = [txt(row["name"])+" · "+txt(profile)+"<br>"+txt(header["metrics"][metric])+
                    f'<small>{row["sockets"]} sockets · {row["groups_hz"]} groups/s · {txt(row["limits"])}</small>']
            for actor in data["versions"]:
                values = actors[actor]["values"][metric]
                cell = txt(values[0])
                if len(values) == 3:
                    cell += f"<small>{txt(values[1])} – {txt(values[2])}</small>"
                raw = actors[actor]["windows"]
                details = " · ".join(f'#{w["index"]} {w[metric]}' for w in raw if metric in w)
                if metric in ("server_cpu", "driver_cpu", "idle"):
                    ticks = actors[actor]["values"]["ticks"][metric]
                    above = sum(t >= header["minimum_ticks"] for t in ticks)
                    if above < len(ticks):
                        cell = '<strong class="low">Unresolved</strong><br>'+cell
                    cell += f'<small>{above}/{len(ticks)} at floor</small>'
                    details += " · ticks "+", ".join(map(str, ticks))
                if details:
                    cell = f'<details><summary>{cell}<span class="sr"> · {txt(actor)} · {txt(profile)} · {txt(metric)}</span></summary>{txt(details)}</details>'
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
[data-grade="MISSED DEADLINE"]{color:#7c3700;background:#fff1cb}
[data-grade="FAIL"]{color:#ad251e}[data-grade="PASS"]{color:#00694d}[data-grade="PARTIAL"]{color:#945000}
.memory-series svg{display:block;max-width:100%;height:auto}.memory-series ol{padding-left:1.5rem}.memory-series li{margin-bottom:.55rem}
summary{cursor:pointer}details[open]{white-space:pre-line;min-width:230px;overflow-wrap:anywhere}
hr{border:0;border-top:1px solid #edf1f2}code{overflow-wrap:anywhere}section{scroll-margin-top:82px}
@media(max-width:650px){body{padding:8px}nav{position:static}td,th{padding:6px}td:first-child{overflow-wrap:anywhere}}
caption{text-align:left;font-weight:650;padding:.5rem;background:#eff7f7}
tbody th{top:auto;z-index:1}tbody th:first-child{z-index:1}thead th:first-child{z-index:3}
td:first-child,th:first-child{max-width:24vw;overflow-wrap:anywhere}
:focus-visible{outline:3px solid #ab5500;outline-offset:2px}
.sr{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%);white-space:nowrap}
#local-roster ul{margin:0;padding:0;list-style:none}#local-roster li{margin-bottom:.6em}
#local-roster th,#local-roster td{overflow-wrap:anywhere}#local-roster td:last-child{min-width:270px}
#local :target{scroll-margin-top:110px;outline:2px solid #ab5500}
#trials dl{white-space:normal}dt{font-weight:700}dd{margin:0 0 .6rem;overflow-wrap:anywhere}
fieldset{border:1px solid #9bb2bc}.fields{display:grid;gap:.6rem;grid-template-columns:repeat(auto-fit,minmax(min(100%,205px),1fr))}
label{display:grid;gap:4px;min-width:0}select,input,button{font:inherit;max-width:100%;box-sizing:border-box}
button{background:#005969;color:#fff;cursor:pointer;border:0;padding:.5rem;align-self:end}
.low{color:#874000}summary:hover{text-decoration:underline}
[data-grade]{padding:1px 4px;border-radius:3px}[data-grade="PASS"]{background:#def5e9}
[data-grade="FAIL"]{background:#fee3dc}[data-grade="NOT TESTED"]{background:#e9eef1}
nav{line-height:2}nav a:focus-visible{outline-color:white}
@media(max-width:900px){nav{position:static}tbody th:first-child,thead th:first-child{position:static;min-width:95px}}
"""
def earlier_adapters(prior):
    if not prior:
        return ""
    return (f'<h3>Original host attempt · {prior["core"][:12]} / {prior["suite"][:12]}</h3>'+
            table(["Test", "Result", "Evidence"], [
                ["Tokio", verdict("FAIL"), "12 passed. The occupied Block1 pool returned 4.13. "
                 "The original test expected 4.08. The rerun changes the test and adds wire checks."],
                ["Peer packages", verdict("PASS"), "37 named results recovered from the original logs after "
                 "checking the child server startup output."],
                ["Admission", verdict(prior["admission"]), txt(prior["reason"])]]))


def adapter_table(adapters):
    if adapters is None:
        return "<h3>Separate Cargo workspaces</h3>"+verdict("NOT TESTED")
    return ('<h3>Separate Cargo workspaces</h3>'
            f'<p>Core {adapters["plan"]["core"][:12]} · validation {adapters["plan"]["suite"][:12]}. '
            f'Peer and admission tests use validation {adapters["plan"]["prepared"]["suite"]["commit"][:12]}. '
            'Host only. Embassy uses the host driver. Admission runs in memory.</p>'+
            table(["Adapter","Passed","Failed","Result"],
                  [[txt(k), v["passed"], v["failed"], verdict("FAIL" if v["failed"] else "PASS")]
                   for k,v in adapters["results"].items()]))


def existing_table(record):
    if not record:
        return "<h3>Other existing jobs</h3>"+verdict("NOT TESTED")
    suite, core = record["plan"]["source"]
    labels = {"durable": "Durable-host tests", "final-flight": "DTLS final flight",
              "record-policy": "DTLS record policy", "dogfood": "Unprotected App counters",
              "dogfood-oscore": "App counters with OSCORE enabled"}
    rows = []
    for name, job in record["jobs"].items():
        result = job["result"]
        detail = "\n".join(["Failed · "+k for k in result["failed"]]+result["passed"])
        rows.append([txt(labels[name]), len(result["passed"]), len(result["failed"]),
                     verdict("FAIL" if job["exit"] else "PASS", detail)])
    return ('<h3>Other existing jobs</h3>'
            f'<p>Core {core[:12]} · validation {suite[:12]}. The durable job runs unfiltered. '
            'DTLS rows select two vendor test groups. Each App row checks a two-iteration counter baseline. '
            'Only eight of the 25 series in the OSCORE-enabled job use protection. Wall timings are diagnostic only.</p>'+
            table(["Job", "Passed", "Failed", "Result"], rows))


def non_table(record):
    p = record["policy"]
    pilot = record["pilot"]
    items = []
    for i, row in enumerate(record["rows"]):
        seq = row["result"].get("serials", [])
        role = "Pair" if "wire" not in (row["client"], row["server"]) else "Wire control"
        times = [item["ns"] for item in row["packets"][1:]]
        gaps = ", ".join(f"{(b-a)/1e9:.3f}" for a,b in zip(times, times[1:]))
        info = f'{row["result"]["reason"]}\n{p["oracle"]}\n#/non/rows/{i}'
        items.append([txt(row["client"])+" → "+txt(row["server"]), role,
                      verdict(row["result"]["status"], info), ", ".join(map(str,seq)),
                      gaps, row["result"].get("deliveries") or "Wire only"])
    return ('<h3>Separate NON Observe checks · libcoap 4.3.5 and aiocoap 0.4.16</h3>'
            f'<p>{txt(p["profile"])} {txt(p["expected"])} {txt(p["limits"])}</p>'
            f'<p>Validation {record["identity"]["suite"][:12]} · libcoap {record["identity"]["stock"][:12]}. '
            'The native client checks include callback receipts. The reference sender tests wraparound. '
            'The 177 App directions above keep their original grades.</p>'+
            table(["Client → server", "Scope", "Result", "Observe serials", "Update gaps · s", "Deliveries"],
                  items, "TD_COAP_OBS_02 · separate five-second schedule")+
            f'<details><summary>Earlier diagnostic at {pilot["suite"][:12]}</summary>'
            f'{txt(pilot["limit"])}\nSHA-256 {pilot["sha256"]}</details>')


def render(doc, events=None, diagnostics=None, memory=None, compared=None):
    if events is None:
        events = ledger.rows(doc)
    if compared is None and "host_packets" in doc:
        compared=schedule_comparison.compare(doc,events)
    atomic = doc.get("atomic")
    extra_link = '<a href="#uploads">Uploads</a>' if atomic else ""
    h = doc["historical"]
    p = doc["plug"]
    host = doc["host"]
    links = " · ".join(f'<a href="{txt(item["url"])}">{txt(label)}</a>' for label, item in doc["links"].items())
    current = common_section(doc)
    if atomic:
        current += upload_view.render(atomic, txt, verdict, table)
    parts = ['<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">',
             '<title>CoAP validation · Private comparison</title><style>'+STYLE+controls.STYLE+'</style><body>',
             '<h1>CoAP validation</h1>',
             f'<p>Suite <b>{doc["readiness"]}</b> · Coaptic qualification <b>{doc["qualification"]}</b> · Private evidence</p>',
             '<nav aria-label="Report sections"><a href="#trials">Find a trial</a><a href="#gaps">Gaps</a>'
             '<a href="#plug">Plugtest</a><a href="#host">Host</a><a href="#live">Five stacks</a>'
             +('<a href="#profiles">Earlier fixtures</a><a href="#agreement">EDHOC archive</a><a href="#sequential">Sequential EDHOC</a><a href="#provider-exchanges">Provider exchanges</a><a href="#earlier-host">Earlier host</a><a href="#storage">Block2 storage</a><a href="#lan">Physical LAN</a><a href="#fault-grid">Loopback faults</a><a href="#lifetime">Reuse and soak</a><a href="#long-clients">Long-running clients</a><a href="#schedule">Attempts</a><a href="#october">Original EDHOC controls</a><a href="#process">Process inventory</a><a href="#relay">Loss and repeats</a>' if "process" in doc else "")
             +('<a href="#local">Named tests</a><a href="#contracts">Contracts</a><a href="#selectors">Observe selectors</a>' if "contracts" in doc else "")
             +('<a href="#methods">Methods</a>' if "methods" in doc else "")
             +('<a href="#response">No-Response</a>' if 'response' in doc else '')
             +('<a href="#echo">Echo clients</a>' if 'echo' in doc else '')
             +('<a href="#native">Native Q-Block and OSCORE</a>' if 'native' in doc else '')
             +('<a href="#directories">Discovery by server</a>' if "directories" in doc else "")
             +('<a href="#discovery">Discovery</a>' if "discovery" in doc else "")
             +('<a href="#link-codec">Link decoders</a>' if "link_codec" in doc else "")
             +('<a href="#conditional">Conditional exchanges</a>' if "conditional" in doc else "")
             +('<a href="#counter">IDs and capacity</a>' if "counter" in doc else "")
             +('<a href="#observe">Observe pairs</a>' if "watch" in doc else "")
             +('<a href="#diagnostics">Reset and codec</a>' if "diagnostics" in doc else "")
             +('<a href="#extensions">Token lengths</a>' if "extensions" in doc else "")
             +('<a href="#roles">Clean PUT and tags</a>' if "roles" in doc else "")
             +('<a href="#origin">Origin controls</a>' if 'origin' in doc else '')
             +('<a href="#controls">Repeat variation</a><a href="#paced">Paced GET</a><a href="#memory">Memory</a>' if "paced" in doc else "")
             +('<a href="#providers">Package examples</a>' if "providers" in doc else "")
             +('<a href="#boundaries">State and tokens</a>' if "boundaries" in doc else "")
             +('<a href="#driver-inputs">Driver inputs</a>' if "driver_inputs" in doc else "")
             +('<a href="#adapter-wait">Server wait</a>' if "adapter_wait" in doc else "")
             +('<a href="#early-serial">Earlier serial</a>' if "early_serial" in doc else "")
             +('<a href="#group-width">Concurrent reads</a>' if "groups" in doc else "")
             +('<a href="#host-rotations">Native timing</a>' if "rotations" in doc else "")
             +('<a href="#retry-offset">Retry offsets</a>' if "phase" in doc else "")
             +('<a href="#retention">Quiet interval</a>' if "retention" in doc else "")
             +('<a href="#deadlines">Late replies</a>' if "deadline_stages" in doc else "")+extra_link+'<a href="#five">History</a><a href="#timing">Benchmarks</a>'
             +('<a href="#location">Location CON</a><a href="#forms">ACK and NON</a>' if "location" in doc else "")+
             '<a href="#sources">Sources</a><a href="#source-blocks">Review links</a><a href="#standards">Errata</a></nav>',
             '<p><a href="matrix.md">Summary</a> · <a href="matrix.json">Canonical JSON</a> · '
             '<a href="trials.csv">Trials CSV</a> · <a href="windows.csv">Windows CSV</a> · <a href="errata.csv">Errata CSV</a></p>',
             f'<details><summary>Private source records</summary>{links} · '
             f'<a href="{txt(doc["archive"])}">Full historical evidence</a></details>',
             explorer.explorer(events), explorer.gaps(doc, table),
             schedule_comparison.render(doc,compared,table) if compared is not None else "",
             ext.render(doc["extensions"], table, verdict) if "extensions" in doc else "",
             edhoc_origins.render(doc["october"],table) if "october" in doc else "",
             earlier_host.render(doc,table) if "earlier_host" in doc else "",
             lan_display.render(doc["lan"],table) if "lan" in doc else "",
             network_view.render(doc["network"],table) if "network" in doc else "",
             soak_view.render(doc["lifetime"],table) if "lifetime" in doc else "",
             boundary_view.render(doc["boundaries"],table) if "boundaries" in doc else "",
             client_life.render(doc,table) if "client_lifetime" in doc else "",
             provider_archive.render(doc["peer_archive"],table) if "peer_archive" in doc else "",
             sequential_view.render(doc["sequential"],table) if "sequential" in doc else "",
             edhoc_archive.render(doc["agreement"],table) if "agreement" in doc else "",
             independent_view.render(doc["profiles"],table) if "profiles" in doc else "",
             process_view.render(doc["process"],table) if "process" in doc else "",
             process_view.separate.render(doc["process"],table) if "process" in doc else "",
             process_view.cap_view.render(doc["process"],table) if "process" in doc else "",
             process_view.q_view.render(doc["process"],table) if "process" in doc else "",
             process_view.dtls_view.render(doc["process"],table) if "process" in doc else "",
             process_view.protected_view.render(doc["process"],table) if "process" in doc else "",
             process_view.inv.uploads.render(doc["process"],table) if "process" in doc else "",
             process_view.inv.relay.render(doc["process"]["reliability"],table) if "process" in doc else "",
             local_view.render(doc,table) if "local_jobs" in doc else "",
             host_contracts.render(doc,table) if "contracts" in doc else "",
             selector_history.render(doc["selectors"],table) if "selectors" in doc else "",
             method_view.render(doc["methods"],table) if "methods" in doc else "",
             response_view.render(doc["response"],table) if "response" in doc else "",
             echo_view.render(doc["echo"],table,verdict) if "echo" in doc else "",
             native_view.render(doc["native"],table,verdict) if "native" in doc else "",
             directories_view.render(doc["directories"],doc["search"],table,verdict) if "directories" in doc else "",
             discovery.render(doc["discovery"],table,verdict) if "discovery" in doc else "",
             link_codec_view.render(doc["link_codec"],table,verdict) if "link_codec" in doc else "",
             conditional.render(doc["conditional"],table,verdict) if "conditional" in doc else "",
             counter_view.render(doc["counter"],table,verdict) if "counter" in doc else "",
             observe_view.render(doc["watch"],table,verdict) if "watch" in doc else "",
             diag_view.render(doc["diagnostics"], table, verdict) if "diagnostics" in doc else "",
             roles_view.render(doc["roles"], doc["atomic"], table, verdict) if "roles" in doc else "",
             origins.render(doc["origin"], table, verdict) if "origin" in doc else "",
             controls.render(diagnostics or controls.analyze(doc["paced"]), table) if "paced" in doc else "",
             paced.render(doc["paced"], table) if "paced" in doc else "",
             pace_memory.render(memory or pace_memory.analyze(doc["paced"]), table) if "paced" in doc else "",
             provider_examples.render(doc["providers"],table,verdict) if "providers" in doc else "",
             driver_sources.render(doc["driver_inputs"],table) if "driver_inputs" in doc else "",
             wait_view.render(doc["adapter_wait"],table) if "adapter_wait" in doc else "",
             serial_view.render(doc["early_serial"],table) if "early_serial" in doc else "",
             grouped_view.render(doc["groups"],table) if "groups" in doc else "",
             rotations.render(doc["rotations"],table) if "rotations" in doc else "",
             phase_view.render(doc["phase"],table) if "phase" in doc else "",
             retention_view.render(doc["retention"],table) if "retention" in doc else "",
             deadline_stages.render(doc,table) if "deadline_stages" in doc else "",
             locations.render(doc["location"], table, verdict) if "location" in doc else "",
             forms.render(doc["forms"], doc["basis"], table, verdict) if "forms" in doc else "",
             '<section id="plug"><h2>CoAP#4 · Windows loopback</h2>',
             f'<p>Core {p["plan"]["core"][:12]} · validation {p["plan"]["suite"][:12]} · coap-rs 0.28.1. '
             'Engine assertions run in memory. Self-pairs are controls. DTLS uses the shared adapter.</p>']
    counts = Counter(s for r in p["rows"] if r["group"] != "6LoWPAN" for s,_ in r["cells"][1:])
    parts += ["<p>"+" · ".join(f"{v} {k}" for k,v in sorted(counts.items()))+
              " across 177 App directions. The <a href='#lowpan'>29 link-layer scenarios</a> remain separate. Expand grades for details.</p>",
              ('<p>'+txt(discovery.HISTORY)+' <a href="#discovery">Discovery profiles</a>.</p>' if "discovery" in doc else ""),
              ('<p>CORE_20–23 retain their archived verdicts. '+txt(conditional.HISTORY)+" "+
               txt(conditional.YAML)+' <a href="#conditional">See separate captures</a>.</p>' if "conditional" in doc else ""),
              table(["Case","Engine", *PAIRS],
                    [[txt(r["id"])+"<small>"+txt(r["objective"])+"</small>",
                      *[verdict(s, why) for s,why in r["cells"]]] for r in p["rows"]]),
              '<p>'+txt(p["repeats"]["limits"])+'</p>',
              table(["Observe", "Run", "Exchange", "Wire", "Deliveries"],
                    [[txt(r["case"]), txt(r["arm"]), verdict(r["status"], r.get("limitation") or r["reason"]),
                      txt(r["wire"]), txt(r.get("deliveries","—"))] for r in p["repeats"]["rows"]]),
              non_table(doc['non']), '</section><section id="host"><h2>Coaptic host checks</h2>',
              f'<p>Core {host["plan"]["core"][:12]} · validation {host["plan"]["suite"][:12]}. '
              'Feature runs overlap. Each list was checked against its executable. No filters or ignored tests.</p>',
              table(["Profile","Passed","Failed","Result"],
                    [[txt(k),v["passed"],v["failed"],verdict("FAIL" if v["failed"] else "PASS")]
                     for k,v in host["results"].items()]),
              adapter_table(doc["adapters"]), earlier_adapters(doc["prior"]),
              existing_table(doc["existing"]),
              '<h3>Observe cancellation and token capacity</h3>',
              f'<p>Server builds {doc["token_source"]["adapter"][:12]} · token observer '
              f'{doc["token_source"]["observer"][:12]}. Both revisions have the same adapter tree.</p>',
              table(["Client → server","Fixture","Result"],
                    [["Coaptic → "+txt(x["arm"]), "Cancel, wait, register again", verdict(x["status"], x.get("reason") or "Delivered "+str(x.get("delivered","—")))]
                     for x in doc["observe"]]+
                    [["Wire fixture → "+txt(k), "Declared capacity · discovery "+verdict(x.get("discovery","BLOCKED")),
                      verdict(x["status"],x.get("reason") or " · ".join(str(c["length"])+" B "+c["actual"]
                                                               for c in x.get("checks", [])))] for k,x in doc["tokens"].items()]),
              related_tests(doc['related']),'</section>',current,'<section id="five"><h2>Five stacks · historical schedule</h2>',
              '<p>370 original obligations and 113 additional profiles across multiple revisions. '
              'Pair cells name the destination. A dash means no scheduled comparison here. '
              'Expand a grade for requirements and evidence pointers. Current results do not replace earlier losses.</p>',
              history_table(h),'</section><section id="timing"><h2>Five-server measurements · historical</h2>',
              f'<p>Core {h["servers"]["core"][:12]} · validation {h["servers"]["suite"][:12]}. '
              'Unprotected UDP loopback. Five rotations. Median and range for distributions. Work and misses are totals. '
              'One-second loads include adapter cost. CPU below timer resolution can read zero. '
              'Service guarantees differ, so these measurements do not establish a ranking.</p>',
              '<p>Each CPU window needs at least 20 ticks. Expand a reading for its five samples in '
              'window order. A recorded zero can conceal real work.</p>',
              performance(h), '</section>', source_view.render(doc, table), explorer.standards(doc["errata"], table, "location" in doc, "process" in doc),
              '<script>'+explorer.FILTER+'</script></body></html>']
    return "\n".join(parts)+"\n"


def exports(saved):
    source_view.check(saved)
    language.check(saved["language"])
    extra = {"requirements.csv": ledger.csv_text(list(language.records(saved["language"])))}
    extra["lowpan-steps.csv"] = ledger.csv_text(list(source_view.link_steps(saved)))
    extra["lowpan.csv"] = ledger.csv_text(list(source_view.link_rows(saved)))
    extra["passages.csv"] = ledger.csv_text(saved["language"]["context"])
    need(saved["basis"]["originals"]["RFC9668"]["sha256"]==saved["language"]["example"]["rfc_sha256"],
         "different source for the combined request")
    extra["combined-example.csv"] = ledger.csv_text([saved["language"]["example"]])
    extra["source-blocks.csv"] = ledger.csv_text(list(language.source_blocks.rows(saved["language"])))
    if "extensions" in saved:
        data=saved["extensions"]
        ext.ev.check(data)
        need(set(ext.MARKERS+ext.PROBE+ext.REFUSAL+["7252-1958-1"]) <= saved["language"]["readings"].keys(),
             "missing token requirements")
        extra["tokens.csv"]=ledger.csv_text(list(ext.export(data)))
        extra["token-coverage.csv"]=ledger.csv_text(list(ext.coverage(data)))
    if "response" in saved:
        response = saved["response"]
        response_view.ev.check(response)
        need(set(response_view.MARKERS) <= saved["language"]["readings"].keys() and
             {237,251,318,343,362}<={p["first"] for p in saved["language"]["context"]
                                     if p["section"].startswith("7967/")},"missing No-Response readings")
        need(saved["links"]["Features"]["sha256"]==response_view.ev.FEATURES and
             saved["host"]["plan"]["core"]==response["acquisition"]["plan"]["servers"]["core"],
             "different local feature evidence")
        method_view.ev.check(saved["methods"],response)
        need(set(method_view.MARKERS)<=saved["language"]["readings"].keys(),"missing method clauses")
        host_contracts.check(saved["contracts"],saved["methods"],response)
        local_view.inv.check(saved)
        extra["local-tests.csv"] = ledger.csv_text(list(local_view.inv.roster(saved)))
        extra["local-units.csv"] = ledger.csv_text(list(local_view.inv.receipts(saved["local_jobs"])))
        need(response_view.ev.digest(saved["selectors"])==response_view.ev.digest(selector_history.collect()),
             "different Observe selection history")
        process = saved["process"]
        process_view.inv.check(process,saved["methods"],response,saved["historical"])
        need(response_view.ev.digest(saved["profiles"])==response_view.ev.digest(independent_view.collect()),
             "different independent profile history")
        need(set(process_view.inv.relay.MARKERS+process_view.inv.uploads.MARKERS+process_view.separate.MARKERS+process_view.cap_view.MARKERS+process_view.q_view.MARKERS+process_view.dtls_view.MARKERS+process_view.dtls_view.CONTROL
                 +process_view.protected_view.REFS[1:]+process_view.protected_view.INNER+process_view.protected_view.QREFS
                 +process_view.protected_view.ADDITIONAL+["8613-2030-1","7959-745-1","7959-656-1","7252-1167-1","7252-1196-1"]+["7641-597-1","7252-2662-1"])<=saved["language"]["readings"].keys()
             and any(p["section"]=="7959/3.4" and p["first"]==1527 for p in saved["language"]["context"]),
             "missing process or selector requirements")
        earlier_host.check(saved,BASE,PIN)
        extra.update(boundary_view.exports(saved["boundaries"],ledger.csv_text,saved["language"]["readings"]))
        extra.update(soak_view.exports(saved["lifetime"],ledger.csv_text))
        extra.update(client_life.exports(saved,ledger.csv_text))
        extra.update(lan_display.lan.exports(saved["lan"],ledger.csv_text))
        extra.update(network_view.net.exports(saved["network"],ledger.csv_text))
        peer_data=saved["peer_archive"]
        provider_archive.check(peer_data,BASE,PIN,saved["historical"])
        extra["provider-exchanges.csv"]=ledger.csv_text(list(provider_archive.exports(peer_data)))
        extra["provider-samples.csv"]=ledger.csv_text(list(provider_archive.sample_rows(peer_data)))
        sequential=saved["sequential"]
        sequential_view.check(sequential,BASE,PIN,saved["language"])
        extra["first-put.csv"]=ledger.csv_text(list(sequential_view.samples(sequential)))
        extra["first-put-controls.csv"]=ledger.csv_text(sequential["controls"])
        extra["optional-mapping.csv"]=ledger.csv_text(list(sequential_view.direct_rows(sequential)))
        extra["sequential-packets.csv"]=ledger.csv_text(list(sequential_view.packets(sequential)))
        edhoc_archive.check(saved["agreement"],BASE,PIN)
        for data in (saved["agreement"], saved["october"]):
            for row in data["rows"]:
                if row["inputs"] is not None:
                    refs = edhoc_archive.positions(data["runs"][row["run"]]["kind"],row["inputs"])
                    need(set(refs) <= saved["language"]["readings"].keys(),
                         "missing EDHOC readings")
        edhoc_origins.check(saved["october"],saved["agreement"],saved["profiles"])
        extra["october.csv"] = ledger.csv_text(list(edhoc_origins.export(saved["october"])))
        extra["october-builds.csv"] = ledger.csv_text(list(edhoc_origins.manifest(saved["october"])))
        extra["agreement.csv"] = ledger.csv_text(list(edhoc_archive.export(saved["agreement"])))
        extra["process.csv"] = ledger.csv_text(list(process_view.inventory(process)))
        extra["process-uploads.csv"] = ledger.csv_text(list(process_view.inv.uploads.export(process)))
        extra["separate.csv"] = ledger.csv_text(list(process_view.separate.export(process)))
        extra["cap.csv"] = ledger.csv_text(list(process_view.cap_view.export(process)))
        extra["qloss.csv"] = ledger.csv_text(list(process_view.q_view.export(process)))
        extra["dtls.csv"] = ledger.csv_text(list(process_view.dtls_view.export(process)))
        tls = process["dtls"]["references"]
        extra["tls-passages.csv"] = ledger.csv_text(tls["passages"])
        extra["tls-errata.csv"] = ledger.csv_text(tls["errata"]["items"])
        extra["protected.csv"] = ledger.csv_text(list(process_view.protected_view.export(process)))
        extra["serial.csv"] = ledger.csv_text(list(process_view.samples(process)))
        extra["process-gaps.csv"] = ledger.csv_text(list(process_view.gaps(process)))
        extra["relay.csv"] = ledger.csv_text(list(process_view.inv.relay.export(process["reliability"])))
        extra["contracts.csv"] = ledger.csv_text(list(host_contracts.export(saved)))
        extra["methods.csv"] = ledger.csv_text(list(method_view.export(saved["methods"])))
        extra["responses.csv"] = ledger.csv_text(list(response_view.export(response)))
    if "echo" in saved:
        echo_view.check(saved["echo"])
        need(set(echo_view.MARKERS + echo_view.MODE_REFS[1:3]) <= saved["language"]["readings"].keys(),"missing Echo readings")
        extra["echo.csv"] = ledger.csv_text(list(echo_view.export(saved["echo"])))
    if "native" in saved:
        native_view.ev.check(saved["native"])
        need(set(native_view.MARKERS+["9177-605-1","9177-846-1","9177-862-1"]) <= saved["language"]["readings"].keys(), "missing RFC 9177 metadata requirements")
        extra["native.csv"] = ledger.csv_text(list(native_view.export(saved["native"])))
    if "directories" in saved or "search" in saved:
        directories_view.check_join(saved["directories"],saved["search"])
        need(set(directories_view.REFS)<=saved["language"]["readings"].keys(),"missing discovery markers")
        need({529,1637,1687}<={p["first"] for p in saved["language"]["context"] if p["section"].startswith("7959/")},
             "missing size or termination requirements")
        for key in directories_view.JOBS:
            extra[key+".csv"]=ledger.csv_text(list(directories_view.export(key,saved[key])))
    if "discovery" in saved:
        data=saved["discovery"]
        discovery.ev.check(data)
        need(set(discovery.MARKERS)<=saved["language"]["readings"].keys(),"missing discovery requirements")
        need({374,630}<={p["first"] for p in saved["language"]["context"] if p["section"].startswith("6690/")},
             "missing typed or search grammar")
        extra["discovery.csv"]=ledger.csv_text(list(discovery.export(data)))
        extra["compact.csv"]=ledger.csv_text(list(discovery.compact_export(data)))
    if "conditional" in saved:
        conditional.ev.check(saved["conditional"])
        need(all(set(conditional.positions(n)) <= saved["language"]["readings"].keys()
                 for n in conditional.CASES),"missing conditional requirements")
        need(any(p["section"]=="7252/5.10.4" and (p["first"],p["last"])==(3054,3064)
                 for p in saved["language"]["context"]),"missing available-format requirement")
        extra["conditional.csv"]=ledger.csv_text(list(conditional.export(saved["conditional"])))
    if "watch" in saved:
        data=saved["watch"]
        observe_view.ev.check(data)
        need(set(observe_view.CLIENT_MARKERS+observe_view.SERVER_MARKERS) <= saved["language"]["readings"].keys(),
             "missing Observe requirements")
        extra["observe.csv"]=ledger.csv_text(list(observe_view.export(data)))
        counter_view.check(saved["counter"],data)
        need(all(k in saved["language"]["readings"] for refs in counter_view.REFS.values() for k in refs),
             "unmapped server diagnostic references")
        extra["counter.csv"]=ledger.csv_text(list(counter_view.export(saved["counter"])))
    if "diagnostics" in saved:
        data=saved["diagnostics"]
        diag_view.diag.check(data,saved["extensions"])
        need(set(diag_view.MARKERS) <= saved["language"]["readings"].keys(),"missing matching requirements")
        extra["token-rechecks.csv"]=ledger.csv_text(list(diag_view.export(data)))
        extra["codec.csv"]=ledger.csv_text(list(diag_view.diag.routes(data,saved["extensions"]["directions"])))
    if "roles" in saved:
        roles_view.check(saved["roles"],saved["atomic"])
        extra["roles.csv"]=ledger.csv_text(list(roles_view.export(saved["roles"])))
    if "origin" in saved:
        origins.check(saved["origin"])
        need(set(origins.MARKERS.values()) <= saved["language"]["readings"].keys(), "unmapped origin rule")
        need(all(m in saved["language"]["readings"] for row in origins.records(saved["origin"])
                 for m in row["sender_markers"]), "unmapped origin sender rule")
        need(all(item["marker"] in saved["language"]["readings"] for _,item,_ in origins.errors(saved["origin"])
                 if item["marker"]), "unmapped error-body rule")
        extra["origin.csv"] = ledger.csv_text(list(origins.export(saved["origin"])))
    diagnostics = memory = None
    if "link_codec" in saved:
        extra.update(link_codec_view.exports(saved["link_codec"], ledger.csv_text))
    if "providers" in saved:
        provider_examples.check(saved["providers"],PIN)
        extra["providers.csv"] = ledger.csv_text(list(provider_examples.export(saved["providers"])))
    if "driver_inputs" in saved:
        extra[driver_sources.FILE]=ledger.csv_text(saved["driver_inputs"])
    if "adapter_wait" in saved:
        extra.update(wait_view.exports(saved["adapter_wait"],ledger.csv_text))
    if "early_serial" in saved:
        extra.update(serial_view.exports(saved["early_serial"],ledger.csv_text))
    if "groups" in saved:
        extra.update(grouped_view.exports(saved["groups"],ledger.csv_text))
    if "rotations" in saved:
        extra.update(rotations.exports(saved["rotations"],ledger.csv_text))
    if "phase" in saved:
        extra.update(phase_view.exports(saved["phase"],ledger.csv_text))
    if "retention" in saved:
        retention_view.check(saved["retention"])
        extra["retention.csv"] = ledger.csv_text(list(retention_view.windows(saved["retention"])))
        extra["retention-probes.csv"] = ledger.csv_text(list(retention_view.probes(saved["retention"])), retention_view.PROBE_FIELDS)
    if "deadline_stages" in saved:
        extra["deadlines.csv"] = ledger.csv_text(list(deadline_stages.export(saved)))
    if "paced" in saved:
        paced.check(saved["paced"])
        memory = pace_memory.analyze(saved["paced"])
        extra["memory.csv"] = ledger.csv_text(list(pace_memory.export(memory)))
        extra["probes.csv"] = ledger.csv_text(list(pace_memory.overhead(memory)))
        diagnostics = controls.analyze(saved["paced"])
        extra["clocks.csv"] = ledger.csv_text(diagnostics[0])
        extra["contrasts.csv"] = ledger.csv_text(diagnostics[1])
        for path, view in (("paced.csv", paced.stats.export), ("repeats.csv", paced.stats.pairs)):
            extra[path] = ledger.csv_text([record for label, run in
                zip(paced.stats.LABELS, saved["paced"], strict=True) for record in view(run, label)])
    events = ledger.rows(saved)
    compared=None
    if "response" in saved:
        compared=schedule_comparison.compare(saved,events)
        extra.update(schedule_comparison.exports(saved,compared,ledger.csv_text))
    if "earlier_host" in saved:
        extra.update(earlier_host.exports(saved,events,ledger.csv_text,ledger.plug_notes))
    if "process" in saved:
        process_view.check_links(saved["process"],events)
    return {**extra, "index.html": render(saved, events, diagnostics, memory, compared),
            "matrix.md": ledger.markdown(saved, events, diagnostics, memory, compared),
            "trials.csv": ledger.csv_text(events),
            "errata.csv": ledger.csv_text(saved["errata"]["items"]),
            "windows.csv": ledger.csv_text(ledger.windows(saved["historical"]["servers"]))}


def report(output, doc, create):
    if create:
        output.mkdir()
        plug.save(output/"matrix.json", doc)
    saved = json.loads((output/"matrix.json").read_bytes())
    need(json.dumps(doc, allow_nan=False) == json.dumps(saved, allow_nan=False), "combined record drift")
    for name, content in exports(saved).items():
        if create:
            (output/name).write_bytes(content.encode())
        need(content.encode() == (output/name).read_bytes(), "combined view drift "+name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("create", "verify"))
    for key in ("folder", "plug", "core"):
        parser.add_argument("--"+key, type=Path, required=True)
    parser.add_argument("--response",type=Path,help="Private masks-1 receipt directory")
    parser.add_argument("--echo",type=Path,help="Private Echo trials and paired libcoap mode fixture")
    parser.add_argument("--native",type=Path,help="Private q-1 and probe-1 parent")
    parser.add_argument("--directories",type=Path,help="Private directory-1 and search-1 parent")
    parser.add_argument("--discovery",type=Path,help="Private LINK fixtures, original and comparison")
    parser.add_argument("--link-codec",type=Path,help="Private isolated CoRE Link Format decoder receipts")
    parser.add_argument("--conditional",type=Path,help="Private CoAP#4 conditional captures, original and rechecks")
    parser.add_argument("--observe",type=Path,help="Private server, client and directed Observe controls")
    parser.add_argument("--extensions", type=Path, help="Private matched token client, pairs and Reset controls")
    parser.add_argument("--roles", type=Path, help="Clean build with upload-1 and terminal-1")
    parser.add_argument("--origin", type=Path, help="Verified direct origin control folder")
    parser.add_argument("--phase",type=Path,help="Private retry offset trials with both pilots")
    parser.add_argument("--retention",type=Path,help="Private idle interval and resumption campaign")
    parser.add_argument("--pace", type=Path, help="Fixed release folder with the shifted subdirectory")
    parser.add_argument("--location", type=Path, help="Reviewed Location build, separate CON trials and forms-1 ACK and NON trials")
    parser.add_argument("--rebuild", type=Path, help="Private reviewed five-peer build and run directory")
    parser.add_argument("--common-receipts", type=Path, help="Separately saved JSON of attempt names and SHA-256")
    parser.add_argument("--uploads", nargs=2, metavar=("DIRECTORY", "SHA256"),
                        help="Check a new current_upload capture against its separate receipt")
    parser.add_argument("--output", type=Path, help="New private report directory, default FOLDER/comparison")
    args = parser.parse_args()
    receipts = json.loads(args.common_receipts.read_bytes()) if args.common_receipts else None
    doc = load(args.folder, args.plug, args.core, receipts, args.uploads, args.rebuild, args.location, args.pace, args.origin, args.roles, args.extensions, args.observe, args.conditional, args.discovery, args.directories, args.native, args.echo, args.response, args.retention, args.phase, args.link_codec)
    output = args.output or args.folder/"comparison"
    report(output, doc, args.action == "create")
    print("Verified", output/"index.html")
