"""One observation per row. Keep the attempts, directions and measurement units separate."""
from collections import Counter
import csv
from html import escape
from io import StringIO
import json

from existing import PAIRS, need
import fresh_view as fresh
import receiver_view as receivers
import location_view as locations
import forms_view as forms
import pace_view as paced
import retention_view
import retry_phase_view as phase_view
import rotation_view as rotations
import boundary_view
import grouped_view
import serial_view
import wait_view
import driver_sources
import provider_examples
import deadline_stages
import pace_diagnostics as controls
import pace_memory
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
import schedule_comparison
import host_contracts
import host_inventory_view as local_view
import source_view
from server_workloads import cpu_readings
from upload_matrix import role as upload_role


def joined(items):
    return " · ".join(str(x) for x in items if x)


KAT = "S-OSCORE-KAT"
KAT_SCOPE = ("Client and server select the local key derivation inputs in RFC 8613 C.1. "
             "This case exercises no endpoint traffic.")


def case_role(case, role):
    return role+" derivation inputs" if case == KAT else role


def entry(group, case, role, actor, other, profile, grade, actual, pointer, *,
          suite="", base_suite="", collector="", core="", refs="", obligation="", expected="", oracle="", evidence="",
          limits="", stimulus="", images=None, related=(), sample=""):
    if case == KAT:
        need(role in ("client","server") and not other,"invalid derivation role")
        sample = joined([case_role(case,role),sample])
        limits = joined([KAT_SCOPE,limits])
        role = "derivation"
    client = actor if role in ("client", "pair") else ""
    server = other if role == "pair" else actor if role == "server" else ""
    participants = [name for name in dict.fromkeys([actor, other]) if name and name != "reference"]
    ids = joined(f"{k} {images[k]}" for k in participants if images and k in images)
    return dict(campaign=group, case=case, role=role, client=client, server=server,
                subject=actor if not (client or server) else "", profile=profile,
                fixture_peer=other if role=="fixture" else "",
                verdict=grade, sample=sample, stimulus=stimulus, actual=actual, expected=expected,
                applicability=obligation, references=joined(refs) if isinstance(refs, list) else refs or "",
                related_tests=joined(related), oracle=oracle, limits=limits, suite=suite or "", collector=collector,
                coaptic_core=core if core and "coaptic" in participants else "",
                identities=ids, evidence=evidence, pointer=pointer, base_suite=base_suite, client_build="")


def common_rows(doc):
    for label, run in doc["common"].items():
        plan = run.get("plan", doc["host"]["plan"])
        images = {k: joined([v["version"], v["sha256"], v["configuration"]])
                  for k, v in run["images"].items()}
        if label == fresh.LABEL:
            images["aiocoap"] = joined([images["aiocoap"], "package "+plan["package"]])
        for i, r in enumerate(run["rows"]):
            rule = run["rules"][r["case"]]
            basis = doc["basis"]["cases"][r["case"]]
            need(i == r["index"], "common source index drift")
            note = "Server ungraded. Invalid client follow-up." if r["status"] == "FAIL" else ""
            if r["loss"] == "not reached":
                note += " Recovery remains open."
            status = r["status"]
            if r["case"] == KAT:
                need(r["datagrams"] == 0,"unexpected traffic in local derivation")
            oracle = "RFC 8613 Appendix C.1 byte comparison" if r["case"] == KAT else "Common UDP fixture"
            yield entry(label, r["case"], r["role"], r["actor"], r["server"],
                        "Common five-stack", status, r["reason"], f"#/common/{label}/rows/{i}",
                        suite=plan["suite"], core=plan["core"], images=images,
                        refs=[source_view.cite(k) for k in basis["refs"]] or "Suite policy", obligation=rule["level"],
                        related=basis["related"],
                        expected=rule["expect"], oracle=oracle, limits=joined([note, basis["limit"]]),
                        stimulus=r["loss"] or "", evidence=f"{label} · results.json#/results/{i} · "
                        f'{r["datagrams"]} datagrams')


def receiver_rows(doc):
    record = doc["receiver"]
    plan, p = record["proof"], record["policy"]
    for i, row in enumerate(record["rows"]):
        actor = row["actor"]
        origin = doc["common"][fresh.LABEL]["images"][actor]
        observed = joined(f"{mode} · {arm['reason']}" for mode, arm in zip(
            ("Control", "Probe"), row["arms"], strict=True))
        identities = joined([origin["version"], origin["sha256"], origin["configuration"],
                             plan["package"] if actor == "aiocoap" else "", "observer "+record["observer"]])
        yield entry(receivers.LABEL, p["id"], "server", actor, "", "Block2 paired M-bit control",
                    row["status"], observed, f"#/receiver/rows/{i}", suite=plan["suite"], core=plan["core"],
                    refs=[p["also"], p["rfc"]], obligation=joined([p["obligation"], p["applicability"], p["seed"]]),
                    expected=p["expected"], oracle=p["oracle"], limits=joined([p["limits"], p["attribution"]]),
                    evidence=f"Block2 receiver · record.json#/rows/{i}", images={actor: identities})


def plug_notes(r,basis):
    refs=["Original · "+r["reference"],*[source_view.cite(k) for k in basis["plug"][r["id"]]]]
    scope=[]
    if r["id"] in discovery.ev.oracle.WORK:
        scope.append(discovery.HISTORY)
    if r["id"] in {"TD_COAP_CORE_"+n for n in conditional.CASES}:
        scope.append(conditional.HISTORY)
        if r["id"]=="TD_COAP_CORE_22":
            scope.append(conditional.YAML)
    if r["group"]=="DTLS":
        scope.append("No independent DTLS claim.")
    return refs,scope


def plug_rows(plug, basis):
    plan = plug["plan"]
    for i, r in enumerate(plug["rows"]):
        link = r["group"] == "6LoWPAN"
        # There is only one scheduled link-layer scenario per TD. The four
        # placeholders in the transport table are not four independent jobs.
        for j, (status, reason) in enumerate(r["cells"][:1] if link else r["cells"]):
            group, role, actor, server = "Link", "link", "", ""
            profile = "6LoWPAN"
            if not link and j:
                group, role = "Plugtest App", "pair"
                actor, server = PAIRS[j-1].split("→")
                profile = "Shared DTLS adapter" if r["group"] == "DTLS" else "UDP loopback"
            elif not link:
                group, role, actor, profile = "Plugtest Engine", "engine", "coaptic", "In memory"
            scope = []
            rule = {}
            if link:
                rule = basis["link"]["cases"][r["id"]]
                scope.extend([rule["limits"],basis["link"]["requirements"]])
            refs,limitations=plug_notes(r,basis)
            scope.extend(limitations)
            yield entry(group, r["id"], role, actor, server, profile, status, reason,
                        f"#/plug/rows/{i}/cells/{j}", suite=plan["suite"], core=plan["core"],
                        refs=refs,
                        expected=r["objective"], obligation=joined([r["group"],rule.get("setup")]),
                        stimulus=rule.get("stimulus",""),
                        oracle=joined(["CoAP#4 "+r["path"]+" line "+str(r["line"]),rule.get("oracle")]),
                        evidence="Plugtest · "+r["id"], images={"coap-rs": plan["peers"]["coap"],
                        "coaptic": plan["peers"]["coaptic"]},
                        limits=joined([*scope,"Self-pair control." if actor and actor==server else ""]))


def atomic_rows(a):
    for i, row in enumerate(a["uploads"]):
        client, server = row["client"], row["server"]
        role = upload_role(client, server)
        yield atomic_entry(a, a["policy"], "I-BLOCK1" if role == "pair" else "P-BLOCK1",
                           role, server if role == "server" else client, server if role == "pair" else "",
                           "Atomic PUT", row["result"], f"uploads/{i}")
    for actor, modes in a["isolation"].items():
        for mode, row in modes.items():
            yield atomic_entry(a, a["tags"], "P-REQUEST-TAG", "server", actor, "",
                               "Isolation · "+mode, row["result"], f"isolation/{actor}/{mode}")


def atomic_entry(a, policy, case, role, actor, server, profile, result, path):
    images = {k: joined([v, a["hashes"][k]]) for k, v in a["versions"].items()}
    return entry("Atomic uploads", case, role, actor, server, profile, result["status"],
                 json.dumps(result, ensure_ascii=False), "#/atomic/"+path, suite=a["suite"], core=a["core"],
                 images=images, refs=policy["rfc"], obligation=policy["obligation"],
                 expected=policy["expected"]+(" "+roles_view.PAIR_RECEIPT if role=="pair" else ""),
                 oracle=joined([policy.get("oracle"), policy["procedure"]]),
                 limits=policy["limits"]+" "+roles_view.LIMIT,
                 evidence="Atomic uploads · record.json#/"+path)


def non_rows(record):
    p = record["policy"]
    ident = record["identity"]
    for i, r in enumerate(record["rows"]):
        a, b = r["client"], r["server"]
        role = "server" if a == "wire" else "client" if b == "wire" else "pair"
        images = {k: joined([v, ident["binaries"][k], ident["stock"] if k == "libcoap" else ""])
                  for k, v in ident["versions"].items()}
        yield entry("Observe NON", p["case"], role, b if role == "server" else a, b if role == "pair" else "",
                    "Five-second updates", r["result"]["status"], json.dumps(r["result"]),
                    f"#/non/rows/{i}", suite=ident["suite"], images=images, refs=p["rfc"],
                    expected=p["expected"], obligation=joined([p["profile"], p["obligation"], "Seed · "+str(p["seed"])]),
                    oracle=p["oracle"], evidence=record["source"]+f"#/rows/{i}", limits=p["limits"])


def historical_rows(history):
    for i, r in enumerate(history["rows"]):
        for j, trial in enumerate(r["trials"]):
            archive = trial["profile"] == "Common archive"
            loss = {"yes": "injected", "no": "not reached", "": ""}[trial.get("loss_injected", "")]
            if archive:
                identities = history["versions"]
            else:
                identities = {k: "See source-specific build in "+trial["evidence"] for k in history["versions"]}
            item = entry("Historical", r["case"], r["role"], r["actor"], r["server"],
                        trial["profile"], trial["status"], trial["reason"],
                        f"#/historical/rows/{i}/trials/{j}", evidence=trial["evidence"],
                        suite=history["archive_suite"] if archive else trial.get("suite"),
                        core=history["archive_core"] if archive else trial.get("coaptic_core"),
                        refs=r["rfc"], obligation=r["obligation"], expected=r["requirement"],
                        oracle=trial.get("oracle", "See historical evidence"),
                        limits="Separate historical trial. No transfer of grades between revisions.",
                        stimulus=loss, images=identities)
            # A support peer can provide the stimulus to a standalone role.
            # Keep that source without turning the peer into a graded subject.
            if trial.get("coaptic_core") and not item["coaptic_core"]:
                item["coaptic_core"] = trial["coaptic_core"]
                item["limits"] += " Coaptic supplied the stimulus only."
            yield item


def measurements(servers):
    policy = servers["policy"]
    for i, r in enumerate(servers["rows"]):
        readings = cpu_readings(r["values"])
        actual = joined(f'{k} · {v["count"]}/{v["windows"]} windows with at least '
                        f'{servers["minimum_ticks"]} ticks · '+("resolved" if v["resolved"] else "unresolved")
                        for k, v in readings.items())
        yield entry("Measurements", r["case"], "server", r["actor"], "", r["profile"], "UNRANKED",
                    actual, f"#/historical/servers/rows/{i}", suite=servers["suite"], core=servers["core"],
                    images=servers["versions"], expected=policy["expected"], oracle=policy["oracle"],
                    evidence=servers["source"], obligation=joined([policy["transport"], r["name"],
                    str(r["sockets"])+" sockets", str(r["groups_hz"])+" groups/s", "seed "+str(policy["seed"])]),
                    limits=joined([r["limits"], policy["limits"]]))


def rows(doc):
    events = [*common_rows(doc), *plug_rows(doc["plug"], doc["basis"])]
    if doc.get("atomic"):
        events.extend(atomic_rows(doc["atomic"]))
    if "extensions" in doc:
        events.extend(ext.trials(doc["extensions"],entry))
    if "diagnostics" in doc:
        events.extend(diag_view.trials(doc["diagnostics"],entry))
    if "watch" in doc:
        events.extend(observe_view.trials(doc["watch"],entry))
    if "conditional" in doc:
        events.extend(conditional.trials(doc["conditional"],entry))
    if "counter" in doc:
        events.extend(counter_view.trials(doc["counter"],entry))
    if "roles" in doc:
        events.extend(roles_view.trials(doc["roles"],entry))
    if "receiver" in doc:
        events.extend(receiver_rows(doc))
    if "location" in doc:
        events.extend(locations.trials(doc["location"], entry))
        events.extend(forms.trials(doc["forms"], entry))
    if "origin" in doc:
        events.extend(origins.trials(doc["origin"], entry))
    if "paced" in doc:
        events.extend(paced.trials(doc["paced"], entry))
    if "rotations" in doc:
        events.extend(rotations.trials(doc["rotations"],entry))
    if "groups" in doc:
        events.extend(grouped_view.trials(doc["groups"],entry))
    if "early_serial" in doc:
        events.extend(serial_view.trials(doc["early_serial"],entry))
    if "adapter_wait" in doc:
        events.extend(wait_view.trials(doc["adapter_wait"],entry))
    if "phase" in doc:
        events.extend(phase_view.trials(doc["phase"],entry))
    if "retention" in doc:
        events.extend(retention_view.trials(doc["retention"],entry))
    if "providers" in doc:
        events.extend(provider_examples.trials(doc["providers"],entry))
    if "link_codec" in doc:
        events.extend(link_codec_view.trials(doc["link_codec"],entry))
    events.extend(non_rows(doc["non"]))
    history = list(historical_rows(doc["historical"]))
    if "discovery" in doc:
        discovery.enrich(history,doc["discovery"])
        events.extend(discovery.trials(doc["discovery"],entry))
    if "directories" in doc:
        for key in directories_view.JOBS:
            events.extend(directories_view.trials(key,doc[key],entry))
    if "native" in doc:
        native_view.ev.q_refusal.enrich(history,doc["native"]["reviews"])
        events.extend(native_view.trials(doc["native"],entry))
    if "echo" in doc:
        events.extend(echo_view.trials(doc["echo"],entry))
    if "response" in doc:
        events.extend(method_view.trials(doc["methods"],doc["host"],entry))
        events.extend(response_view.trials(doc["response"],doc["host"],entry))
        events.extend(host_contracts.trials(doc["contracts"],doc["host"],entry,events))
        events.extend(selector_history.trials(doc["selectors"],entry))
        events.extend(edhoc_origins.trials(doc["october"],entry))
        events.extend(edhoc_archive.trials(doc["agreement"],entry))
        events.extend(sequential_view.trials(doc["sequential"],entry))
        events.extend(provider_archive.trials(doc["peer_archive"],history,entry))
        events.extend(earlier_host.trials(doc,entry,plug_notes))
        events.extend(lan_display.trials(doc["lan"],entry))
        events.extend(network_view.trials(doc["network"],entry))
        events.extend(soak_view.indexed(doc["lifetime"],doc["historical"],history,entry))
        client_life.life.link(doc,history)
        events.extend(boundary_view.trials(doc["boundaries"],history,entry))
        events.extend(independent_view.trials(doc["profiles"],entry))
        events.extend(process_view.inv.relay.trials(doc["process"]["reliability"],entry))
        events.extend(process_view.inv.uploads.trials(doc["process"],entry))
        events.extend(process_view.separate.trials(doc["process"],entry))
        events.extend(process_view.field_view.trials(doc["process"],entry))
        events.extend(process_view.cap_view.trials(doc["process"],entry))
        events.extend(process_view.q_view.trials(doc["process"],entry))
        events.extend(process_view.dtls_view.trials(doc["process"],entry))
        events.extend(process_view.protected_view.trials(doc["process"],entry))
    events.extend(history)
    events.extend(measurements(doc["historical"]["servers"]))
    need(len(events) == len({r["pointer"] for r in events}), "duplicate observation pointer")
    return events


def csv_text(records,fields=None):
    out = StringIO(newline="")
    writer = csv.DictWriter(out, fieldnames=fields or records[0], lineterminator="\n")
    writer.writeheader()
    for row in records:
        # Keep spreadsheet imports inert. JSON remains the exact source.
        writer.writerow({k: "'"+v if isinstance(v, str) and v.lstrip().startswith(("=", "-", "+", "@"))
                         else v for k, v in row.items()})
    return out.getvalue()


def windows(servers):
    records = [dict(profile=r["profile"], actor=r["actor"], case=r["case"], sockets=r["sockets"],
                    groups_hz=r["groups_hz"], floor_ticks=servers["minimum_ticks"], **w)
               for r in servers["rows"] for w in r["windows"]]
    need(sorted(w["index"] for w in records) == list(range(200)), "window coverage")
    return sorted(records, key=lambda w: w["index"])


def direction(r):
    if r["campaign"]==provider_archive.LABEL:
        return r["subject"]+" → "+r["fixture_peer"]
    if r["pointer"].startswith(("#/agreement/","#/october/","#/sequential/first/")):
        return r["subject"]+" with "+r["fixture_peer"]
    if r["role"]=="fixture" and r["pointer"].startswith("#/process/separate/"):
        return r["subject"]+" → "+r["fixture_peer"]+" fixture"
    return " → ".join(x for x in [r["client"], r["server"], r["subject"]] if x) or "No endpoint"


def markdown(doc, events, diagnostics=None, memory=None, compared=None):
    lines = ["# Private CoAP comparison", "", f'Suite **{doc["readiness"]}** · Coaptic qualification '
             f'**{doc["qualification"]}**. No approved exclusions or ranking.', "",
             "[Interactive comparison](index.html) · [Canonical data](matrix.json) · "
             "[Trial index](trials.csv) · [Historical windows](windows.csv) · [Errata](errata.csv)", "",
             "## Indexed rows, including untested plans", "",
             "Each campaign has its own population. Repeats, in-memory checks and self-pairs overlap. "
             "Historical counts here are individual trials across revisions. Do not sum the campaigns.", "",
             "| Campaign | Rows | Outcomes |", "|---|---:|---|"]
    for group in dict.fromkeys(r["campaign"] for r in events):
        counts = Counter(r["verdict"] for r in events if r["campaign"] == group)
        lines.append(f"| {group} | {counts.total()} | "+joined(f"{n} {k}" for k, n in sorted(counts.items()))+" |")
    if compared is None and "host_packets" in doc:
        compared=schedule_comparison.compare(doc,events)
    if compared is not None:
        lines.extend(schedule_comparison.markdown(doc,compared))
    if "location" in doc:
        lines.extend(locations.markdown(doc["location"]))
        lines.extend(forms.markdown(doc["forms"]))
    if "extensions" in doc:
        lines.extend(ext.markdown(doc["extensions"]))
    if "diagnostics" in doc:
        lines.extend(diag_view.markdown(doc["diagnostics"]))
    if "watch" in doc:
        lines.extend(observe_view.markdown(doc["watch"]))
    if "conditional" in doc:
        lines.extend(conditional.markdown(doc["conditional"]))
    if "discovery" in doc:
        lines.extend(discovery.markdown(doc["discovery"]))
    if "link_codec" in doc:
        lines.extend(link_codec_view.markdown(doc["link_codec"]))
    if "native" in doc:
        lines.extend(native_view.markdown(doc["native"]))
    if "echo" in doc:
        lines.extend(echo_view.markdown(doc["echo"]))
    if "response" in doc:
        lines.extend(edhoc_origins.markdown(doc["october"]))
        lines.extend(edhoc_archive.markdown(doc["agreement"]))
        lines.extend(sequential_view.markdown(doc["sequential"]))
        lines.extend(provider_archive.markdown(doc["peer_archive"]))
        lines.extend(earlier_host.markdown(doc))
        lines.extend(lan_display.markdown(doc["lan"]))
        lines.extend(network_view.markdown(doc["network"]))
        lines.extend(soak_view.markdown(doc["lifetime"]))
        lines.extend(client_life.markdown(doc))
        lines.extend(boundary_view.markdown(doc["boundaries"]))
        lines.extend(independent_view.markdown(doc["profiles"]))
        lines.extend(process_view.markdown(doc["process"]))
        lines.extend(host_contracts.markdown(doc))
        lines.extend(local_view.markdown(doc))
        lines.extend(selector_history.markdown(doc["selectors"]))
        lines.extend(method_view.markdown(doc["methods"]))
        lines.extend(response_view.markdown(doc["response"]))
    if "directories" in doc:
        lines.extend(directories_view.markdown(doc["directories"],doc["search"]))
    if "counter" in doc:
        lines.extend(counter_view.markdown(doc["counter"]))
    if "roles" in doc:
        lines.extend(roles_view.markdown(doc["roles"],doc["atomic"]))
    if "origin" in doc:
        lines.extend(origins.markdown(doc["origin"]))
    if "paced" in doc:
        lines.extend(controls.markdown(diagnostics or controls.analyze(doc["paced"])))
        lines.extend(paced.markdown(doc["paced"]))
        lines.extend(pace_memory.markdown(memory or pace_memory.analyze(doc["paced"])))
    if "rotations" in doc:
        lines.extend(rotations.markdown(doc["rotations"]))
    if "groups" in doc:
        lines.extend(grouped_view.markdown(doc["groups"]))
    if "early_serial" in doc:
        lines.extend(serial_view.markdown(doc["early_serial"]))
    if "adapter_wait" in doc:
        lines.extend(wait_view.markdown(doc["adapter_wait"]))
    if "driver_inputs" in doc:
        lines.extend(driver_sources.markdown(doc["driver_inputs"]))
    if "phase" in doc:
        lines.extend(phase_view.markdown(doc["phase"]))
    if "retention" in doc:
        lines.extend(retention_view.markdown(doc["retention"]))
    if "providers" in doc:
        lines.extend(provider_examples.markdown(doc["providers"]))
    if "deadline_stages" in doc:
        lines.extend(deadline_stages.markdown(doc))
    label = fresh.LABEL if fresh.LABEL in doc["common"] else "Five stacks"
    if label == fresh.LABEL:
        lines.extend(["", "## Block2 receiver", "", receivers.summary(doc["receiver"])])
        run = doc["common"][label]
        lines.extend(["", "## Clean rebuild", "", fresh.overview(run), "", run["limits"], "",
                      f'Suite `{run["plan"]["suite"]}` · Coaptic `{run["plan"]["core"]}` · '
                      f'Receipt `{run["receipt"]}`.', ""])
    lines.extend(["", "## Scheduled versus exercised", "", "S-OSCORE-KAT · "+KAT_SCOPE, "",
                  label+" only. A failed exchange counts as an observed outcome. "
                  "A failure before loss injection leaves the recovery question open.", "",
                  "| Case | Scheduled | PASS | FAIL | Blocked | Untested | Loss injected | Loss not reached |",
                  "|---|---:|---:|---:|---:|---:|---:|---:|"])
    current = [r for r in events if r["campaign"] == label]
    for case in doc["common"][label]["rules"]:
        selected = [r for r in current if r["case"] == case]
        grades = Counter(r["verdict"] for r in selected)
        loss = Counter(r["stimulus"] for r in selected)
        lines.append("| "+" | ".join(map(str, [case, len(selected), grades["PASS"], grades["FAIL"],
                     grades["BLOCKED"], grades["NOT TESTED"], loss["injected"], loss["not reached"]]))+" |")
    lines.extend(["", "## Failures and gaps by campaign", "",
                  "The trial CSV covers the common attempts, origin and discovery controls, paired receivers, native Q-Block and OSCORE, Echo, Location responses, token boundaries and directions, Plugtests, atomic and terminal PUTs, tag clients, Observe controls and directions, NON supplement, "
                  "quiet intervals, historical trials and measurements. Host jobs and supporting repeats appear in the HTML.", ""])
    for r in events:
        if r["pointer"].startswith(("#/rotations/windows/",grouped_view.ROOT,wait_view.ROOT,serial_view.ev.ROOT)):
            continue  # The native timing tables retain each mode and its deadline misses.
        if r["campaign"] in doc["common"] and r["campaign"] != label:
            continue
        if r["campaign"] in (*earlier_host.LABELS,lan_display.lan.MONITOR,network_view.net.LABEL,network_view.net.ATOMIC,soak_view.ev.LABEL):
            continue  # The earlier host section shows all job exceptions and changed directions.
        if r["campaign"] in (provider_archive.LABEL,provider_archive.ACK):
            continue  # The archive section lists both losses and the full ACK roster.
        if r["campaign"] in sequential_view.LABELS:
            continue  # The sequential section retains each direct failure and the blocked attempt.
        if r["campaign"] in (edhoc_archive.LABEL, edhoc_origins.LABEL) and r["verdict"] != "FAIL":
            continue  # The two archive tables summarize these partial and diagnostic rows.
        if r["campaign"] in ("Historical", "Measurements", *paced.stats.LABELS) or r["verdict"] in ("PASS","DIAGNOSTIC"):
            continue
        actual = r["actual"].splitlines()[0] if r["campaign"] in (echo_view.LABEL, echo_view.MODE, echo_view.PILOT, echo_view.stock.LABEL, locations.LABEL, forms.LABEL, origins.LABEL, roles_view.FIRST, roles_view.SECOND, roles_view.TAGS, ext.BOUNDARY, ext.MATRIX, diag_view.REPEAT, *observe_view.ev.FOLDERS, *counter_view.FOLDERS, *conditional.ev.FOLDERS, *discovery.ev.RUNS, directories_view.LABEL, directories_view.SEARCH) else r["actual"]
        reason = escape(actual).replace("\n", " ")
        limitations = "" if r["campaign"] in (echo_view.LABEL, echo_view.MODE, echo_view.PILOT, echo_view.stock.LABEL, locations.LABEL, forms.LABEL, origins.LABEL, roles_view.FIRST, roles_view.SECOND, roles_view.TAGS, ext.BOUNDARY, ext.MATRIX, diag_view.REPEAT, *observe_view.ev.FOLDERS, *counter_view.FOLDERS, *conditional.ev.FOLDERS, *discovery.ev.RUNS, directories_view.LABEL, directories_view.SEARCH) else r["limits"]
        detail = r["case"]==KAT or r["pointer"].startswith(("#/agreement/","#/october/","#/native/","#/echo/","#/process/uploads/","#/process/separate/","#/process/rows/","#/process/cap/","#/process/qloss/","#/process/dtls/","#/process/protected/"))
        sample = (escape(r["sample"])+" · ") if detail and r["sample"] else ""
        if r["pointer"].startswith("#/process/uploads/"):
            sample += r["profile"]+" · "
        lines.append(f'- **{r["verdict"]}** · {r["campaign"]} · {sample}{r["case"]} · '
                     f'{direction(r)} ({r["role"]}) · {reason} {limitations} · `{r["pointer"]}`')
    lines.extend(source_view.markdown(doc))
    lines.extend(["", "## Earlier NON diagnostic", "", doc["non"]["pilot"]["limit"], "", "## Historical measurements", "", doc["historical"]["servers"]["policy"]["limits"],
                  "CPU requires at least 20 ticks in every window for each endpoint. "
                  "The CSV uses the original window order. Timing fields use microseconds, "
                  "active CPU uses microseconds per completion, idle CPU uses ms/s and cycle counts use "
                  "cycles per completion. Memory uses MiB and rate uses completions per second.", ""])
    return "\n".join(lines)
