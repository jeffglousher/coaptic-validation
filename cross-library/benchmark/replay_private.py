"""Regenerate private views in memory from a separately verified canonical record."""
import argparse
from hashlib import sha256
import json
from pathlib import Path

import current_report as report
from archive_rehearsal import check_views
from existing import need


def compare(folder, digest):
    raw = (folder/"matrix.json").read_bytes()
    need(sha256(raw).hexdigest() == digest, "different canonical matrix")
    doc = json.loads(raw)
    need(doc["schema"] == "private-coap-view/51" and doc["historical"] == report.historical()
         and doc["errata"] == report.errata_review.expanded() and doc["non"] == report.non_receipt.reviewed(),
         "inconsistent release inputs")
    report.check_roster(doc["host"]["plan"], doc["links"])
    need({"methods","contracts","selectors","process","profiles","agreement","sequential","peer_archive","earlier_host","storage","lan","network","lifetime","rotations","groups","early_serial","adapter_wait","driver_inputs","boundaries","client_lifetime","host_packets","october","local_jobs"} <= doc.keys(),"missing historical method workflows")
    need("response" in doc and report.response_view.ev.LINKS.keys() <= doc["links"].keys(),
         "missing No-Response trials")
    need("echo" in doc and report.echo_view.LINKS.keys() <= doc["links"].keys(),"missing Echo trials")
    need("native" in doc and report.native_view.ev.LINKS.keys() <= doc["links"].keys(),
         "missing native trials")
    need(doc["native"]["rows"][:106] == list(report.native_view.ev.go_trials()), "different native archive")
    need(report.directories_view.JOBS.keys() <= doc.keys() and
         report.directories_view.LINKS.keys() <= doc["links"].keys(),"missing discovery server controls")
    need("discovery" in doc and report.discovery.ev.LINKS.keys() <= doc["links"].keys(), "missing discovery trials")
    need("conditional" in doc and report.conditional.ev.LINKS.keys() <= doc["links"].keys(), "missing conditional trials")
    need("counter" in doc and report.counter_view.LINKS.keys() <= doc["links"].keys(), "missing counter trials")
    need("watch" in doc and report.observe_view.ev.LINKS.keys() <= doc["links"].keys(), "missing Observe trials")
    need("diagnostics" in doc and report.diag_view.diag.LINKS.keys() <= doc["links"].keys(), "missing token diagnostics")
    need("extensions" in doc and report.ext.ev.LINKS.keys() <= doc["links"].keys(), "missing token trials")
    need("roles" in doc and report.roles_view.LINKS.keys() <= doc["links"].keys(), "missing clean role trials")
    need("origin" in doc and report.origins.LABEL in doc["links"], "missing origin control evidence")
    need("providers" in doc,"missing independent example results")
    need("phase" in doc and report.phase_view.ev.LINKS.keys() <= doc["links"].keys(),
         "missing offset trials")
    need("retention" in doc and "deadline_stages" in doc and report.retention_view.LABEL in doc["links"],
         "missing quiet interval or deadline analysis")
    need("paced" in doc and all(label in doc["links"] for label in report.paced.stats.LABELS),
         "incomplete paced observation set")
    if report.locations.LABEL in doc["links"]:
        report.locations.check(doc["location"])
        report.forms.check(doc["forms"], doc["location"])
    if report.fresh.LABEL in doc["links"]:
        trial = doc["common"][report.fresh.LABEL]
        report.receivers.reviewed(doc["receiver"], trial["plan"])
        need(trial["comparison"] == report.fresh.compare(trial, doc["common"]["Five stacks"])
             and trial["plan"]["suite"] == report.fresh.pins.SOURCE
             and trial["receipt"] == report.fresh.pins.RECEIPT, "changed clean comparison")
    output = {"matrix.json": digest}
    for name, text in report.exports(doc).items():
        need((folder/name).read_bytes() == text.encode(), "reproduction mismatch "+name)
        output[name] = sha256(text.encode()).hexdigest()
    check_views(output,digest)
    return output


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("folder", type=Path)
    cli.add_argument("sha256")
    args = cli.parse_args()
    print(json.dumps(compare(args.folder, args.sha256), sort_keys=True))
