"""Supplemental stock-client checks alongside the scheduled token cases."""
from collections import defaultdict
import csv
import io

import token_server_replay as tokens
from observe_block_replay import read_archive, require


SCOPE = ("Separate coap-rs client controls target the same server implementation as each listed Coaptic client case. "
         "The coap-rs controls request a four-byte token for CORE_10 and an empty token for CORE_12. "
         "A self-pair shares one implementation. "
         "These extra requests cannot satisfy the scheduled client or change its verdict. "
         "Verified bytes establish the fixed GET and ACK only. The harness reports identity and delivery. "
         "Repeated bytes may be a message ID collision or copied evidence. Independence is unresolved.")
EARLY = "No export or missing"
DUPLICATE = "Repeated bytes"
VERIFIED = "Verified exchange"
MISSING = "Missing evidence"
FAILED = "Control failed"


def attach(run, rows, raw, column):
    """Show each control once, beside the original Coaptic-client request."""
    version = int(run["version"])
    if version < 14:
        _, files = read_archive(raw, run["archive_sha256"], run["suite"], run["library"], (tokens.CONTROLS,))
        require(not files, "token controls before the supported roster")
        return
    receipt = tokens.audit(raw, run["archive_sha256"], run["suite"], run["library"],
                           acquisition=run["acquisition"], receipt_version=version)
    original = [dict(id=r["id"], client=r["client"], server=r["server"], status=r["results"][column]["status"])
                for r in rows if r["id"] in tokens.TOKENS]
    require(receipt["core_sha256"] == run["groups"]["CORE"] and receipt["scheduled"] == original,
            "different scheduled token results")
    run["token_receipt"] = receipt["controls_sha256"]
    targets = {(r["id"], r["server"]): r["results"][column] for r in rows
               if r["id"] in tokens.TOKENS and r["client"] == "coaptic"}
    for trial in receipt["controls"]:
        if trial["status"] == "MISSING":
            label = EARLY if version == 14 and run["token_receipt"] is None else MISSING
        elif trial["status"] != "PASS":
            label = FAILED
        else:
            require(trial["wire"] == "VERIFIED", "unverified token pass")
            label = VERIFIED
        key = trial["id"], trial["server"]
        targets.pop(key)["token"] = dict(trial, label=label, repeats=[], expected_bytes=len(tokens.TOKENS[key[0]]))
    require(not targets, "missing token control direction")


def entries(data):
    for row in data["rows"]:
        for run, cell in zip(data["runs"], row["results"], strict=True):
            if "token" in cell:
                yield run, row, cell


def mark_repeats(data):
    """Use both packet hashes. Flag *all* matching slots, including the first."""
    paired = defaultdict(list)
    for run, row, cell in entries(data):
        item = cell["token"]
        if item["wire"] == "VERIFIED":
            key = item["request_sha256"], item["response_sha256"]
            paired[key].append((run["column"], row["server"], item))
    for group in paired.values():
        if len(group) > 1:
            for column, server, item in group:
                item["repeats"] = [f"{c} / {s}" for c, s, _ in group if c != column]
                if item["label"] == VERIFIED:
                    item["label"] = DUPLICATE


def labels(cell):
    item = cell.get("token")
    if not item:
        return "-"
    tag = {EARLY: "unavailable", MISSING: "missing", VERIFIED: "verified", FAILED: "failed",
           DUPLICATE: "repeated"}[item["label"]]
    return "any," + tag + (",repeated" if item["repeats"] and tag != "repeated" else "")


def lines(run, item):
    yield f"Separate coap-rs client to {item['server']} \u00b7 {item['label']}"
    yield (f"Planned token bytes {item['expected_bytes']} \u00b7 Observed {item.get('token_bytes', 'unknown')}"
           f" \u00b7 Harness {item['status']} \u00b7 Wire {item['wire']}")
    if item["server"] == "coap-rs":
        yield "Self-pair with a shared implementation."
    if item["label"] == EARLY:
        yield "Receipt version 14 predates and overlaps the export. No control can be verified here."
    if item["repeats"]:
        yield "Identical exchange in " + ", ".join(item["repeats"]) + ". Independence unresolved."
    if run["token_receipt"]:
        yield "Control file SHA-256 " + run["token_receipt"]
    if item["wire"] == "VERIFIED":
        yield "GET SHA-256 " + item["request_sha256"]
        yield "ACK SHA-256 " + item["response_sha256"]


def export(data):
    stream = io.StringIO()
    table = csv.writer(stream, lineterminator="\n")
    table.writerow(["column", "run", "attempt", "suite", "library", "receipt_version", "id", "server",
                    "scheduled_client", "scheduled_status", "control_client", "control_status", "wire",
                    "assessment", "planned_bytes", "observed_bytes", "same_exchange", "archive_sha256",
                    "controls_sha256", "request_sha256", "response_sha256"])
    for run, row, cell in entries(data):
        item = cell["token"]
        table.writerow([run["column"], *run["acquisition"].split("."), run["suite"], run["library"],
                        run["version"], row["id"], row["server"], row["client"], cell["status"], item["client"],
                        item["status"], item["wire"], item["label"], item["expected_bytes"], item.get("token_bytes"),
                        ", ".join(item["repeats"]), run["archive_sha256"], run["token_receipt"],
                        item.get("request_sha256"), item.get("response_sha256")])
    return stream.getvalue()
