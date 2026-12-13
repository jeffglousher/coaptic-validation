"""Replay the separate, dated Go package test and expose both roles."""
from datetime import datetime, timezone
from hashlib import sha256
import json

import plgd_roles as probe
from plgd_vectors import unique
from replay import require

FILE = "plgd-roles.json"
DIGEST = "9578f16cc74368698dd8e4ec26712635ac4df75492bf3c99e9089ce6925b7c95"
SUITE = "186c4fd8c56aae63e7989c4dcc97a3cb7f4c4455"
PACKAGE = "3e57a0f9f9340b39efee9abf92ef052c87eace8f99351032ed6bc8cc902bad93"
BINARY = "031475027fb9e28ed5f759560c8c8c8e3b7075cda19545c3e80c83761aab5154"


def verify(doc):
    encode = probe.native.encoded
    require(doc["suite"] == SUITE and doc["sources"] == probe.sources()
            and encode(doc["policy"]) == encode(probe.POLICY)
            and sha256(encode(doc["package_files"])).hexdigest() == PACKAGE
            and doc["binary"] == BINARY, "wrong role fixture, version or package")
    require(doc["platform"] == "Windows-11-10.0.26300-SP0" and doc["python"] == "3.14.4"
            and doc["cryptography"] == "49.0.0"
            and datetime.fromisoformat(doc["finished"]).tzinfo == timezone.utc
            and type(doc["exit"]) is int and doc["exit"] == 0
            and type(doc["run_ns"]) is int and 0 < doc["run_ns"] <= 12_000_000_000,
            "wrong role test process")
    rows = probe.grade(doc["observations"])
    require(encode(rows) == encode(doc["results"]), "role verdict mismatch")
    return dict(suite=SUITE, sha256=DIGEST, binary=BINARY, policy=probe.POLICY,
                rows=[dict(r, suite=SUITE, evidence=FILE+f"#/observations/{i}",
                           limits=probe.POLICY["limits"]) for i, r in enumerate(rows)])


def load(root):
    path = root/FILE
    require(0 < path.stat().st_size <= 16384, "role record bounds")
    raw = path.read_bytes().replace(b"\r\n", b"\n")
    require(sha256(raw).hexdigest() == DIGEST, "different role record")
    doc = json.loads(raw, object_pairs_hook=unique)
    require(probe.native.encoded(doc) == raw, "noncanonical role record")
    return verify(doc)


def markdown(group):
    p = group["policy"]
    rows = ["### Go 3.9.2 role fixture", "", "Validation `"+group["suite"]+"`.",
            "", p["obligation"]+" "+p["procedure"]+" "+p["oracle"], "", p["limits"], "",
            "| Example | Role | Grade | Observed |", "|---|---|---|---|"]
    for r in group["rows"]:
        rows.append(f"| RFC {r['rfc']} | {r['role']} | [{r['status']}]({r['evidence']}) | {r['actual']} |")
    return rows+[""]
