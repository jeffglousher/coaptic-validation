"""Audit the declared five-stack UDP release subset without promoting older runs."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import argparse

from bundle import verify_common, verified_artifact
from replay import Trace, check_block, request_for, require
import wire

FIELDS = (
    "bundled_build", "cases", "coaptic_checkout", "environment", "generated_utc",
    "implementations", "input_sha256", "peer_builds", "profile", "results", "schema",
    "standards", "suite_checkout",
)
CAPTURES = {
    "original": "840163ccf44211e16d2a197f36701abb3743e283c8b5e74b4f72747a25ca1bb9",
    "common_recheck": "4adf5a0dedb8a38c0d8437817e2621509391cc3c964301a929e60a6ba6f38d2c",
    "discovery_run": "d312128c9b865e6d6e7fe49d2aef071a1aea0c3c5cd69288cf27351b23e46126",
}

STACKS = ("coaptic", "libcoap", "go-coap", "coap-rs", "aiocoap")
STATUSES = ("PASS", "FAIL", "PARTIAL", "NOT TESTED", "NOT IMPLEMENTED", "BLOCKED")
CODEC_ONLY = {
    "P-SEPARATE": "The bundled codec adapter does not implement an exchange engine.",
    "R-FIRST-LOSS": "The bundled codec adapter does not implement an exchange engine.",
    "I-FIRST-LOSS": "The bundled codec adapter does not implement an exchange engine.",
    "S-OSCORE-KAT": "The selected coap-lite codec profile excludes OSCORE.",
    "P-DISCOVERY": "Codec fixture has no server resource directory.",
}


def replay_m_failure(case, row):
    """Reproduce the specific archived M-bit failure before any relay drop."""
    observed = row["observed"]
    role = row["role"]
    require(case["id"] in ("P-BLOCK2", "R-BLOCK2-LOSS", "I-BLOCK2", "I-BLOCK2-LOSS")
            and role in ("client", "pair") and row["reason"] == "Block2 request must clear M"
            and type(observed["elapsed_ms"]) is int and observed["elapsed_ms"] >= 0,
            "failure needs a matching replay oracle")
    packets = observed["datagrams"]
    require(len(packets) == (5 if role == "pair" else 3), "incomplete or extra failure events")
    trace = Trace(role, packets)
    initial, request = request_for(trace, case, 0, None, False)
    response, ack = trace.response(request)
    require(ack and response.code == 69 and request.block2_fields == (0, False, 2),
            "missing first Block2 exchange")
    check_block(request, response, 0, None, bytearray(), {})
    require(response.block2_fields == (0, True, 2), "different first block")
    if role == "client":
        require(type(observed["blocks"]) is int and observed["blocks"] == 1, "wrong progress")
    follow = trace.packet("client-to-relay" if role == "pair" else "client-to-reference")
    require(initial.endswith(bytes.fromhex("c102")) and follow[2:4] != request.mid
            and follow == initial[:2] + follow[2:4] + initial[4:-1] + bytes([0x1a]),
            "wrong offending follow-up")
    try:
        wire.decode(follow)
    except wire.Mismatch as exc:
        require(str(exc) == row["reason"], "different wire error")
    else:
        raise ValueError("recorded failure did not recur")


def inventory(common, retained=None):
    verify_common(common, retained)
    cases = {c["id"]: c for c in common["cases"]}
    counts = {}
    for row in common["results"]:
        cid, role, status = row["case"], row["role"], row["status"]
        key = row.get("implementation", row.get("client"))
        server = row.get("server")
        if status == "NOT APPLICABLE":
            require(key == "coap-lite" and cid in CODEC_ONLY and row["reason"] == CODEC_ONLY[cid],
                    "unapproved exclusion")
        if status == "FAIL":
            require(verified_artifact(common, key, retained), "unidentified failure")
            if server:
                require(verified_artifact(common, server, retained) and verified_artifact(common, server, retained)
                        != verified_artifact(common, key, retained), "unidentified failure peer")
            replay_m_failure(cases[cid], row)
        if key not in STACKS or (server and server not in STACKS):
            continue
        require(status in STATUSES and row["reason"], "open prerequisite needs an explanation")
        counts.setdefault((cid, role), Counter())[status] += 1
    rows = []
    for case in common["cases"]:
        roles = ("client", "server") if case["role"] == "both" else (case["role"],)
        for role in roles:
            count = counts[case["id"], role]
            total = len(STACKS) * (len(STACKS)-1 if role == "pair" else 1)
            require(sum(count.values()) == total, "missing release combinations")
            rows.append([case["id"], role, total, *[count[s] for s in STATUSES]])
    return rows


def audit(record):
    require(record["suite_readiness"] == "PARTIAL" and record["coaptic_qualification"] == "NOT TESTED",
            "unsupported readiness or qualification claim")
    inventory(record["common_recheck"])
    inventory(record)
    latest = record["discovery_run"]
    plan = record["release_inventory"]
    require(plan["stacks"] == list(STACKS) and plan["source"] == "discovery_run"
            and plan["core"] == latest["coaptic_checkout"]["candidate_commit"]
            and plan["suite"] == latest["suite_checkout"]["commit"]
            and plan["columns"] == ["case", "role", "required", *STATUSES]
            and all(type(n) is int for row in plan["rows"] for n in row[2:])
            and plan["rows"] == inventory(latest), "release inventory differs from common evidence")
    for name, run in (("original", record), ("common_recheck", record["common_recheck"]),
                      ("discovery_run", latest)):
        data = json.dumps({k: run[k] for k in FIELDS}, sort_keys=True, allow_nan=False).encode()
        require(sha256(data).hexdigest() == CAPTURES[name], "changed historical outcomes")
    return plan


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path)
    parser.add_argument("--require-ready", action="store_true")
    args = parser.parse_args()
    report = json.loads(args.path.read_bytes())
    plan = audit(report)
    print("Required UDP endpoint cells", sum(row[2] for row in plan["rows"]))
    print("Suite", report["suite_readiness"], "Coaptic", report["coaptic_qualification"])
    # This procedure audits an incomplete release. It cannot award qualification.
    if args.require_ready and report["suite_readiness"] != "PASS":
        raise SystemExit(1)

