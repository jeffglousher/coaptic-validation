"""Replay stock-client CORE_10/12 controls alongside the original CORE roster."""
import argparse
from collections import Counter
import json
from pathlib import Path
import zipfile
import zlib

from observe_block_replay import LIMIT, ROOT, digest, document, read_archive, require
import plugtest_census as census
import wire


CONTROLS = ROOT + "token-controls.json"
CORE = census.PREFIX + "CORE.json"
TOKENS = {"TD_COAP_CORE_10": bytes.fromhex("c0 c1 c2 c3"), "TD_COAP_CORE_12": b""}
PLAN = [(td, "coap-rs", server) for td in TOKENS for server in ("coaptic", "coap-rs")]


def exchange(frames, td):
    require(type(frames) is list and len(frames) == 2 and all(
        type(f) is list and 4 <= len(f) <= 32 and all(type(x) is int and 0 <= x <= 255 for x in f)
        for f in frames), "expected two short datagrams")
    packets = tuple(map(bytes, frames))
    try:
        q, a = map(wire.decode, packets)
    except wire.Mismatch as exc:
        raise ValueError("invalid control packet") from exc
    require(q.type == wire.CON and q.code == 1 and q.token == TOKENS[td]
            and q.options == [(11, b"test")] and not q.body, "unexpected GET")
    require(a.type == wire.ACK and a.code == 69 and a.mid == q.mid and a.token == q.token
            and a.options == [(12, b"")] and a.body == b"core-test-payload", "unexpected ACK")
    return packets


def controls(raw, identity, *, generation=13):
    """Require independent evidence for each role. Identical bytes are ambiguous."""
    rows = [dict(id=td, client=c, server=s, status="MISSING", wire="UNVERIFIED")
            for td, c, s in PLAN]
    if raw is None:
        return rows
    report = document(raw)
    fields = {"group", "schema", "rows"}
    if identity is not None:
        fields.add("acquisition")
        require(report.get("acquisition") == identity, "wrong control acquisition")
    require(generation in (13, 15, 17, 19), "unsupported control generation")
    schema = f"plugtest-census/{generation + int(identity is not None)}"
    require(report.keys() == fields and report["group"] == "TOKEN_CONTROLS"
            and report["schema"] == schema and type(report["rows"]) is list,
            "invalid control receipt")
    seen = set()
    previous = -1
    for item in report["rows"]:
        require(type(item) is dict and item.keys() == {"id", "client", "server", "status", "frames"},
                "invalid control fields")
        key = item["id"], item["client"], item["server"]
        require(key in PLAN and PLAN.index(key) > previous, "unexpected control position")
        previous = PLAN.index(key)
        row = rows[previous]
        status = item["status"]
        require(status in census.STATUSES and status != "SKIP", "invalid control status")
        row["status"] = status
        if item["frames"] is None:
            require(status != "PASS", "pass without frames")
            continue
        require(status in ("PASS", "FAIL"), "frames contradict reported status")
        packets = exchange(item["frames"], key[0])
        require(packets not in seen, "indistinguishable exchanges")
        seen.add(packets)
        # An ACK cannot independently establish application delivery or peer identity.
        row.update(wire="VERIFIED", request_sha256=digest(packets[0]),
                   response_sha256=digest(packets[1]), token_bytes=len(TOKENS[key[0]]))
    return rows


def audit(archive, expected, suite, library, *, acquisition, receipt_version=14):
    require(receipt_version in (14, 16, 18, 20), "unsupported token receipt version")
    identity = census.run_identity(acquisition, suite, library)
    require(identity is not None, "hosted run and attempt required")
    meta, files = read_archive(archive, expected, suite, library, (CONTROLS, CORE))
    require(files.keys() <= {CONTROLS, CORE}, "unexpected token receipt")
    planned = census.schedule()["CORE"]
    scheduled = census.reconcile("CORE", planned, files.get(CORE), identity, generation=receipt_version - 1)
    extra = controls(files.get(CONTROLS), identity, generation=receipt_version - 1)
    return dict(schema="token-server-replay/1", archive_sha256=expected, acquisition=identity,
                suite_dirty=meta["suite_dirty"], core_sha256=digest(files[CORE]) if CORE in files else None,
                controls_sha256=digest(files[CONTROLS]) if CONTROLS in files else None,
                core_counts=dict(Counter(row["status"] for row in scheduled)),
                scheduled=[row for row in scheduled if row["id"] in TOKENS], controls=extra,
                scope="CORE statuses and application delivery are harness reports. "
                      "Only supplemental packet contents are replayed. No qualification.")


def exit_code(result):
    if set(result["core_counts"]) != {"PASS"}:
        return 1
    return int(any(r["status"] != "PASS" or r["wire"] != "VERIFIED" for r in result["controls"]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--suite", required=True)
    parser.add_argument("--library", required=True)
    parser.add_argument("--acquisition", required=True, metavar="RUN.ATTEMPT")
    parser.add_argument("--receipt-version", type=int, choices=(14, 16, 18, 20), default=14)
    args = parser.parse_args()
    try:
        with args.archive.open("rb") as stream:
            result = audit(stream.read(LIMIT + 1), args.sha256, args.suite, args.library,
                           acquisition=args.acquisition, receipt_version=args.receipt_version)
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, EOFError, zipfile.BadZipFile,
            zlib.error):
        parser.error("invalid archive, source, acquisition or token evidence")
    print(json.dumps(result, sort_keys=True, indent=2))
    return exit_code(result)


if __name__ == "__main__":
    raise SystemExit(main())
