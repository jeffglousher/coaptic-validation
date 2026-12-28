"""Reconcile default DTLS-enabled Plugtest groups in a pinned hosted archive."""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
import zipfile
import zlib

from observe_block_replay import LIMIT, ROOT, digest, document, read_archive, require


PREFIX = ROOT + "census/"
PAIRS = (("coaptic", "coaptic"), ("coaptic", "coap-rs"), ("coap-rs", "coaptic"))
# Freeze the default CoAP#4 scenarios independently of the expected packets.
# CORE jumps from 23 to 31 and the Observe series omits 03.
SCENARIOS = {
    "CORE": (*range(1, 24), 31),
    "BLOCK": range(1, 7),
    "LINK": range(1, 10),
    "OBS": (1, 2, *range(4, 15)),
    "DTLS": range(1, 8),
}
CATALOG = Path(__file__).resolve().parents[2] / "crates/coaptic-plugtest/expectations/catalog.json"
STATUSES = ("PASS", "FAIL", "SKIP", "UNEXPECTED_SKIP", "EMPTY_CAPTURE", "WRONG_TOKEN_LENGTH")


def schedule():
    catalog = document(CATALOG.read_bytes())
    groups = {
        group: [f"TD_COAP_{group}_{n:02d}" for n in numbers]
        for group, numbers in SCENARIOS.items()
    }
    require(catalog.keys() == {td for ids in groups.values() for td in ids},
            "catalog differs from the default scenario roster")
    return {group: [(td, client, server) for td in ids for client, server in PAIRS]
            for group, ids in groups.items()}


def skip_allowed(name, server, *, generation=19):
    if name == "TD_COAP_DTLS_03":
        return generation == 1 and server == "coap-rs"
    if name.startswith("TD_COAP_OBS_"):
        if name in ("TD_COAP_OBS_13", "TD_COAP_OBS_14"):
            return generation < 19 and server == "coap-rs"
        if name == "TD_COAP_OBS_05":
            return generation < 17 and server == "coap-rs"
        if name in ("TD_COAP_OBS_07", "TD_COAP_OBS_08"):
            return generation < 15 and server == "coap-rs"
        if name == "TD_COAP_OBS_04":
            return generation < 13 and server == "coap-rs"
        if name == "TD_COAP_OBS_11":
            return generation < 11 and server == "coap-rs"
        if name == "TD_COAP_OBS_06":
            return generation < 9 and server == "coap-rs"
        if name == "TD_COAP_OBS_12":
            return generation < 7 and server == "coap-rs"
        if name == "TD_COAP_OBS_09":
            return generation < 5 and server == "coap-rs"
        return server == "coap-rs" and name not in ("TD_COAP_OBS_01", "TD_COAP_OBS_10")
    return name in ("TD_COAP_DTLS_02", "TD_COAP_DTLS_04", "TD_COAP_DTLS_05",
                    "TD_COAP_DTLS_06", "TD_COAP_DTLS_07")


def run_identity(acquisition, suite, library):
    if acquisition is None:
        return None
    require(type(acquisition) is str and
            re.fullmatch(r"[1-9][0-9]{0,19}\.[1-9][0-9]{0,19}", acquisition),
            "expected run.attempt")
    run, attempt = acquisition.split(".")
    return dict(suite=suite, library=library, run=run, attempt=attempt)


def reconcile(group, planned, raw, identity, *, generation=19):
    observed = {}
    if raw is not None:
        report = document(raw)
        fields = {"schema", "group", "rows"}
        require(generation in (1, 3, 5, 7, 9, 11, 13, 15, 17, 19), "unknown census generation")
        schema = f"plugtest-census/{generation + int(identity is not None)}"
        if identity is not None:
            fields.add("acquisition")
            require(report.get("acquisition") == identity, "wrong group acquisition")
        require(set(report) == fields and report["group"] == group
                and report["schema"] == schema and type(report["rows"]) is list,
                "wrong group receipt")
        for r in report["rows"]:
            require(type(r) is dict and set(r) == {"id", "client", "server", "status"}
                    and all(type(v) is str for v in r.values()), "unexpected receipt fields")
            key = r["id"], r["client"], r["server"]
            require(key in planned and key not in observed, "unknown or duplicate position")
            status = r["status"]
            require(status in STATUSES, "unknown result")
            require(status != "WRONG_TOKEN_LENGTH" or
                    r["id"] in ("TD_COAP_CORE_10", "TD_COAP_CORE_11", "TD_COAP_CORE_12"),
                    "wrong token fixture")
            allowed = skip_allowed(r["id"], r["server"], generation=generation)
            require(status != "SKIP" or allowed, "unexplained skip")
            require(status != "PASS" or not allowed, "pass for unavailable fixture")
            observed[key] = status
    return [dict(id=n, client=c, server=s, status=observed.get((n, c, s), "MISSING"))
            for n, c, s in planned]


# In release order. Each flag selects the roster immediately before a fixture
# change. Never infer the expected generation from the input under test.
HISTORIC = ("legacy_dtls", "pre_update", "pre_cancel", "pre_reset", "pre_loss",
            "pre_refresh", "pre_terminal", "pre_off", "pre_blocks")
HOSTED = {str(i * 2): {name: True} for i, name in enumerate(HISTORIC, 1)}
HOSTED["20"] = {}


def audit(archive, expected, suite, library, *, acquisition, **history):
    require(history.keys() <= set(HISTORIC) and all(type(flag) is bool for flag in history.values()),
            "unknown roster")
    selected = [i for i, name in enumerate(HISTORIC) if history.get(name)]
    require(len(selected) <= 1, "choose one historical roster")
    generation = 1 + 2 * (selected[0] if selected else len(HISTORIC))
    identity = run_identity(acquisition, suite, library)
    meta, files = read_archive(archive, expected, suite, library, (PREFIX,))
    groups = schedule()
    require(files.keys() <= {PREFIX + g + ".json" for g in groups}, "unrecognized census file")
    rows = []
    receipts = {}
    for group, planned in groups.items():
        raw = files.get(PREFIX + group + ".json")
        receipts[group] = digest(raw) if raw is not None else None
        rows.extend(reconcile(group, planned, raw, identity, generation=generation))
    counts = Counter(row["status"] for row in rows)
    return dict(schema="plugtest-inventory/3", archive_sha256=expected, suite_source=suite,
                dtls03_servers=["coaptic"] if generation == 1 else ["coaptic", "coap-rs"],
                stock_observe_blocks=generation >= 19, stock_observe_off=generation >= 17,
                stock_observe_refresh=generation >= 13, stock_observe_terminal=generation >= 15,
                stock_observe_reset=generation >= 9, stock_observe_loss=generation >= 11,
                stock_observe_update=generation >= 5, stock_observe_cancel=generation >= 7,
                acquisition=identity, bound_groups=[g for g, sha in receipts.items() if sha and identity],
                suite_dirty=meta["suite_dirty"], library_source=library, groups=receipts,
                scheduled=len(rows), counts=dict(counts), rows=rows,
                scope="Reported harness outcomes only. No packet verification or qualification.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--suite", required=True)
    parser.add_argument("--library", required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--acquisition", metavar="RUN.ATTEMPT",
                      help="expected workflow run ID and attempt from the job")
    mode.add_argument("--unbound", action="store_true",
                      help="read groups without run identity")
    roster = parser.add_mutually_exclusive_group()
    roster.add_argument("--pre-blocks", action="store_true",
                        help="require version 17/18 before stock OBS_13 and OBS_14")
    roster.add_argument("--pre-off", action="store_true",
                        help="require version 15/16 before stock OBS_05")
    roster.add_argument("--pre-terminal", action="store_true",
                        help="require version 13/14 before stock OBS_07 and OBS_08")
    roster.add_argument("--pre-refresh", action="store_true",
                        help="require version 11/12 receipts before the stock OBS_04 fixture")
    roster.add_argument("--pre-loss", action="store_true",
                        help="require version 9/10 receipts before the stock OBS_11 fixture")
    roster.add_argument("--pre-reset", action="store_true",
                        help="require version 7/8 receipts before the stock OBS_06 fixture")
    roster.add_argument("--pre-cancel", action="store_true",
                        help="require version 5/6 receipts before the stock OBS_12 fixture")
    roster.add_argument("--pre-update", action="store_true",
                        help="require version 3/4 receipts before the stock OBS_09 fixture")
    roster.add_argument("--legacy-dtls", action="store_true",
                        help="require version 1/2 receipts from the Coaptic-only loss server fixture")
    args = parser.parse_args()
    try:
        with args.archive.open("rb") as stream:
            report = audit(stream.read(LIMIT + 1), args.sha256, args.suite, args.library,
                           acquisition=args.acquisition, legacy_dtls=args.legacy_dtls,
                           pre_update=args.pre_update, pre_cancel=args.pre_cancel, pre_reset=args.pre_reset,
                           pre_loss=args.pre_loss, pre_refresh=args.pre_refresh, pre_terminal=args.pre_terminal,
                           pre_off=args.pre_off, pre_blocks=args.pre_blocks)
    except (OSError, EOFError, KeyError, RuntimeError, ValueError, zipfile.BadZipFile, zlib.error):
        parser.exit(2, "Invalid Plugtest archive, roster or source identity.\n")
    print(json.dumps(report, sort_keys=True, indent=2))
    return 0 if set(report["counts"]) <= {"PASS", "SKIP"} else 1


if __name__ == "__main__":
    raise SystemExit(main())
