"""Check stock OBS_13/14 receipts. These counts cannot prove packet contents."""
import argparse
import json
from pathlib import Path
import zipfile
import zlib

import plugtest_census as census
from observe_block_replay import LIMIT, ROOT, digest, document, read_archive, require


DIRECTORY = ROOT + "stock-block-observe/"
STARTS = {"TD_COAP_OBS_13": ((2000, 2000, 2000),),
          "TD_COAP_OBS_14": ((32, 2000, 64), (2000, 64, 2000))}
PROFILES = ("scheduled", "explicit")
SAME = "block2_gets_matching_registration"
OTHER = "block2_gets_distinct_from_registration"
UNKNOWN = "block2_gets_without_registration"


def count(n):
    return type(n) is int and 0 <= n <= 2**32 - 1


def check_start(row, initial, sizes):
    require(type(row) is dict and row.keys() == {"start", "counts", "puts", "content", "continue_more"},
            "unexpected start receipt")
    s, c = row["start"], row["counts"]
    require(type(s) is dict and s.keys() == {"initial", "packets", "published", "deliveries",
            "matching_bodies", "matching_formats", "publisher_verified", "taps_verified", "passed"}
            and type(c) is dict and c.keys() == {"run_error", "registration_gets", SAME, OTHER,
                                                UNKNOWN, "undecodable"}, "start fields")
    require(all(type(flag) is bool for flag in (s["passed"], s["publisher_verified"],
                s["taps_verified"], c["run_error"])) and s["passed"] != c["run_error"], "grade flags")
    sizes_seen = s["deliveries"]
    require(type(sizes_seen) is list and len(sizes_seen) <= 3 and all(map(count, sizes_seen))
            and all(map(count, [s["initial"], s["packets"], s["published"], s["matching_bodies"],
                                s["matching_formats"], c["registration_gets"], c[SAME], c[OTHER],
                                c[UNKNOWN], c["undecodable"], row["puts"], row["content"],
                                row["continue_more"]])), "invalid counts")
    published, n = s["published"], len(sizes_seen)
    follow = c[SAME] + c[OTHER] + c[UNKNOWN]
    require(s["initial"] == initial and n <= published <= min(3, n + 1)
            and s["matching_bodies"] <= sum(a == b for a, b in zip(sizes_seen, sizes))
            and s["matching_formats"] <= n, "inconsistent application counts")
    require(c["registration_gets"] or not (c[SAME] or c[OTHER]), "continuation without registration")
    known = (c["registration_gets"] + follow + c["undecodable"] + row["puts"]
             + row["content"] + row["continue_more"])
    require(known <= s["packets"], "impossible packet totals")
    if s["publisher_verified"]:
        large = sizes[:published].count(2000)
        # PUT and 2.31 totals cover both routes. A failed observer may
        # send unexpected traffic even with a verified publication.
        publisher_puts = published + large
        require(published > 0 and row["puts"] >= publisher_puts
                and known - min(large, row["continue_more"]) + publisher_puts <= s["packets"],
                "publication counts")
    if s["taps_verified"]:
        require(s["packets"] > 0 and (not s["publisher_verified"] or s["packets"] > 2 * publisher_puts),
                "empty observer tap")
    if s["passed"]:
        large = sizes.count(2000)
        require(s["taps_verified"] and s["publisher_verified"] and s["matching_bodies"] == 3
                and s["matching_formats"] == 3 and c["registration_gets"] == 1
                and (c[SAME], c[OTHER], c[UNKNOWN], c["undecodable"]) == (0, large, 0, 0)
                and row["puts"] == 3 + large and row["continue_more"] <= large
                and row["content"] == 3 + large and s["packets"] == 4 * (3 + large),
                "pass contradicted by start")
    return dict(initial=initial, expected=list(sizes), deliveries=sizes_seen,
                unconfirmed_publications=3 - published, missing_deliveries=3 - n,
                passed=s["passed"], published=published, publisher_verified=s["publisher_verified"],
                taps_verified=s["taps_verified"], matching_bodies=s["matching_bodies"],
                matching_formats=s["matching_formats"], registration_gets=c["registration_gets"],
                reused=c[SAME], distinct=c[OTHER], unknown=c[UNKNOWN], undecodable=c["undecodable"],
                packets=s["packets"], puts=row["puts"], content=row["content"],
                continue_more=row["continue_more"])


def receipt(raw, td, profile, identity):
    obj = document(raw)
    fields = {"schema", "group", "rows", "case", "profile"}
    if identity is not None:
        fields.add("acquisition")
        require(obj.get("acquisition") == identity, "wrong acquisition")
    require(obj.keys() == fields and obj["schema"] == "plugtest-census/" + ("20" if identity else "19")
            and obj["group"] == "STOCK_BLOCK_OBSERVE" and obj["profile"] == profile, "wrong profile")
    case = obj["case"]
    require(type(case) is dict and case.get("status") in ("PASS", "FAIL")
            and case == dict(id=td, client="coaptic", server="coap-rs", status=case["status"]), "wrong case")
    rows = obj["rows"]
    require(type(rows) is list and len(rows) == len(STARTS[td]), "missing or extra start")
    starts = [check_start(row, i, sizes) for i, (row, sizes) in enumerate(zip(rows, STARTS[td]))]
    require(all(s["passed"] for s in starts) == (case["status"] == "PASS"), "case and starts disagree")
    return case["status"], starts


def audit(archive, expected, suite, library, *, acquisition):
    schedule = census.audit(archive, expected, suite, library, acquisition=acquisition)
    grades = {r["id"]: r["status"] for r in schedule["rows"]
              if r["server"] == "coap-rs" and r["client"] == "coaptic" and r["id"] in STARTS}
    _, files = read_archive(archive, expected, suite, library, (DIRECTORY,))
    rows = []
    for td in STARTS:
        for profile in PROFILES:
            data = files.pop(f"{DIRECTORY}{td}-{profile}.json", None)
            scheduled = grades[td] if profile == "scheduled" else None
            status, starts = ("MISSING", []) if data is None else receipt(data, td, profile, schedule["acquisition"])
            if scheduled not in (None, "MISSING") and data is not None:
                require(scheduled == status, "contradictory group and case receipts")
            rows.append(dict(id=td, profile=profile, census=scheduled, grade=status, starts=starts,
                             receipt_sha256=digest(data) if data is not None else None))
    require(not files, "unexpected stock block receipt")
    return dict(schema="observe-stock-block-receipts/1", archive_sha256=expected,
                suite_source=suite, library_source=library, suite_dirty=schedule["suite_dirty"],
                acquisition=schedule["acquisition"], group_sha256=schedule["groups"]["OBS"],
                client="coaptic", server="coap-rs", rows=rows,
                scope="Reported counts only. No packet replay, causal attribution or qualification. "
                      "Explicit 1024 controls cannot replace scheduled implicit requests.")


def exit_status(report):
    return int(any(r["grade"] != "PASS" or r["census"] not in (None, "PASS") for r in report["rows"]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    for name in ("sha256", "suite", "library"):
        parser.add_argument("--" + name, required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--acquisition", metavar="RUN.ATTEMPT")
    mode.add_argument("--unbound", action="store_true")
    args = parser.parse_args()
    try:
        with args.archive.open("rb") as stream:
            report = audit(stream.read(LIMIT + 1), args.sha256, args.suite, args.library,
                           acquisition=args.acquisition)
    except (EOFError, KeyError, OSError, RuntimeError, ValueError, TypeError, zipfile.BadZipFile, zlib.error):
        parser.exit(2, "Check source, acquisition, schedule and stock Observe receipts.\n")
    print(json.dumps(report, sort_keys=True, indent=2))
    return exit_status(report)


if __name__ == "__main__":
    raise SystemExit(main())
