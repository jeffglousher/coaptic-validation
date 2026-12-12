"""Check candidate process receipts without transferring the historical grade."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import sys

from process_audit import audit
from replay import require


def timing(row):
    from run import summary
    samples = row["samples_ns"]
    request, host = samples["request"], samples["host_total"]
    require(row["requested_samples"] == 3 and len(request) == len(host) <= 3
            and all(type(a) is type(b) is int and 0 < a <= b for a, b in zip(request, host)),
            "unmatched request and process samples")
    failures = row["sample_failures"]
    require(row["failures"] == len(failures) == int(len(host) < 3), "hidden failures")
    if failures:
        require(failures[0]["sample_index"] == len(host) and failures[0]["error"]
                and "serial_host_requests_per_second" not in row, "invalid sample failure")
    else:
        require(0 < row["serial_host_requests_per_second"] <= 3e9 / sum(host),
                "impossible serial rate")
    if host:
        for key in ("request", "host_total"):
            require(row[key+"_ns"] == summary(samples[key])
                    and row[key+"_us"] == summary([v/1000 for v in samples[key]]),
                    "changed timing summary")


def verify(report):
    record = report["candidate_process"]
    capture = record["capture"]
    old = report["process_campaign"]
    candidate = report["selected_observe"]["fixed"]
    binaries = {**old["build"]["binary_hashes"], **candidate["binary_hashes"]}
    require(capture["executables"] == {k: {"sha256": h} for k, h in binaries.items()}
            and capture["source"] == candidate["prepared"]["core"]["commit"]
            and capture["suite_source"] == "fd13ceb2bf5ded8a5000068a523fcf1b84ae90e5"
            and capture["iterations"] == 3, "changed source or process peers")
    require(record["suite_inputs"] == candidate["prepared"]["suite"]["inputs"]
            and record["build_tree"] == record["run_tree"] and len(record["run_tree"]) == 64
            and record["build_archive"] == candidate["prepared"]["suite"]["archive_sha256"],
            "process inputs changed between compilation and execution")
    rows = capture["cases"]
    require([x["name"] for x in rows] == [x["name"] for x in old["capture"]["cases"]]
            and all(type(x["passed"]) is bool for x in rows), "changed case list")
    for observed, reference in zip(rows, old["capture"]["cases"]):
        if observed["passed"]:
            keys = set(reference["evidence"])
            if observed["name"] == "observe:coaptic":
                from observe_counter import replay
                keys.add("trace")
                result = observed["evidence"]
                require("trace" in result and replay(result["trace"]) ==
                        {k: v for k, v in result.items() if k != "trace"}, "Observe replay")
            require(set(observed) == {"name", "passed", "evidence"}
                    and set(observed["evidence"]) == keys,
                    "missing case evidence")
    require([b["pair"] for b in capture["benchmarks"]] ==
            [b["pair"] for b in old["capture"]["benchmarks"]], "missing timing pair")
    for row in capture["benchmarks"]:
        timing(row)
    require(audit(capture) == old["manifest"], "changed case catalog")
    encoded = json.dumps(capture, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    require(sha256(encoded).hexdigest() == record["sha256"], "changed candidate capture")
    return {row["name"]: "PASS" if row["passed"] else "FAIL" for row in rows}


if __name__ == "__main__":
    data = json.loads(Path(sys.argv[1]).read_bytes())
    result = verify(data)
    for change in (
        lambda x: next(row for row in x["capture"]["cases"]
                       if row["name"] == "observe:coaptic")["evidence"]["trace"].pop(),
        lambda x: x["capture"]["benchmarks"].pop(),
        lambda x: x["capture"]["benchmarks"][0]["samples_ns"]["host_total"].__setitem__(0, 1),
        lambda x: x["capture"]["benchmarks"][0]["request_ns"].update(p95=0),
        lambda x: x["capture"]["cases"][0].update(evidence={}),
        lambda x: x.update(build_tree="0"*64),
        lambda x: x["capture"].update(source=data["process_campaign"]["capture"]["source"]),
        lambda x: x["capture"].update(executables=data["process_campaign"]["capture"]["executables"]),
        lambda x: x["capture"]["cases"].pop(),
        lambda x: x["capture"]["cases"][0].update(passed=1),
        lambda x: x["capture"]["cases"][1].update(passed=False),
    ):
        bad = deepcopy(data["candidate_process"])
        change(bad)
        try:
            verify({**data, "candidate_process": bad})
        except (AssertionError, ValueError):
            continue
        raise AssertionError("accepted inconsistent candidate evidence")
    print(f"Verified {len(result)} candidate receipts and rejected eleven alterations.")
