"""Locate missed pacing deadlines in a complete native UDP diagnostic."""
import argparse
import hashlib
import json
from pathlib import Path

from native_diagnostic import SERVER_KINDS, validate_report


def _unique(items):
    row = dict(items)
    if len(row) != len(items):
        raise ValueError("duplicate JSON field")
    return row


def _invalid_number(value):
    raise ValueError("non-finite JSON number")


def _runs(samples):
    """Group consecutive late requests in dispatch order, even with reordered replies."""
    runs = []
    for i, sample in enumerate(samples):
        if sample["outcome"] == "on_time":
            continue
        if not runs or runs[-1]["last"] != i - 1:
            runs.append(dict(first=i, last=i, late_at_dispatch=0, late_after_dispatch=0,
                             max_start_delay_ns=0, max_service_ns=0, max_scheduled_ns=0))
        run = runs[-1]
        run["last"] = i
        run[sample["outcome"]] += 1
        for key in ("start_delay_ns", "service_ns", "scheduled_ns"):
            run["max_" + key] = max(run["max_" + key], sample[key])
    for run in runs:
        following = run["last"] + 1
        run["next_on_time"] = following if following < len(samples) else None
    return runs


def analyze(raw, *, rate, operations, group_width=1):
    """For an already attributed native-cost record, derive timing observations only."""
    if (type(rate) is not int or not 1 <= rate <= 1_000_000
            or type(operations) is not int or not 1 <= operations <= min(60_000, 120 * rate)
            or type(group_width) is not int or not 1 <= group_width <= 4):
        raise ValueError("invalid paced workload")
    if (not isinstance(raw, dict) or raw.get("schema") != "coaptic-native-cost/1"
            or raw.get("passed", True) is not True or raw.get("server_kind") not in SERVER_KINDS
            or type(raw.get("requested_operations_per_second")) is not int
            or raw["requested_operations_per_second"] != rate
            or type(raw.get("admission_diagnostics")) is not bool
            or not isinstance(raw.get("report"), dict)):
        raise ValueError("expected a complete paced native-cost record")
    r = raw["report"]
    n = raw.get("concurrency")
    grouped = group_width > 1
    if (type(r.get("bytes")) is not int or not 1 <= r["bytes"] <= 65536
            or r.get("policy") not in ("sleep1", "spin", "readable")
            or r.get("security") not in ("unprotected", "oscore")
            or (grouped and n != group_width)
            or (raw.get("independent_endpoints") and raw["server_kind"] not in ("coaptic-mio", "coaptic-async"))
            or (r["policy"] == "readable" and (n != 1 or raw.get("message_type") != "con"))
            or "dispatch_indices" not in r or "start_delays_ns" not in r):
        raise ValueError("missing paired samples or mismatched profile")
    # Check call ownership, feasibility, and native pacing counters before
    # using the completion-order arrays. Preserve the original capture.
    validate_report(r, r["bytes"], operations, r["policy"], r["security"], rate, n,
                    raw.get("message_type"), raw["admission_diagnostics"],
                    raw.get("independent_endpoints"), grouped)
    samples = [None] * operations
    for pos, (i, delay, service) in enumerate(zip(
            r["dispatch_indices"], r["start_delays_ns"], r["latencies_ns"], strict=True)):
        slot = i - i % group_width
        due = slot * 10**9 // rate
        # The client compares ungrouped lateness with one truncated period.
        # Groups use the next absolute slot, including fractional carry.
        period = (slot + group_width) * 10**9 // rate - due if grouped else 10**9 // rate
        scheduled = delay + service
        if delay >= period:
            outcome = "late_at_dispatch"
        elif scheduled >= period:
            outcome = "late_after_dispatch"
        else:
            outcome = "on_time"
        samples[i] = dict(dispatch=i, completion=pos, due_ns=due, period_ns=period,
                          start_delay_ns=delay, service_ns=service, scheduled_ns=scheduled, outcome=outcome)

    runs = _runs(samples)
    before = sum(row["late_at_dispatch"] for row in runs)
    after = sum(row["late_after_dispatch"] for row in runs)
    if before != r["pacing_missed_period_operations"]:
        raise ValueError("missed dispatch count disagrees with client")
    return dict(schema="native-deadline-trace/1", server=raw["server_kind"], rate=rate,
                operations=operations, concurrency=n, group_width=group_width,
                security=r["security"], policy=r["policy"], message_type=r["message_type"],
                bytes=r["bytes"], on_time=operations - before - after, late=before + after,
                late_at_dispatch=before, late_after_dispatch=after, runs=runs, samples=samples)


def replay(data, sha256, **workload):
    if hashlib.sha256(data).hexdigest() != sha256:
        raise ValueError("changed native receipt")
    raw = json.loads(data, object_pairs_hook=_unique, parse_constant=_invalid_number)
    if not isinstance(raw, dict) or raw.get("passed") is not True:
        raise ValueError("need successful native_diagnostic.py output")
    return dict(receipt_sha256=sha256, **analyze(raw, **workload))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("receipt", type=Path)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--rate", type=int, required=True)
    parser.add_argument("--operations", type=int, required=True)
    parser.add_argument("--group-width", type=int, default=1)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = replay(args.receipt.read_bytes(), args.sha256, rate=args.rate,
                    operations=args.operations, group_width=args.group_width)
    with args.output.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(result, stream, indent=2, allow_nan=False)
        stream.write("\n")
    print(f'{result["late"]} of {args.operations} replies late in {len(result["runs"])} runs, '
          f'{result["late_at_dispatch"]} already late at dispatch, '
          f'{result["late_after_dispatch"]} crossed the deadline after dispatch')


if __name__ == "__main__":
    main()
