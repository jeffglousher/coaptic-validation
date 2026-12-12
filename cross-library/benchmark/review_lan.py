"""Local-only aggregate review aid. No upload, publication or access to private device files."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import sys



# Keep acquisition identity checks separate from the output whitelist.
EXPECTED = {
    "ethernet_trial": "706fca48fcd9d742948505641266dff9e12bd28a4d69f567f4999a2248ea4c8c",
    "lan_client": "f0f2646bbc1199f5a67e557d57e0eca00079ddf3ee26c394401c00529c9615a5",
}


def aggregate(record):
    for key, digest in EXPECTED.items():
        raw = json.dumps(record[key], sort_keys=True, allow_nan=False).encode()
        if sha256(raw).hexdigest() != digest:
            raise ValueError("unreviewed section")
    import check_ethernet
    import check_lan_client
    first = record["ethernet_trial"]["capture"]
    direct = check_ethernet.verify(first)
    relayed, summaries = check_lan_client.verify(record["lan_client"], first["events"][3][2]["run_id"])
    # Reconstruct from counts. Never pass through capture dictionaries,
    # diagnostics, timestamps, device labels, strings or individual samples.
    active = next(x for x in summaries if x[0] == "C")
    return dict(review_only=True, topology="Ethernet LAN", protection="unprotected",
                direct_reads=len(direct), relayed_reads=len(relayed),
                relayed_blockwise=sum(x["path"] == "large" for x in relayed),
                management_burst_probes=active[1], management_other_probes=active[3],
                burst_median_ms=round(active[2]), other_median_ms=round(active[4]),
                scope="Small sample. Management latency only. No cloud or Bluetooth rate claim.")


def unique(items):
    obj = dict(items)
    if len(obj) != len(items):
        raise ValueError("duplicate key")
    return obj


def controls(record):
    expected = aggregate(record)
    allowed = dict(review_only=True, topology="Ethernet LAN", protection="unprotected",
                   direct_reads=96, relayed_reads=72, relayed_blockwise=24,
                   management_burst_probes=6, management_other_probes=994,
                   burst_median_ms=7, other_median_ms=3,
                   scope="Small sample. Management latency only. No cloud or Bluetooth rate claim.")
    if json.dumps(expected, sort_keys=True) != json.dumps(allowed, sort_keys=True):
        raise ValueError("unreviewed output")
    try:
        json.loads('{"inner":{"a":1,"a":2}}', object_pairs_hook=unique)
    except ValueError:
        pass
    else:
        raise AssertionError("duplicate key accepted")
    for key in EXPECTED:
        for field in ("diagnostics", "address", "extra"):
            altered = {key: deepcopy(record[key])}
            altered[key]["capture"]["groups"][0][field] = "synthetic-private-marker"
            try:
                aggregate({**record, **altered})
            except ValueError:
                continue
            raise AssertionError("accepted unreviewed input")
    if aggregate({**record, "extra": "synthetic-private-marker"}) != expected:
        raise AssertionError("unrelated field changed output")
    return expected


if __name__ == "__main__":
    try:
        summary = controls(json.loads(Path(sys.argv[1]).read_bytes(), object_pairs_hook=unique))
    except Exception:
        raise SystemExit("Local review rejected. Inspect the input privately.") from None
    print(json.dumps(summary, allow_nan=False))
