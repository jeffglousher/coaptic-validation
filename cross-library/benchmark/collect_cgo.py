"""Rebuild a supplemental C and Go pair proof from prepared, pinned images."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys

import benchmark
import cgo_application
import cgo_handshake

MODES = {"stdio": cgo_handshake, "udp": cgo_application}


def collect(go, c, mode, directory, diagnostic=False):
    """Keep the two transports independent, preserving any successful sibling."""
    module = MODES[mode]
    path = directory / ("cgo-" + mode + ("-pilot" if diagnostic else "") + ".json")
    if path.exists():
        raise FileExistsError("refuse to replace an existing proof")
    revision = benchmark.git(benchmark.SUITE.parent, "rev-parse", "HEAD")
    partial = path.with_suffix(".incomplete.json")
    if partial.exists():
        raise FileExistsError("refuse to replace an interrupted proof")
    prefix = []
    stage = "collection"
    try:
        doc = module.acquire(go, c, revision, diagnostic=diagnostic, record=prefix.append)
        stage = "verification"
        verdicts = module.verify(doc, revision, diagnostic=diagnostic)
        if prefix != doc["rows"]:
            raise ValueError("lost acquisition prefix")
    except Exception as exc:
        reason = "timeout" if isinstance(exc, TimeoutError) else "invalid or incomplete evidence"
        failure = dict(suite=revision, mode=mode, diagnostic=diagnostic, phase=stage, reason=reason,
                       accepted=False, completed_prefix=prefix)
        with partial.open("xb") as stream:
            stream.write(json.dumps(failure, sort_keys=True, allow_nan=False).encode())
        raise
    raw = (json.dumps(doc, sort_keys=True, separators=(",", ":"), allow_nan=False)+"\n").encode()
    if len(raw) > 65536:
        raise ValueError("proof outside 64 KiB budget")
    with path.open("xb") as stream:
        stream.write(raw)
    print(mode, revision, sha256(raw).hexdigest(), *verdicts, flush=True)
    return all(item == "PASS" for item in verdicts)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("go", type=Path)
    parser.add_argument("c", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--diagnostic", action="store_true")
    parser.add_argument("--mode", choices=tuple(MODES))
    args = parser.parse_args()
    args.output.mkdir(exist_ok=False)
    status = 0
    for mode in ([args.mode] if args.mode else MODES):
        try:
            if not collect(args.go, args.c, mode, args.output, args.diagnostic):
                status = max(status, 1)
        except Exception as exc:
            # Native errors may include session secrets. Do not log the text.
            print(mode, "incomplete", type(exc).__name__, file=sys.stderr)
            status = 2
    return status


if __name__ == "__main__":
    sys.exit(main())
