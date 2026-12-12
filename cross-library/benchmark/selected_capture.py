"""Record two same-socket Observe selectors against each independent process server."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools/interop"))
import observe_controls as oc
import run

MODES = ("query", "fetch")
SERVERS = ("libcoap", "coaptic")


def sources():
    return {p.name: sha256(p.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
            for p in (Path(__file__), Path(oc.__file__), Path(run.__file__))}


def capture(binaries, hashes):
    def digest():
        return {k: sha256(p.read_bytes()).hexdigest() for k, p in binaries.items()}

    runner = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    if subprocess.check_output(["git", "status", "--porcelain"]):
        raise ValueError("dirty suite")
    if digest() != hashes:
        raise ValueError("wrong binaries")
    rows = {}
    for name in SERVERS:
        for mode in MODES:
            traces = []
            with run.Server(binaries[name], "udp") as service:
                try:
                    row = oc.selected_lifecycle(service.number, mode, traces, strict_refusal=None)
                except (OSError, AssertionError) as exc:
                    row = dict(passed=False, selection=mode, trace=traces[0], error=str(exc)[:256])
                rows[f"{name}-{mode}"] = dict(row, ready=service.ready)
    if digest() != hashes:
        raise ValueError("peer executable changed")
    return dict(runner=runner, sources=sources(), binary_hashes=hashes, rows=rows)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("record", type=Path)
    parser.add_argument("output", type=Path)
    for name in SERVERS:
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    expected = json.loads(args.record.read_bytes())["process_campaign"]["build"]["binary_hashes"]
    data = capture({k: getattr(args, k) for k in SERVERS}, {k: expected[k] for k in SERVERS})
    with args.output.open("x", encoding="utf8") as fp:
        json.dump(data, fp, indent=2)
    for key, row in data["rows"].items():
        print(key, row["passed"], len(row["trace"]), row.get("error", ""))
