"""Bind a process campaign to the common record without replacing earlier grades."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re

from bundle import combine, load
from process_audit import audit, verify_campaign
from report import render


def attach(common, capture, prepared, build):
    if "process_campaign" in common:
        raise ValueError("use the original common record to avoid replacing observations")
    result = combine(common, common["host_control"])
    manifest = audit(capture)
    if not all(build.get(k) for k in ("rustc", "cargo", "compiler", "backend", "target", "flags")):
        raise ValueError("incomplete build record")
    for peer in capture["executables"].values():
        peer.pop("path", None)
    payload = json.dumps(capture, sort_keys=True, separators=(",", ":"), allow_nan=False)
    campaign = dict(capture=capture, manifest=manifest, prepared=prepared, build=build,
                    capture_sha256=sha256(payload.encode()).hexdigest())
    verify_campaign(campaign)
    result["process_campaign"] = campaign
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("common", "capture", "prepared", "build", "output"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    record = attach(load(args.common), load(args.capture), load(args.prepared), load(args.build))
    encoded = json.dumps(record, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    if re.search(r"(?i)[a-z]:\\\\|/home/|/Users/|\.rustup|\.t3[/\\]", encoded):
        raise ValueError("local path detected, inspect before sharing")
    markdown = render(json.loads(encoded))
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / "results.json").write_text(encoded + "\n", encoding="utf-8")
    (args.output / "matrix.md").write_text(markdown, encoding="utf-8")


if __name__ == "__main__":
    main()
