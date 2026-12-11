"""Attach a finished reuse screen and its own build record to a common run."""
import argparse
import json
from pathlib import Path
import re

from bundle import load, combine
from report import render
from stability_audit import regrade


def attach(common, preflight, record):
    if "reuse" in common:
        raise ValueError("use the original report to avoid overwriting earlier results")
    original = combine(common, common["host_control"])
    if record["build"]["suite"] != preflight["suite_checkout"]:
        raise ValueError("wrong preflight checkout")
    command = preflight["bundled_build"]["command"]
    command[command.index("--target-dir") + 1] = "<target>"
    for peer in preflight["implementations"].values():
        peer.pop("command", None)
    record["preflight"] = preflight
    regrade(record, original)
    return dict(original, reuse=record)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("common", "preflight", "screen", "output"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    data = attach(load(args.common), load(args.preflight), load(args.screen))
    encoded = json.dumps(data, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    if re.search(r"(?i)[a-z]:\\\\|/home/|/Users/|\.rustup|\.t3[/\\]", encoded):
        raise ValueError("local path in record")
    markdown = render(json.loads(encoded))
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / "results.json").write_text(encoded + "\n", encoding="utf-8")
    (args.output / "matrix.md").write_text(markdown, encoding="utf-8")
