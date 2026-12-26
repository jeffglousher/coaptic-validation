"""Check the independent wait-control artifact and review counterexamples."""
from copy import deepcopy
import json
from pathlib import Path
import sys

from wait_control import grade


def check(data):
    if grade(data) != data["decision"]:
        raise ValueError("invalid decision")
    changes = (
        lambda d, w: d.pop("preflight"),
        lambda d, w: d.update(runner="wrong"),
        lambda d, w: d.update(artifact="incorrect"),
        lambda d, w: w.update(mode="changed"),
        lambda d, w: w.update(idle_ns=100_000_000_000),
        lambda d, w: w["before_idle"].update(cpu_seconds=-10),
        lambda d, w: w["after_idle"].update(cpu_seconds=float("nan")),
        lambda d, w: w["reads"].pop(),
        lambda d, w: d["windows"].__setitem__(3, w),
    )
    for index, change in enumerate(changes):
        altered = deepcopy(data)
        change(altered, altered["windows"][0])
        try:
            grade(altered)
        except (KeyError, ValueError):
            continue
        raise AssertionError(f"accepted alteration {index}")
    print("Rejected", len(changes), "wait-control alterations")


if __name__ == "__main__":
    record = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    check(record.get("wait_control", record))
