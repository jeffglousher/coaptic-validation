"""Counterexamples for the grouped diagnostic."""
from copy import deepcopy
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools/benchmark"))
from group_control import verify, fingerprint


def check(run):
    verify(run)
    def duplicate(rows):
        rows[3].update(raw=rows[0]["raw"], summary=rows[0]["summary"])
    for change in (
        duplicate,
        lambda rows: rows[0]["raw"].update(cpu_boundary="through formatting"),
        lambda rows: rows[0]["raw"].update(resource_window_ns=1),
        lambda rows: rows[0]["raw"]["report"]["latencies_ns"].__setitem__(0, 1_100_000_000),
        lambda rows: rows[1]["raw"]["report"].update(verified_completions=[800, 0]),
        lambda rows: rows[1]["raw"]["report"].update(peak_pending=1),
        lambda rows: rows[1]["raw"]["server_resources"].update(tx_body_slots=1),
        lambda rows: rows[1]["raw"]["report"].update(sent_datagrams=1),
        lambda rows: rows[1]["raw"]["after"]["server"].update(cpu_system_seconds=1e6),
        lambda rows: rows[1]["raw"].update(server_sha256="0" * 64),
    ):
        data = deepcopy(run)
        change(data["rows"])
        del data["seal"]
        data["seal"] = fingerprint(data)
        try:
            verify(data)
        except ValueError:
            continue
        raise AssertionError("accepted altered measurement")
    data = deepcopy(run)
    data["runner"]["commit"] = "0" * 40
    try:
        verify(data)
    except ValueError:
        print("Rejected 11 grouped-window alterations")
        return
    raise AssertionError("accepted altered runner")


if __name__ == "__main__":
    report = json.loads(Path(sys.argv[1]).read_text(encoding="utf8"))
    verify(report["group_control"])
    check(report.get("paired_control", report["group_control"]))
    if "paired_control" in report:
        for field in ("dispatch_indices", "start_delays_ns", "timing_heap_bytes", "overlapping_completions"):
            run = deepcopy(report["paired_control"])
            raw = run["rows"][1]["raw"]["report"]
            if field == "timing_heap_bytes":
                raw[field] -= 1
            elif field == "overlapping_completions":
                raw[field].reverse()
                if raw[field][0] == raw[field][1]:
                    raw[field][0] -= 1
                    raw[field][1] += 1
            elif field == "dispatch_indices":
                del raw[field], raw["start_delays_ns"]
            else:
                raw[field][0] += 1
            del run["seal"]
            run["seal"] = fingerprint(run)
            try:
                verify(run)
            except ValueError:
                continue
            raise AssertionError(f"accepted altered {field}")
        print("Rejected four paired schedule alterations")
