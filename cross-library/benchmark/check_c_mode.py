"""Replay the native client checks for the C callback ledger, outside comparison."""
from copy import deepcopy
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools/benchmark"))
from native_diagnostic import validate_c_handler, matched_packets, validate_report
from replay import require

MODES = (("libcoap", "unprotected", "piggyback"),
         ("libcoap", "oscore", "separate-con"),
         ("libcoap-handler", "unprotected", "piggyback"),
         ("libcoap-handler", "unprotected", "separate-con"))


def verify(run, host):
    require(run["server"] != host["server_hashes"]["libcoap"]
            and run["source"] == host["c_build"]["commit"] and run["client"] == host["client_hash"],
            "unmatched C control source")
    expected = {(size, *mode) for size in (64, 4096) for mode in MODES}
    for raw in run["rows"]:
        report = raw["report"]
        name, size = raw["server_kind"], report["bytes"]
        security, shape = report["security"], raw["expected_exchange"]
        cell = size, name, security, shape
        require(cell in expected, "duplicate or unexpected C mode")
        expected.remove(cell)
        validate_c_handler(raw["server_resources"], name, size, security, shape)
        validate_report(report, size, 32, "spin", security, 400)
        packets = matched_packets(name, security, shape, size, 32, 4,
                                  concurrency=1, message_type="con", profile="host-control")
        require(raw["observed_sources"]["suite"]["revision"] == run["runner"]
                and raw["observed_sources"]["core"]["revision"] == host["build"]["sources"]["core"]["commit"]
                and all(not entry["status"] for entry in raw["observed_sources"].values())
                and raw["server_sha256"] == run["server"] and raw["client_sha256"] == run["client"]
                and report["sent_datagrams"] == report["received_datagrams"] == packets
                and report["warmup"] == 4 and report["operation_deadline_ms"] == 1000
                and report["bootstrap_echo_retries"] == int(security == "oscore"), "changed C control")
    require(not expected, "missing C handler modes")


if __name__ == "__main__":
    record = json.loads(Path(sys.argv[1]).read_bytes())
    run, host = record["c_mode_control"], record["paired_host"]
    verify(run, host)
    for change in (
        lambda rows: rows.pop(),
        lambda rows: rows[0]["server_resources"].update(handler="handler-piggyback"),
        lambda rows: rows[1]["server_resources"].update(security="unprotected"),
        lambda rows: rows[2].update(server_kind="libcoap"),
        lambda rows: rows[3].update(server_sha256=host["c_build"]["sha256"]),
        lambda rows: rows[4]["server_resources"].update(representation_heap_bytes=1024),
        lambda rows: rows[5]["report"].update(bootstrap_echo_retries=0),
        lambda rows: rows[6]["report"].update(received_datagrams=1),
    ):
        data = deepcopy(run)
        ordered = {(row["report"]["bytes"], row["server_kind"], row["report"]["security"],
                    row["expected_exchange"]): row for row in data["rows"]}
        change_rows = [ordered[(size, *mode)] for size in (64, 4096) for mode in MODES]
        before = deepcopy(change_rows)
        change(change_rows)
        if change_rows == before:
            raise AssertionError("ineffective mutation")
        data["rows"] = change_rows
        try:
            verify(data, host)
        except ValueError:
            continue
        raise AssertionError("accepted changed C mode receipt")
    print("Rejected eight C startup receipt alterations")

