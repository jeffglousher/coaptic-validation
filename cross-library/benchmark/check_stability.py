"""Negative controls for R-REUSE-300 and host process memory."""
from copy import deepcopy
import json
from pathlib import Path
import sys

from stability_audit import regrade
from process_memory import memory_rows
import wire


def alias(peers):
    port = peers["coaptic"][0]["reads"][0]["datagrams"][0]["local_port"]
    for read in peers["coap-rs"][0]["reads"]:
        for packet in read["datagrams"]:
            packet["local_port"] = port


def check(common):
    record = common["reuse"]
    baseline = regrade(record, common)
    mutations = (
        lambda r, p: r.update(duration_ns=299_999_999_999),
        lambda r, p: r.update(script_sha256="0"*64),
        lambda r, p: r["build"]["core"].update(candidate_commit="0"*40),
        lambda r, p: r["hashes"].update(coaptic=r["hashes"]["go-coap"]),
        lambda r, p: r["preflight"]["bundled_build"].update(exit=1),
        lambda r, p: p["libcoap"].pop(),
        lambda r, p: p["coaptic"][2]["reads"].pop(),
        lambda r, p: p["coaptic"][0]["reads"][0]["datagrams"].extend([None, {}]),
        lambda r, p: p["coaptic"][0]["reads"][20]["datagrams"][1].update(hex="60000000"),
        lambda r, p: p["coaptic"][1]["after"].update(peak_wset=1),
        lambda r, p: p["coaptic"][1]["reads"][0].update(start_ns=0),
        lambda r, p: alias(p),
    )
    for index, change in enumerate(mutations):
        data = deepcopy(record)
        change(data, data["observations"])
        try:
            regrade(data, common)
        except (ValueError, wire.Mismatch, StopIteration):
            continue
        raise AssertionError(f"accepted alteration {index}")
    data = deepcopy(record)
    data["observations"]["coaptic"][2]["after"]["private"] += 16 * 1024 * 1024
    if regrade(data, common)["coaptic"]["status"] != "FAIL":
        raise AssertionError("memory growth ignored")
    data = deepcopy(common["host_control"])
    data["rows"][0]["raw"]["after"]["client"]["memory"]["peak_wset"] = 1
    try:
        list(memory_rows(data))
    except ValueError:
        pass
    else:
        raise AssertionError("impossible high water accepted")
    print("Rejected", len(mutations) + 2, "alterations")
    print(json.dumps(baseline, indent=2))


if __name__ == "__main__":
    check(json.loads(Path(sys.argv[1]).read_text(encoding="utf-8")))
