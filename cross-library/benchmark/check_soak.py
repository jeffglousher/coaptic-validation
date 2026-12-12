"""Offline negative controls for the two R-SERVER-1800 attempts."""
from copy import deepcopy
import json
from pathlib import Path
import sys

from soak_audit import COUNT, PEERS, PERIOD, POLICY, grade, unpack, verify
import wire


def reject(fn, *args):
    try:
        fn(*args)
    except (ValueError, wire.Mismatch, StopIteration):
        return
    raise AssertionError(f"accepted inconsistent input to {fn.__name__}")


def alias(epoch):
    port = epoch["coaptic"]["reads"][0]["datagrams"][0]["local_port"]
    for read in epoch["go-coap"]["reads"][:25]:
        for packet in read["datagrams"]:
            packet["local_port"] = port


def packet(epoch, slot):
    return epoch["go-coap"]["reads"][slot]["datagrams"][1]


def swap(epoch, slot, old, new):
    row = packet(epoch, slot)
    assert old in row["hex"]
    row["hex"] = row["hex"].replace(old, new, 1)


def controls(record, common):
    result = verify(record, common)
    receipt_changes = (
        lambda r: r["plan"]["policy"].update(slip_ns=0),
        lambda r: r["plan"]["hashes"].update(coaptic="0"*64),
        lambda r: r["finish"]["alive"].update(aiocoap=False),
        lambda r: r["finish"].update(duration_ns=COUNT*PERIOD-1),
        lambda r: r["epochs"].pop(),
        lambda r: r["epochs"].__setitem__(0, "%%%invalid"),
        lambda r: r["preflight"]["cases"][0].pop("body"),
        lambda r: r["preflight"]["implementations"]["aiocoap"].update(
            bundled_adapter_source_sha256="0"*64),
        lambda r: r["preflight"]["bundled_build"].update(exit=1),
        lambda r: r["interrupted"].update(status="PASS"),
        lambda r: r["interrupted"]["epochs"].pop(),
    )
    for change in receipt_changes:
        copy = deepcopy(record)
        change(copy)
        reject(verify, copy, common)

    epochs = [unpack(x) for x in record["epochs"]]
    duration = record["finish"]["duration_ns"]
    changes = (
        lambda e: e["coaptic"]["reads"].pop(),
        lambda e: e["libcoap"]["reads"][0].update(start_ns=0),
        lambda e: e["coaptic"]["after"].update(cpu_seconds=-1),
        lambda e: e["aiocoap"]["before"].update(peak_wset=1),
        lambda e: e["coap-rs"]["reads"][24].update(stage="burst"),
        lambda e: e["go-coap"]["reads"][24]["datagrams"].pop(),
        lambda e: swap(e, 20, "520400ff", "520001ff"),
        lambda e: swap(e, 20, "456c61726765812a", "c12a"),
        lambda e: swap(e, 24, "812a", "813c"),
        lambda e: swap(e, 0, "c0ff", "c13cff"),
        lambda e: swap(e, 24, "ff00010203", "ff01010203"),
        alias,
    )
    for change in changes:
        copy = deepcopy(epochs[0])
        change(copy)
        reject(grade, [copy, *epochs[1:]], duration)

    # Real missed work and excess growth must produce scoped product
    # failures, unlike incomplete evidence, which cannot yield a verdict.
    copy = deepcopy(epochs[1])
    copy["coaptic"]["after"]["private"] = (
        epochs[0]["coaptic"]["after"]["private"] + POLICY["growth_bytes"] + 1)
    copy["go-coap"]["reads"][25].update(error="simulated timeout", datagrams=[])
    changed = grade([epochs[0], copy, *epochs[2:]], duration)
    assert changed["coaptic"]["status"] == changed["go-coap"]["status"] == "FAIL"
    assert changed["go-coap"]["recovered"] == result["go-coap"]["recovered"] - 1
    for key in set(PEERS) - {"coaptic", "go-coap"}:
        assert result[key] == changed[key]
    print(f"Rejected {len(changes)+len(receipt_changes)} inconsistencies and isolated two failures.")
    return result


if __name__ == "__main__":
    data = json.loads(Path(sys.argv[1]).read_bytes())
    print(json.dumps(controls(data["server_soak"], data["discovery_run"]), indent=2))
