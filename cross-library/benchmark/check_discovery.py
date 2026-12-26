"""Recheck the discovery record against copied traces and mismatched inputs."""
from copy import deepcopy
from pathlib import Path
import sys

from bundle import load, verify_common


def check(run):
    verify_common(run)
    for name in ("codec", "catalog", "oracle", "links", "token"):
        data = deepcopy(run)
        rows = {r["implementation"]: r for r in data["results"] if r["case"] == "P-DISCOVERY"}
        if name == "codec":
            rows["coap-lite"].update(rows["coaptic"], implementation="coap-lite")
        elif name == "catalog":
            data["input_sha256"]["cases.json"] = "0" * 64
        elif name == "oracle":
            del data["input_sha256"]["discovery.py"]
        else:
            ack = rows["coaptic"]["observed"]["datagrams"][-1]
            payload = bytearray.fromhex(ack["hex"])
            payload[-2 if name == "links" else 4] ^= 1
            ack["hex"] = payload.hex()
        try:
            verify_common(data)
        except ValueError:
            continue
        raise AssertionError(f"accepted changed {name}")
    print("Rejected 5 discovery alterations")


if __name__ == "__main__":
    check(load(Path(sys.argv[1]))["discovery_run"])
