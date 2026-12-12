"""Extra eligibility checks for the recorded plain GET and key-vector comparisons.

The permissive RFC parser deliberately ignores unknown elective options. A
changed workload, such as an Observe registration, cannot stand in for a
plain GET even if an endpoint would ignore that option. These narrower
profile checks do not imply a protocol violation or eligibility for CPU
ranking. Failure attribution stays with the independent release inventory.
"""
from copy import deepcopy
import json
from pathlib import Path
import sys

from bundle import verify_common
from replay import require
import wire


def success(observation, key):
    value = observation[key]
    require(type(value) is int and value == 0, "invalid process exit")


def plain_packets(observation, path, role):
    # Only the options for the measured direct loopback resources are in
    # scope. C may send Request-Tag. Empty ACKs carry no options.
    for packet in observation["datagrams"]:
        msg = wire.decode(bytes.fromhex(packet["hex"]))
        numbers = tuple(n for n, _ in msg.options)
        if msg.code == 1:
            allowed = (11, 23, 292) if path == "large" else (11, 292)
            require(all(n in allowed for n in numbers), "unexpected GET option")
        elif msg.code == 0:
            require(not numbers, "option on empty message")
        elif path == "large":
            if role == "client":
                require(numbers == (23,), "unexpected reference Block2 options")
            else:
                require(numbers in ((4, 12, 23), (4, 12, 23, 28)), "unexpected Block2 options")
                options = dict(msg.options)
                require(options[12] == b"*" and
                        (28 not in options or options[28] == len(wire.LARGE_BODY).to_bytes(2, "big")),
                        "wrong Block2 representation")
        elif path == ".well-known/core":
            require(numbers in ((12,), (4, 12)) and dict(msg.options)[12] == b"\x28",
                    "unexpected discovery options")
        else:
            formats = (b"\x01\x01",) if path == "missing" else (b"", b"*")
            require(not numbers or (numbers == (12,) and msg.options[0][1] in formats),
                    "unexpected plain response option")


def verify(record):
    """Return the number of passing common cells checked, including codec fixtures."""
    common = record["candidate_common"]
    cases = {case["id"]: case for case in common["cases"]}
    for impl in common["implementations"].values():
        control = impl.get("receipt_control")
        if control and control["status"] == "PASS":
            success(control["observed"], "client_exit")
            plain_packets(control["observed"], "test", "client")
    count = 0
    for row in common["results"]:
        if row["status"] != "PASS":
            continue
        case = cases[row["case"]]
        observed = row["observed"]
        if case["kind"] == "oscore-c1":
            success(observed, "exit")
        else:
            if row["role"] in ("client", "pair"):
                success(observed, "client_exit")
            plain_packets(observed, case["path"], row["role"])
        count += 1
    # Reuse exact catalog, artifact, role, exchange and payload checks.
    verify_common(common, retained=record["discovery_run"])
    return count


def controls(record):
    count = verify(record)
    require(count == 227, "incomplete archived PASS set")
    common = record["candidate_common"]

    def reject(role, change, reason):
        altered = deepcopy(common)
        item = next(row for row in altered["results"] if row["case"] == "P-GET"
                    and row["role"] == role and row["implementation"] == "coaptic")
        change(item["observed"])
        try:
            verify(dict(record, candidate_common=altered))
        except ValueError as exc:
            if str(exc) == reason:
                return
            raise
        raise AssertionError(f"accepted {reason}")

    def observe_request(observed):
        packet = observed["datagrams"][0]
        data = bytes.fromhex(packet["hex"])
        start = 4 + (data[0] & 15)
        require(data[start:] == b"\xb4test", "unexpected request control")
        # Option 6 with value 0, then Uri-Path 11 with the new delta.
        packet["hex"] = (data[:start] + b"\x60\x54test").hex()

    def observe_response(observed):
        packet = observed["datagrams"][1]
        data = bytes.fromhex(packet["hex"])
        start = 4 + (data[0] & 15)
        require(data[start:] == b"\xffqualification", "unexpected ACK control")
        packet["hex"] = (data[:start] + b"\x60" + data[start:]).hex()

    reject("client", observe_request, "unexpected GET option")
    reject("server", observe_response, "unexpected plain response option")
    reject("client", lambda obs: obs.update(client_exit=False), "invalid process exit")
    print(f"Checked {count} common PASS cells. Rejected three workload and exit mutations.")


if __name__ == "__main__":
    controls(json.loads(Path(sys.argv[1]).read_bytes()))
