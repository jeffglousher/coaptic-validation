"""Adversarial checks using a saved complete observation supplied by the caller."""
import argparse
from copy import deepcopy
from pathlib import Path

from bundle import combine, load


def observation(common, case, role=None):
    return next(r["observed"] for r in common["results"] if r["case"] == case
                and r["status"] == "PASS" and (role is None or r["role"] == role))


def flip(common, case, indices, offset=-1, role=None):
    # Change both copies when testing endpoint semantics beyond relay fidelity.
    for index in indices:
        event = observation(common, case, role)["datagrams"][index]
        packet = bytearray.fromhex(event["hex"])
        packet[offset] ^= 1
        event["hex"] = packet.hex()


def check(common, host):
    combine(common, host)
    rejected = 0
    for change in (
        lambda c, h: c["results"].pop(),
        lambda c, h: c["results"].append(c["results"][0]),
        lambda c, h: c["coaptic_checkout"].update(dirty=True),
        lambda c, h: c["implementations"]["coaptic"].update(built_checkout_commit="wrong"),
        lambda c, h: c["cases"][0].update(body="false expectation"),
        lambda c, h: next(r for r in c["results"] if r["status"] == "PASS").update(status="FAIL"),
        lambda c, h: next(r for r in c["results"] if r["status"] == "PASS").update(reason="wrong"),
        lambda c, h: observation(c, "P-MISSING", "client")["datagrams"][1].update(hex="60840000"),
        lambda c, h: observation(c, "I-GET").update(blocks=12),
        lambda c, h: c["implementations"]["coaptic"].update(executable_sha256="wrong"),
        lambda c, h: c["implementations"]["coaptic"]["receipt_control"]["observed"].update(challenge="wrong"),
        lambda c, h: c["implementations"]["coaptic"].pop("receipt_control"),
        lambda c, h: observation(c, "I-GET").update(datagrams=[]),
        lambda c, h: observation(c, "I-GET")["datagrams"][1].update(direction="relay-to-client"),
        lambda c, h: observation(c, "I-GET")["datagrams"][2].update(peer_port=1),
        lambda c, h: observation(c, "I-GET")["datagrams"][0].update(hex="not hex"),
        lambda c, h: flip(c, "I-GET", [1]),
        lambda c, h: flip(c, "I-GET", [2, 3], 3),
        lambda c, h: flip(c, "I-GET", [2, 3], 4),
        lambda c, h: flip(c, "I-PATH", [0, 1]),
        lambda c, h: flip(c, "I-FIRST-LOSS", [0]),
        lambda c, h: observation(c, "I-FIRST-LOSS").update(request_retry_ms=1),
        lambda c, h: observation(c, "I-BLOCK2-LOSS").update(dropped_request=1),
        lambda c, h: observation(c, "I-BLOCK2-LOSS")["datagrams"].pop(4),
        lambda c, h: flip(c, "I-BLOCK2", [6, 7]),
        lambda c, h: observation(c, "I-BLOCK2").update(blocks=1),
        lambda c, h: observation(c, "P-BLOCK2", "server").update(assembled_body_sha256="wrong"),
        lambda c, h: observation(c, "P-GET", "client").update(client_exit=1),
        lambda c, h: observation(c, "I-MISSING").update(client_stdout="RESULT 132 010203"),
        lambda c, h: flip(c, "P-SEPARATE", [3]),
        lambda c, h: flip(c, "R-DUPLICATE", [3]),
        lambda c, h: observation(c, "S-OSCORE-KAT").update(exit=1),
        lambda c, h: observation(c, "S-OSCORE-KAT").update(stdout="OSCORE-C1 00"),
        lambda c, h: h["rows"].reverse(),
        lambda c, h: h["rows"].pop(),
        lambda c, h: h["rows"][0]["raw"].update(client_sha256="wrong"),
        lambda c, h: h["rows"][0]["raw"]["report"].update(bytes=1024),
        lambda c, h: h["rows"][0]["raw"]["report"].update(completed=1),
        lambda c, h: h["rows"][0]["raw"]["cpu_cost"]["server"].update(total_seconds=-1),
        lambda c, h: h["rows"][0]["raw"]["idle"].update(elapsed_ns=1),
        lambda c, h: h["rows"][0]["summary"].update(server_cpu_ns=0.01),
        lambda c, h: h.update(comparison={}),
    ):
        c, h = deepcopy(common), deepcopy(host)
        change(c, h)
        try:
            combine(c, h)
        except ValueError:
            rejected += 1
        else:
            raise AssertionError(f"mutation {rejected + 1} went undetected")
    print(f"Rejected {rejected} altered observations")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("common", type=Path)
    parser.add_argument("host", nargs="?", type=Path, help="omit for a combined record with host_control")
    args = parser.parse_args()
    common = load(args.common)
    check(common, load(args.host) if args.host else common["host_control"])
