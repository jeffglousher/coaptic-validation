"""Mutate both trace copies so the cryptographic and transport checks must do work."""
from copy import deepcopy
import json
from pathlib import Path
import sys

from process_audit import audit, verify_state


def rewrite(packet, change):
    raw = bytes.fromhex(packet["hex"])
    packet["hex"] = packet["forwarded_hex"] = change(raw).hex()


def check(report):
    audit(report)
    original = next(r["evidence"] for r in report["cases"]
                    if r["name"] == "oscore-state:coaptic->libcoap")
    def reuse_mid(evidence, _):
        trace = evidence["traces"][0]
        mid = bytes.fromhex(trace[0]["hex"])[2:4]
        for packet in trace[2:4]:
            rewrite(packet, lambda b: b[:2] + mid + b[4:])

    changes = (
        reuse_mid,
        lambda e, t: e["results"][0].update(echo_retries=True),
        lambda e, t: e["results"][1].update(echo_retries=16),
        lambda e, t: e["results"][1].update(host_total_ns=1),
        lambda e, t: e["traces"][3][0].update(time_ns=e["traces"][2][-1]["time_ns"] + 2),
        lambda e, t: t.pop(1),
        lambda e, t: t.pop(),
        lambda e, t: rewrite(t[0], lambda b: bytes([b[0] | 32]) + b[1:]),
        lambda e, t: rewrite(t[2], lambda b: bytes([b[0] | 48]) + b[1:]),
        lambda e, t: rewrite(t[1], lambda b: b[:-1] + bytes([b[-1] ^ 1])),
        lambda e, t: rewrite(t[0], lambda b: b.replace(b"\xff", bytes.fromhex("020964ff"), 1)),
        lambda e, t: rewrite(t[0], lambda b: b.replace(b"\xff", bytes.fromhex("246576696cff"), 1)),
        lambda e, t: rewrite(t[2], lambda b: b.replace(b"\xff", bytes.fromhex("00ff"), 1)),
        lambda e, t: rewrite(t[2], lambda b: b[:-1] + bytes([b[-1] ^ 1])),
        lambda e, t: t[0]["source"].__setitem__(0, "192.0.2.1"),
        lambda e, t: t[0].update(relay=t[1]["relay"]),
        lambda e, t: t[1].update(time_ns=t[0]["time_ns"] - 1),
        lambda e, t: e["server"].update(libcoap_patch_sha256="patched"),
        lambda e, t: e["plaintext_refusal"].update(event="error"),
        lambda e, t: e["results"][2].update(host_total_ns=0),
        lambda e, t: e["results"][2].update(message="not a timeout"),
        lambda e, t: e["results"][3].update(event="error"),
        lambda e, t: e["results"][4].update(payload_hex=b"poison".hex()),
        lambda e, t: e["traces"].__setitem__(4, e["traces"][3]),
    )
    for index, change in enumerate(changes):
        evidence = deepcopy(original)
        change(evidence, evidence["traces"][1])
        try:
            verify_state(evidence, "libcoap")
        except (ValueError, AssertionError, RuntimeError):
            continue
        raise AssertionError(f"accepted mutation {index}")
    print("Rejected", len(changes), "altered state observations")


if __name__ == "__main__":
    data = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    check(data["process_campaign"]["capture"] if "process_campaign" in data else data)
