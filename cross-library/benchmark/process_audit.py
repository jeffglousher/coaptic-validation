"""Replay the two independent RFC 8613 C.1 state cases without starting endpoints."""
import argparse
import hashlib
import importlib.metadata
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "tools/interop"))
from capabilities import evaluate, load_manifest
from oscore_qblock1 import incoming, request_plain, response_plain, require
from run import expect, expect_refusal

# Inner operation, path, input, expected result and body. The third operation
# uses the public negative key. The unprotected attempt precedes the last GET.
STEPS = (
    (1, "test", b"", 69, b"core-test-payload"),
    (3, "methods", b"alpha", 65, b""),
    (3, "methods", b"poison", None, None),
    (1, "methods", b"", 69, b"alpha"),
    (1, "methods", b"", 69, b"alpha"),
)


def verify_state(evidence, server):
    ready = evidence["server"]
    require(ready["peer"] == server and ready["transport"] == "oscore"
            and ready["event"] == "ready", "server identity")
    expect(evidence["plaintext_refusal"], 129, None)
    traces, results = evidence["traces"], evidence["results"]
    require(len(traces) == len(results) == len(STEPS), "incomplete state sequence")
    for index, (trace, event, step) in enumerate(zip(traces, results, STEPS)):
        method, path, payload, code, body = step
        challenge = index == 0 and server == "libcoap"
        if challenge:
            require(event["echo_retries"] == 1, "missing Echo retry")
        if code is None:
            expect_refusal(event)
        else:
            expect(event, code, body)
        packets = []
        for packet in trace:
            raw = bytes.fromhex(packet["hex"])
            require(packet["action"] == "forward" and packet["forwarded_hex"] == raw.hex(),
                    "changed relay bytes")
            direction = packet["direction"]
            require(direction in ("request", "response"), "unknown direction")
            endpoint = packet["destination" if direction == "request" else "source"]
            require(endpoint == ["127.0.0.1", ready["port"]], "wrong server socket")
            outer = incoming(raw)
            if not outer.code:
                require(raw[:2] == b"\x60\x00" and len(raw) == 4, "malformed empty ACK")
                continue
            packets.append((direction, raw, outer))
        expected = ["request", "response"] * (1 + int(challenge))
        if code is None and server == "coaptic":
            expected.pop()
        require([p[0] for p in packets] == expected, "unexpected transaction sequence")
        echo = None
        for attempt in range(1 + int(challenge)):
            _, request, outer = packets[2 * attempt]
            sequence = (100 * index + attempt).to_bytes(1 if index < 3 else 2, "big")
            require(int(outer.code) == 2 and outer.opt.oscore == bytes([8 + len(sequence)]) + sequence,
                    "unexpected request sequence or sender")
            inner, _ = request_plain(request, wrong_key=code is None)
            require((int(inner.code), inner.opt.uri_path, inner.payload, inner.opt.echo)
                    == (method, (path,), payload, echo), "wrong authenticated request")
            if code is None:
                try:
                    request_plain(request)
                except AssertionError:
                    pass
                else:
                    raise ValueError("negative request authenticated under the correct key")
                if server == "libcoap":
                    error = packets[-1][2]
                    require(int(error.code) == 128 and error.opt.oscore is None
                            and error.token == outer.token and error.mid == outer.mid,
                            "unexpected wrong-key response")
                continue
            _, reply, response = packets[2 * attempt + 1]
            require(response.token == outer.token and int(response.code) == 68,
                    "response correlation")
            if int(response.mtype) == 2:
                require(response.mid == outer.mid, "piggyback MID mismatch")
            plain = response_plain(reply, request)
            if challenge and not attempt:
                echo = plain.opt.echo
                require(int(plain.code) == 129 and echo and not plain.payload, "missing challenge")
            else:
                require((int(plain.code), plain.payload) == (code, body), "wrong inner reply")


def audit(report):
    manifest, digest = load_manifest()
    require(report["capability_manifest"]["sha256"] == digest, "different process catalog")
    require(report["platform"].lower().startswith("windows") and not report["limitations"]
            and report["libcoap_patch"] is None, "wrong platform or build")
    coverage = evaluate(manifest, report["cases"], libcoap_dtls=True,
                        libcoap_oscore=True, system="windows")
    require(report["coverage"] == coverage and report["passed"] is coverage["complete"]
            and report["failures"] == len(coverage["problems"]), "inconsistent coverage")
    require(importlib.metadata.version("aiocoap") == "0.4.16", "decoder version")
    rows = {r["name"]: r for r in report["cases"]}
    for client, server in (("coaptic", "libcoap"), ("libcoap", "coaptic")):
        row = rows[f"oscore-state:{client}->{server}"]
        require(row["passed"] is True, "state campaign failed")
        verify_state(row["evidence"], server)
    return manifest


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path)
    args = parser.parse_args()
    source = json.loads(args.capture.read_text(encoding="utf-8"))
    audit(source)
    print("Verified two OSCORE state traces and checked process coverage accounting")
