"""Replay the two independent RFC 8613 C.1 state cases without starting endpoints."""
import argparse
from hashlib import sha256
import re
import importlib.metadata
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "tools/interop"))
from capabilities import MANIFEST, evaluate, load_manifest
from oscore_qblock1 import incoming, request_plain, response_plain, require
from run import expect, expect_refusal, validate_timing

# Inner operation, path, input, expected result and body. The third operation
# uses the public negative key. The unprotected attempt precedes the last GET.
STEPS = (
    (1, "test", b"", 69, b"core-test-payload"),
    (3, "methods", b"alpha", 65, b""),
    (3, "methods", b"poison", None, None),
    (1, "methods", b"", 69, b"alpha"),
    (1, "methods", b"", 69, b"alpha"),
)


def socket_port(address):
    host, port = address
    require(host == "127.0.0.1" and type(port) is int and 0 < port <= 65535,
            "invalid loopback address")
    return port


def exchange_shape(trace, server, index, previous):
    c_server = server == "libcoap"
    # (direction, type, outer code, index of message being acknowledged)
    request = ("request", 0, 2, None)
    shape = []
    if c_server and index == 0:
        shape.extend([request, ("response", 2, 68, 0)])
    start = len(shape)
    shape.append(request)
    if index == 2:
        if c_server or server == "aiocoap":
            shape.append(("response", 2, 128, start))
    elif c_server:
        shape.extend([("response", 2, 0, start), ("response", 0, 68, None),
                      ("request", 2, 0, start + 2)])
    else:
        shape.append(("response", 2, 68, start))
    require(len(trace) == len(shape), "missing or extra datagram")
    mids, ports = [], {}
    for packet, (direction, kind, code, owner) in zip(trace, shape):
        now = packet["time_ns"]
        require(type(now) is int and now > previous, "relay order")
        previous = now
        outer = incoming(bytes.fromhex(packet["hex"]))
        require((packet["direction"], int(outer.mtype), int(outer.code)) ==
                (direction, kind, code), "unexpected exchange shape")
        numbers = [int(option.number) for option in outer.opt.option_list()]
        expected_options = {0: [], 128: [14] if c_server else []}
        require(numbers == expected_options.get(code, [9]), "unexpected outer options")
        if code == 128:
            require(outer.payload == b"Decryption failed", "unexpected refusal body")
        if owner is not None:
            require(mids[owner] == outer.mid, "wrong ACK owner")
        if direction == "request" and kind == 0:
            require(outer.mid not in mids, "Echo retry reused the request MID")
        mids.append(outer.mid)
        roles = ("client", "server") if direction == "request" else ("server", "client")
        for role, field in zip((*roles, direction), ("source", "destination", "relay")):
            port = socket_port(packet[field])
            require(ports.setdefault(role, port) == port, "socket changed")
    require(len(set(ports.values())) == len(ports), "aliased relay socket")
    return previous


def check_event(event, negative=False):
    require(event["schema"] == "coaptic-peer/2" and type(event["exit_code"]) is int
            and type(event["host_total_ns"]) is int and event["host_total_ns"] > 0,
            "invalid process event")
    if negative:
        require(event["message"] == "request timed out"
                and 1_500_000_000 <= event["host_total_ns"] <= 5_500_000_000,
                "unverified bounded timeout")
    else:
        require(event["event"] == "response" and type(event["code"]) is int, "missing response")
        require(validate_timing(event) <= event["host_total_ns"], "elapsed exceeds process time")


def fixture_options(message, client, has_body, echo=False):
    options = list(message.opt.option_list())
    expected = [11] + ([12] if has_body else []) + ([292] if client == "libcoap" else [])
    if echo:
        expected.append(252)
    require([int(o.number) for o in options] == expected
            and message.opt.content_format == (42 if has_body else None), "unexpected fixture options")
    if client == "libcoap":
        check_native_tag(options[-1].encode())


def check_native_tag(value):
    # RFC 9175 ?3.2.1 permits 0..8 opaque bytes. This particular stock
    # libcoap client encodes a randomized uint32 with coap_encode_var_safe.
    require(type(value) is bytes and len(value) <= 4 and value[:1] != b"\x00",
            "unexpected native Request-Tag encoding")


def verify_python_event(event, trace, server, code, body):
    elapsed = event["elapsed_ns"]
    # The final ACK to a separate response can be relayed after delivery.
    last = max(p["time_ns"] for p in trace if p["direction"] == "response") if len(trace) > 1 else trace[0]["time_ns"]
    require(type(elapsed) is int and 0 < elapsed <= 5_000_000_000
            and elapsed >= last - trace[0]["time_ns"], "invalid Python client duration")
    if code is not None:
        require(event == dict(event="response", code=code, payload_hex=body.hex(), elapsed_ns=elapsed)
                and type(event["code"]) is int, "wrong Python application result")
    elif server == "coaptic":
        require(event == dict(event="error", message="TimeoutError", cleanup="LibraryShutdown",
                              elapsed_ns=elapsed) and 1_500_000_000 <= elapsed <= 2_000_000_000,
                "expected a bounded timeout and shutdown")
    else:
        require(event == dict(event="error", message="NotAProtectedMessage", elapsed_ns=elapsed)
                and elapsed < 1_500_000_000, "expected unprotected error rejection")


def verify_state(evidence, server, client=None):
    ready = evidence["server"]
    require(ready["peer"] == server and ready["transport"] == "oscore"
            and ready["event"] == "ready", "server identity")
    stacks = {"libcoap": "libcoap 4.3.5b", "coaptic": "coaptic OSCORE", "aiocoap": "aiocoap 0.4.16"}
    require(ready["schema"] == "coaptic-peer/2" and ready["stack"] == stacks[server], "stack mismatch")
    if server == "libcoap":
        require(ready["libcoap_patch_sha256"] == "none", "patched library")
    if client != "aiocoap":
        check_event(evidence["plaintext_refusal"])
        if server == "libcoap":
            retries = evidence["plaintext_refusal"]["echo_retries"]
            require(type(retries) is int and retries == 0, "unexpected unprotected retry")
        expect(evidence["plaintext_refusal"], 129, None)
    previous = 0
    traces, results = evidence["traces"], evidence["results"]
    require(len(traces) == len(results) == len(STEPS), "incomplete state sequence")
    for index, (trace, event, step) in enumerate(zip(traces, results, STEPS)):
        method, path, payload, code, body = step
        reported_error = server == "aiocoap" and code is None and event["event"] == "response"
        if client != "aiocoap":
            check_event(event, negative=code is None and not reported_error)
        previous = exchange_shape(trace, server, index, previous)
        challenge = index == 0 and server == "libcoap"
        if server == "libcoap" and code is not None and client != "aiocoap":
            retries = event["echo_retries"]
            require(type(retries) is int and retries == int(challenge), "wrong Echo retry count")
        if index == 3 and results[2]["event"] == "error" and (client, server) != ("aiocoap", "libcoap"):
            # Fresh process launch and relay setup add time. Allow 50 ms of
            # scheduling variation between timeout start and the first packet.
            require(trace[0]["time_ns"] - traces[2][0]["time_ns"] >= 1_450_000_000,
                    "recovery precedes the refusal deadline")
        if client == "aiocoap":
            verify_python_event(event, trace, server, code, body)
        elif reported_error:
            expect(event, 128, b"Decryption failed")
        elif code is None:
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
            if "aiocoap" in (server, client):
                fixture_options(inner, client, bool(payload), echo is not None)
            if code is None:
                try:
                    request_plain(request)
                except AssertionError:
                    pass
                else:
                    raise ValueError("negative request authenticated under the correct key")
                if server in ("libcoap", "aiocoap"):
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
            if client == "aiocoap" and challenge:
                if not attempt:
                    require([int(o.number) for o in plain.opt.option_list()] == [252]
                            and len(plain.opt.echo) == 8, "unexpected challenge options")
                else:
                    require(plain.opt.encode() == bytes.fromhex("c12a213c"),
                            "expected octet-stream and Max-Age 60")
            elif "aiocoap" in (server, client):
                require(not list(plain.opt.option_list()), "unexpected reply options")
            if challenge and not attempt:
                echo = plain.opt.echo
                require(int(plain.code) == 129 and echo and not plain.payload, "missing challenge")
            else:
                require((int(plain.code), plain.payload) == (code, body), "wrong inner reply")


def audit(report):
    require(report["schema"] == "coaptic-process-interop/2"
            and report["dirty"] is False and report["suite_dirty"] is False
            and report["libcoap_source"] == "851533c3cf63d16984d370ce39d586ecb3694971"
            and all(re.fullmatch("[0-9a-f]{40}", report[key]) for key in ("source", "suite_source")),
            "unverified source")
    binaries = report["executables"]
    require(set(binaries) == {"libcoap", "coap-rs", "coaptic"}
            and len({x["sha256"] for x in binaries.values()}) == 3
            and all(re.fullmatch("[0-9a-f]{64}", x["sha256"]) for x in binaries.values()),
            "missing or aliased process peer")
    manifest, _ = load_manifest()
    # Windows and Unix can check out different line endings for the same
    # catalog. Accept only these two encodings of the exact checked content.
    lf = MANIFEST.read_bytes().replace(b"\r\n", b"\n")
    require(report["capability_manifest"]["sha256"] in {
        sha256(raw).hexdigest() for raw in (lf, lf.replace(b"\n", b"\r\n"))
    }, "different process catalog")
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


def verify_campaign(campaign):
    report = campaign["capture"]
    prepared = campaign["prepared"]
    from prepare_current import SOURCE, SELECTED
    require(prepared["schema"] == "coaptic-process-peer-inputs/1"
            and prepared["source_lock_sha256"] == SOURCE
            and prepared["selected_lock_sha256"] == SELECTED
            and prepared["core"]["commit"] == report["source"]
            and prepared["suite"]["commit"] == report["suite_source"],
            "process source or lock mismatch")
    require(campaign["build"]["binary_hashes"] == {
        k: v["sha256"] for k, v in report["executables"].items()}, "binary receipt mismatch")
    manifest = audit(report)
    require(manifest == campaign["manifest"], "changed case declarations")
    # Independently regrade the two state traces. Bind other live outcomes to
    # the archived capture, without claiming those oracles were replayed.
    serialized = json.dumps(report, sort_keys=True, separators=(",", ":"), allow_nan=False)
    require(sha256(serialized.encode()).hexdigest() == campaign["capture_sha256"],
            "changed process capture")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path)
    args = parser.parse_args()
    source = json.loads(args.capture.read_text(encoding="utf-8"))
    if "process_campaign" in source:
        verify_campaign(source["process_campaign"])
    else:
        audit(source)
    print("Verified two OSCORE state traces and checked process coverage accounting")
