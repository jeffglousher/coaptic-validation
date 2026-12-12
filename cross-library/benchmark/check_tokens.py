"""Replay only the selected native token fixtures, including compact recovery."""
from copy import deepcopy
import json
from pathlib import Path
import sys

from token_capture import LENGTHS, source_hashes, profiles, protected_tokens as oscore, run
from replay import require

NOT_FOUND = bytes.fromhex("a220694e6f7420466f756e64231884")


def server(ready, name, transport):
    require(type(ready["port"]) is int and 0 < ready["port"] <= 65535, "invalid port")
    stack = "libcoap 4.3.5b" if name == "libcoap" else "coaptic " + transport.upper()
    require(ready["schema"] == "coaptic-peer/2" and ready["event"] == "ready"
            and ready["peer"] == name and ready["transport"] == transport and ready["stack"] == stack,
            "wrong endpoint")
    if name == "libcoap":
        require(ready["libcoap_patch_sha256"] == "none", "patched libcoap")


def trace(rows, port, count, previous, tamper=False):
    require(len(rows) == count, "wrong packet count")
    packets = []
    for i, row in enumerate(rows):
        raw = bytes.fromhex(row["hex"])
        stamp = row["time_ns"]
        require(type(stamp) is int and stamp > previous, "wrong time order")
        previous = stamp
        changed = tamper and i == 2
        forwarded = raw[:-1] + bytes([raw[-1] ^ 1]) if changed else raw
        require(row["action"] == ("tamper-tag" if changed else "forward")
                and raw.hex() == row["hex"] and row["forwarded_hex"] == forwarded.hex(),
                "wrong forwarded bytes")
        require(row["direction"] == ("response" if i % 2 else "request"), "wrong direction")
        packets.append(raw)
    # Only the designated altered packet may differ. Reuse the endpoint
    # checks for the unaltered fields after verifying that exact difference.
    _, peer = profiles.validate_trace([dict(r, forwarded_hex=r["hex"], action="forward") for r in rows])
    require(peer == ["127.0.0.1", port], "server changed")
    return packets, previous


def pair(packets, length, native=True, code=1, reply=69):
    req = packets[0]
    tkl = min(length, 13)
    prefix = bytes([length - 13]) if length >= 13 else b""
    token = run.packet_token(req)
    require(len(token) == length and (not native or token == bytes(range(1, length+1))),
            "wrong token")
    require(req[:2] == bytes([0x40+tkl, code]) and req[4:].startswith(prefix+token), "CON prefix")
    if len(packets) == 2:
        response = packets[1]
        require(response.startswith(bytes([0x60+tkl, reply]) + req[2:4] + prefix + token),
                "wrong complete echoed token or MID")
    return [p[4+len(prefix)+length:] for p in packets]


def response(event, packets, c, fresh, code=69, body=b"core-test-payload"):
    require(type(event["exit_code"]) is int and event["schema"] == "coaptic-peer/2"
            and event["event"] == "response" and event["payload_hex"] == body.hex(), "client outcome")
    run.validate_timing(event)
    run.expect(event, code, body)
    delta = event["elapsed_ns"]
    span = packets[-1]["time_ns"] - packets[0]["time_ns"]
    require(type(event["code"]) is int and span <= delta <= 6_100_000_000
            and event["elapsed_us"] == delta / 1000, "inconsistent response time or status")
    clock = (dict(name="QueryPerformanceCounter", resolution_ns=100) if c
             else dict(name="std::time::Duration", resolution_ns=None))
    require(event["clock"] == clock and "error" not in event, "wrong clock or error")
    if not c:
        require(type(event["echo_retries"]) is int and event["echo_retries"] == 0, "unexpected Echo")
    if fresh:
        total = event["host_total_ns"]
        require(type(total) is int and delta <= total <= 10_100_000_000
                and event["host_total_us"] == total / 1000, "inconsistent host time")


def route(options, path, c_client=True):
    prefix = bytes([176+len(path)]) + path
    if c_client:
        width = len(options) - len(prefix) - 3
        require(0 <= width <= 4 and options.startswith(prefix + bytes([0xe0+width, 0, 12]))
                and (not width or options[-width] != 0), "path or Request-Tag")
    else:
        require(options == prefix, "wrong path")


def ordinary(row, client, size):
    require(set(row) == {"ready", "result", "trace", "fresh", "compact"}, "unexpected row")
    c = client == "libcoap"
    server(row["ready"], "coaptic" if c else "libcoap", "udp")
    previous = 0
    for name, event, length in (("trace", "result", size), ("compact", "fresh", 1 if c else 8)):
        probe = c and name == "trace"
        packets, previous = trace(row[name], row["ready"]["port"], 4 if probe else 2, previous)
        if probe:
            require(pair(packets[:2], size, reply=132) ==
                    [b"\x50", bytes.fromhex("c20101ff")+NOT_FOUND], "unexpected probe")
            require(packets[0][2:4] != packets[2][2:4], "probe MID reused")
        req, ack = pair(packets[-2:], length, c)
        route(req, b"test", c)
        require(ack == (b"" if c else bytes.fromhex("c12a213c")) + b"\xffcore-test-payload",
                "wrong GET representation")
        response(row[event], row[name], c, name == "compact")


def authenticate(packets, length, sequence, method, code, body):
    options = pair(packets, length, code=2, reply=68)
    piv = sequence.to_bytes(1 if sequence < 256 else 2, "big")
    require(options[0].startswith(bytes([0x92+len(piv)-1, 8+len(piv)]) + piv + b"\xff"),
            "wrong Partial IV")
    plain = oscore.plain_request(packets[0])[0]
    require(int(plain.code) == method and not plain.payload, "wrong authenticated method")
    if length > 1 and method == 1:
        require(plain.opt.encode() == b"\x50", "wrong probe")
    else:
        route(plain.opt.encode(), b"counter")
    if code is not None:
        require(options[1].startswith(b"\x90\xff"), "wrong response options")
        msg = oscore.plain_response(packets[1], packets[0])
        require(int(msg.code) == code and msg.payload == body and
                msg.opt.encode() == (bytes.fromhex("c20101") if code == 132 else b""),
                "wrong authenticated response")


def protected(row):
    require(set(row) == {"ready", "cases"}, "unexpected protected row")
    server(row["ready"], "coaptic", "oscore")
    require(len(row["cases"]) == 4, "missing protected case")
    previous = 0
    for case, seq in zip(row["cases"], (0, 100, 200, 400)):
        require(set(case) == {"trace", "compact", "result", "fresh"}, "unexpected case")
        refused, altered = seq == 100, seq == 200
        size = 64 if refused else 32
        packets, previous = trace(case["trace"], row["ready"]["port"],
                                  2 if refused else 3 if altered else 4, previous, altered)
        oscore.grade(case["trace"], size, tamper=altered, refusal=refused)
        authenticate(packets[:2], size, seq, 1, 128 if refused else 132, b"" if refused else NOT_FOUND)
        if not refused:
            require(packets[0][2:4] != packets[2][2:4], "reused protected probe MID")
            authenticate(packets[2:], size, seq+1, 2, None if altered else 68, b"")
        if refused or altered:
            message = "send failed" if refused else "request timed out"
            if altered:
                gap = case["compact"][0]["time_ns"] - previous
                require(600_000_000 <= gap <= 4_700_000_000, "wrong timeout observation")
            require(type(case["result"]["exit_code"]) is int and case["result"] == dict(schema="coaptic-peer/2", event="error",
                                            message=message, exit_code=1), "wrong negative outcome")
        else:
            response(case["result"], case["trace"], True, False, 68, b"")
        read, previous = trace(case["compact"], row["ready"]["port"], 2, previous)
        value = b"2" if seq == 400 else b"1"
        authenticate(read, 1, seq+50, 1, 69, value)
        response(case["fresh"], case["compact"], True, True, 69, value)


def verify(rows):
    keys = {f"{client}-{size}" for client in ("coaptic", "libcoap") for size in LENGTHS}
    require(set(rows) == keys | {"protected"}, "wrong profile coverage")
    for key in keys:
        client, length = key.split("-")
        ordinary(rows[key], client, int(length))
    protected(rows["protected"])


def alter(packet, index):
    data = bytearray.fromhex(packet["hex"])
    data[index] ^= 1
    packet["hex"] = packet["forwarded_hex"] = data.hex()


def controls(rows):
    verify(rows)
    for change in (
        lambda r: r["coaptic-13"].update(error="failed"),
        lambda r: r["coaptic-13"]["result"].update(code=69.0),
        lambda r: r["coaptic-13"]["result"].update(echo_retries=99),
        lambda r: r["coaptic-13"]["result"].update(elapsed_ns=1, elapsed_us=.001),
        lambda r: r["libcoap-9"]["fresh"].update(elapsed_ns=60_000_000_000, elapsed_us=60_000_000),
        lambda r: r["libcoap-9"]["fresh"].update(host_total_ns=0, host_total_us=0),
        lambda r: r["libcoap-9"]["ready"].update(port=float(r["libcoap-9"]["ready"]["port"])),
        lambda r: r["protected"]["cases"][2]["compact"][0].update(
            time_ns=r["protected"]["cases"][2]["trace"][-1]["time_ns"] + 1),
        lambda r: r.pop("coaptic-13"),
        lambda r: alter(r["coaptic-13"]["trace"][1], 4),
        lambda r: alter(r["libcoap-32"]["trace"][3], 36),
        lambda r: alter(r["libcoap-12"]["trace"][1], 3),
        lambda r: r["libcoap-9"]["trace"].pop(0),
        lambda r: r["coaptic-32"]["compact"][1].update(action="drop"),
        lambda r: r["libcoap-9"]["result"].update(code=128),
        lambda r: r["protected"]["cases"][0]["trace"][1].update(direction="other"),
        lambda r: alter(r["protected"]["cases"][0]["trace"][3], -1),
        lambda r: r["protected"]["cases"][1]["result"].update(exit_code=0),
        lambda r: r["protected"]["cases"][2]["trace"][2].update(action="forward"),
        lambda r: r["protected"]["cases"][2]["fresh"].update(payload_hex="32"),
        lambda r: r["protected"]["cases"][3]["compact"].pop(),
        lambda r: r["protected"]["cases"].reverse(),
    ):
        changed = deepcopy(rows)
        change(changed)
        try:
            verify(changed)
        except (ValueError, RuntimeError, AssertionError, oscore.aiocoap.oscore.ProtectionInvalid):
            continue
        raise AssertionError("altered token record accepted")


def verify_record(record):
    capture = record["process_tokens"]
    expected = record["process_campaign"]["build"]["binary_hashes"]
    require(capture["runner"] == "adcce9109f1635e37d113a529645e9b1eda0ecc8"
            and capture["sources"] == source_hashes()
            and capture["binary_hashes"] == {k: expected[k] for k in ("coaptic", "libcoap")},
            "changed token driver or executable")
    verify(capture["rows"])


if __name__ == "__main__":
    record = json.loads(Path(sys.argv[1]).read_bytes())
    verify_record(record)
    controls(record["process_tokens"]["rows"])
    print("Verified eight extended GETs, protected boundary and recovery. Rejected 22 alterations.")
