"""Independent decryption, full token correlation and counter verification."""
from copy import deepcopy
import json
from pathlib import Path
import sys

from aiocoap.oscore import ProtectionInvalid
from check_tokens import profiles, response, run, server, oscore
from reverse_tokens import PLAN, POLICY, sources
from replay import require

RUNNER = "8a99c0ef2600e4180d3879461b2b2ef1658a575e"


def packets(rows, directions, port, previous, tamper=False):
    raw = []
    for index, (row, direction) in enumerate(zip(rows, directions, strict=True)):
        require(row["direction"] == ("request" if direction == "q" else "response")
                and type(row["time_ns"]) is int and row["time_ns"] > previous, "direction or time")
        previous = row["time_ns"]
        data = bytes.fromhex(row["hex"])
        require(data.hex() == row["hex"] and 4 <= len(data) <= 1472, "packet encoding")
        changed = tamper and index == 0
        forwarded = data[:-1] + bytes([data[-1] ^ 1]) if changed else data
        require(row["action"] == ("tamper-tag" if changed else "forward")
                and row["forwarded_hex"] == forwarded.hex(), "relay byte mismatch")
        if changed:
            try:
                oscore.plain_request(forwarded)
            except ProtectionInvalid:
                pass
            else:
                raise ValueError("altered tag accepted")
        raw.append(data)
    _, peer = profiles.validate_trace([dict(r, action="forward", forwarded_hex=r["hex"]) for r in rows])
    require(peer == ["127.0.0.1", port], "wrong responder")
    return raw, previous


def request(data, length, sequence, method, echo=b""):
    token = run.packet_token(data)
    prefix = bytes([length-13]) if length >= 13 else b""
    piv = sequence.to_bytes(1 if sequence < 256 else 2, "big")
    option = bytes([0x91+len(piv), 8+len(piv)]) + piv + b"\xff"
    require(len(token) == length and data[:2] == bytes([0x40+min(13, length), 2])
            and data[4:].startswith(prefix + token + option), "wrong TKL, Partial IV or outer request")
    plain = oscore.plain_request(data)[0]
    options = b"\xb7counter" + (b"\xd8\xe4" + echo if echo else b"")
    require(int(plain.code) == method and plain.opt.encode() == options and not plain.payload,
            "wrong inner request")
    return prefix + token


def separate(data, length, seq, code, body, echo=b""):
    req, ack, res, final = data
    token = request(req, length, seq, 2 if code == 68 else 1, echo)
    require(ack == b"\x60\0"+req[2:4] and final == b"\x60\0"+res[2:4]
            and res[:2] == bytes([req[0], 68]) and res[4:].startswith(token+b"\x90\xff"),
            "separate response MID or token")
    plain = oscore.plain_response(res, req)
    require(int(plain.code) == code and plain.payload == body and not plain.opt.encode(),
            "wrong authenticated result")


def verify(section, record):
    hashes = record["candidate_process"]["capture"]["executables"]
    require(section["sources"] == sources() and section["runner"] == RUNNER
            and section["policy"] == POLICY and section["binaries"] == {k: hashes[k] for k in
            ("coaptic", "libcoap")}, "wrong acquisition")
    server(section["ready"], "libcoap", "oscore")
    port = section["ready"]["port"]
    previous, count = 0, 0
    rows = []
    for case, (size, seq, changed) in zip(section["cases"], PLAN, strict=True):
        echo = b""
        traffic = case["trace"]
        pattern = "qr" if changed else ("qr" if seq == 0 else "") + "qrrq"
        data, previous = packets(traffic, pattern, port, previous, changed)
        if seq == 0:
            req, challenge = data[:2]
            token = request(req, size, seq, 2)
            require(challenge.startswith(bytes([0x60+size, 68])+req[2:4]+token+b"\x92\x01\0\xff")
                    and req[2:4] != data[2][2:4], "wrong Echo ACK or reused MID")
            msg = oscore.plain_response(challenge, req)
            echo = msg.opt.echo
            require(int(msg.code) == 129 and not msg.payload and len(echo) == 8
                    and msg.opt.encode() == b"\xd8\xef"+echo, "invalid Echo challenge")
            data = data[2:]
        if changed:
            req, refusal = data
            token = request(req, size, seq, 2)
            require(refusal == b"\x6d\x80" + req[2:4] + token + b"\xd0\x01\xffDecryption failed",
                    "unprotected refusal changed")
            require(type(case["result"]["exit_code"]) is int and case["result"] == dict(schema="coaptic-peer/2", event="error",
                    message="request timed out", exit_code=1)
                    and 600_000_000 <= case["compact"][0]["time_ns"] - traffic[0]["time_ns"]
                    <= 4_700_000_000, "missing bounded refusal")
        else:
            separate(data, size, seq+int(bool(echo)), 68, b"", echo)
            event = case["result"]
            require(type(event["echo_retries"]) is int and event["echo_retries"] == int(bool(echo)),
                    "wrong Echo retries")
            require(event["elapsed_ns"] <= min(6_000_000_000, case["compact"][0]["time_ns"] -
                    traffic[0]["time_ns"]), "impossible client duration")
            response(dict(event, echo_retries=0), traffic, False, False, 68, b"")
            count += 1
        read, previous = packets(case["compact"], "qrrq", port, previous)
        value = str(count).encode()
        separate(read, 8, seq+50, 69, value)
        response(case["fresh"], case["compact"], False, True, 69, value)
        rows.append([size, seq, int(bool(echo)), "tag changed" if changed else "intact",
                     "4.00 unprotected, timeout" if changed else "2.04 protected", count, "PASS"])
    return rows


def controls(record):
    original = record["reverse_tokens"]
    verify(original, record)
    def flip(row, offset):
        raw = bytearray.fromhex(row["hex"])
        raw[offset] ^= 1
        row.update(hex=raw.hex(), forwarded_hex=raw.hex())
    for change in (lambda s: s["cases"][4]["result"].update(exit_code=True),
                   lambda s: s["cases"][1]["result"].update(elapsed_ns=500_000_000, elapsed_us=500_000),
                   lambda s: s["cases"].pop(), lambda s: s.update(runner="0"*40),
                   lambda s: s["cases"][0]["result"].update(echo_retries=0),
                   lambda s: flip(s["cases"][0]["trace"][1], -1),
                   lambda s: flip(s["cases"][3]["trace"][2], 36),
                   lambda s: flip(s["cases"][2]["trace"][1], 2),
                   lambda s: flip(s["cases"][3]["compact"][3], 3),
                   lambda s: s["cases"][4]["trace"][0].update(action="forward"),
                   lambda s: s["cases"][4]["fresh"].update(payload_hex="35"),
                   lambda s: s["cases"][4]["result"].update(exit_code=0),
                   lambda s: s["cases"][5].update(compact=s["cases"][4]["compact"])):
        section = deepcopy(original)
        change(section)
        try:
            verify(section, record)
        except (ValueError, AssertionError, ProtectionInvalid):
            continue
        raise AssertionError("accepted altered evidence")
    print("Six reverse OSCORE writes checked. Thirteen altered receipts rejected.")


if __name__ == "__main__":
    controls(json.loads(Path(sys.argv[1]).read_bytes()))
