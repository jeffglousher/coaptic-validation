"""Process server fixture for atomic Block1 POST and application rejection."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import socket
import sys
import time

import wire
from wire import check, Mismatch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools/interop"))
from run import Server, coap_message

PEERS = ("coaptic", "coap-rs", "libcoap")


def schedule():
    # No randomness. Separate tags and tokens isolate the two operations.
    mid = 100
    for turn in (0, 1):
        token = bytes([40 + turn])
        counts = f"0:{turn}".encode()
        body = bytearray(i % 251 for i in range(2000))
        if not turn:
            body[1023] ^= 1
        for num in range(8):
            if num in (0, 7):
                mid += 1
                yield coap_message(1, mid, mid.to_bytes(2), [(11, b"upload")]), 69, counts, None
            mid += 1
            more = num < 7
            value = (num << 4) | (8 if more else 0) | 4
            options = [(11, b"upload"), (12, b"*"), (27, bytes([value])), (292, token)]
            post = coap_message(2, mid, token, options, body[num*256:(num+1)*256])
            yield post, (95 if more else (65 if turn else 128)), None, value
        mid += 1
        yield coap_message(1, mid, mid.to_bytes(2), [(11, b"upload")]), 69, (
            b"1:2" if turn else b"0:1"), None


def inspect(step, event, *, atomic=True):
    request, code, counts, block = step
    check(event["sent"] == request.hex(), "unexpected request")
    check(type(event["ns"]) is int and 0 < event["ns"] <= 2_000_000_000, "deadline")
    reply = wire.decode(bytes.fromhex(event["received"]), block1_response=block is not None)
    check(reply.type == wire.ACK and reply.mid == request[2:4]
          and reply.token == request[4:4+(request[0] & 15)], "ACK identity")
    check(reply.code == code, f"expected {code}, got {reply.code}")
    check(reply.block2_fields is None, "unexpected Block2")
    if counts is not None:
        check(reply.body == counts, "handler or acceptance counter")
    else:
        echoes = [int.from_bytes(v, "big") for k, v in reply.options if k == 27]
        if code == 95:
            check(not reply.body, "payload on Continue")
            if not atomic and echoes == [block & ~8]:
                return
        if code == 95 or echoes:
            check(echoes == [block], f"Block1 echo {echoes}, expected {block}")


def grade(events, *, atomic=True):
    steps = list(schedule())
    try:
        for step, event in zip(steps, events):
            inspect(step, event, atomic=atomic)
        check(len(steps) == len(events), "incomplete or extra exchanges")
    except Mismatch as exc:
        return ["FAIL", str(exc)]
    return ["PASS", "corrupt rejected, valid accepted, counts 1:2"]


def measure(exe, expected):
    check(sha256(exe.read_bytes()).hexdigest() == expected, "binary mismatch")
    events = []
    with Server(exe, "udp") as server, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.connect(("127.0.0.1", server.number))
        sock.settimeout(2)
        for step in schedule():
            start = time.perf_counter_ns()
            sock.send(step[0])
            try:
                reply = sock.recv(65535)
            except TimeoutError:
                reply = b""
            event = dict(sent=step[0].hex(), received=reply.hex(), ns=time.perf_counter_ns()-start)
            events.append(event)
            try:
                inspect(step, event, atomic=False)
            except Mismatch:
                break
    check(sha256(exe.read_bytes()).hexdigest() == expected, "binary changed")
    return dict(ready=server.ready, sha256=expected, events=events, verdict=grade(events),
                counters=grade(events, atomic=False))

def verify(rows, hashes):
    check(set(rows) == set(PEERS), "server set")
    traces = {json.dumps(row["events"], sort_keys=True) for row in rows.values()}
    check(len(traces) == len(rows), "reused trace including timings")
    for peer, row in rows.items():
        ready = row["ready"]
        check(type(ready["port"]) is int and 1 <= ready["port"] <= 65535, "server port")
        check(ready["peer"] == peer and ready["transport"] == "udp"
              and ready["schema"] == "coaptic-peer/2" and ready["event"] == "ready",
              "wrong server")
        stacks = {"coap-rs": "coap 0.28.1 / webrtc-dtls 0.12.0", "coaptic": "coaptic UDP",
                  "libcoap": "libcoap 4.3.5b"}
        check(ready["stack"] == stacks[peer], "stack")
        check(peer != "libcoap" or ready["libcoap_patch_sha256"] == "none", "patched peer")
        check(row["counters"] == grade(row["events"], atomic=False), "wrong counter grade")
        check(row["sha256"] == hashes[peer], "server binary")
        check(row["verdict"] == grade(row["events"]), "wrong grade")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("record", type=Path)
    parser.add_argument("output", type=Path)
    for name in PEERS:
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    hashes = json.loads(args.record.read_bytes())["process_campaign"]["build"]["binary_hashes"]
    rows = {name: measure(getattr(args, name.replace("-", "_")), hashes[name]) for name in PEERS}
    verify(rows, hashes)
    with args.output.open("x", encoding="utf8") as fp:
        json.dump(rows, fp, indent=2)
    for peer, row in rows.items():
        print(peer, row["verdict"], len(row["events"]))
    sys.exit(int(any(row["verdict"][0] != "PASS" for row in rows.values())))

