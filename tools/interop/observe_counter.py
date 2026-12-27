"""Finite RFC 7641 counter lifecycle shared between live and offline checks."""

from contextlib import closing
import json
import socket
import time

from observe_controls import require
from run import coap_message, coap_payload, decoded_options, packet_token

QUIET = 5
PATH = [(11, b"counter")]


def load_record(raw):
    """Reject ambiguous observations before duplicate fields can disappear."""
    def unique(pairs):
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError("duplicate Observe record field")
        return result

    return json.loads(raw, object_pairs_hook=unique)


def sequence(packet):
    values = decoded_options(packet).get(6, [])
    require(len(values) == 1 and len(values[0]) <= 3, "expected one 24-bit Observe value")
    return int.from_bytes(values[0], "big")


def newer(a, b):
    # All updates are within 128 seconds. RFC 7641 section 3.4.
    return 0 < (b - a) % (1 << 24) < (1 << 23)


def lifecycle(exchange):
    """Two sockets, no retries. Every send, receive and quiet window is replayable."""
    mids = iter(range(64, 100))
    seen = set()

    def request(who, method, token, code, observe=None):
        options = PATH if observe is None else [(6, b"" if not observe else b"\x01"), *PATH]
        sent = coap_message(method, next(mids), token, options)
        exchange(who, "send", sent)
        reply = exchange(who, "receive", 2)
        require(reply[:4+len(token)] == bytes([0x60 | len(token), code]) + sent[2:4] + token,
                "wrong ACK identity or code")
        if observe != 0:
            require(6 not in decoded_options(reply), "Observe on plain response")
        return reply

    def register(token, body):
        reply = request("watch", 1, token, 69, 0)
        require(coap_payload(reply) == body, "initial value")
        return sequence(reply)

    def post():
        request("write", 2, b"\xb0", 68)

    def update(token, previous, body, reset=False):
        post()
        note = exchange("watch", "receive", 5)
        require(note[0] in (0x41, 0x51) and note[1] == 69 and packet_token(note) == token,
                "wrong notification type, code or token")
        mid = note[2:4]
        require(mid not in seen, "notification MID reuse")
        seen.add(mid)
        current = sequence(note)
        require(newer(previous, current) and coap_payload(note) == body, "order or update value")
        if reset:
            exchange("watch", "send", b"\x70\x00" + mid)
        elif note[0] == 0x41:
            exchange("watch", "send", b"\x60\x00" + mid)
        return current

    seq = [register(b"\xb1", b"0")]
    for body in (b"1", b"2"):
        seq.append(update(b"\xb1", seq[-1], body))
    # RFC 7641 section 4.4 also bounds the cumulative advance.
    require(sum((b - a) % (1 << 24) for a, b in zip(seq, seq[1:])) <= 1 << 23,
            "Observe serial rate")
    leave = request("watch", 1, b"\xb1", 69, 1)
    require(coap_payload(leave) == b"2", "cancellation value")
    post()
    exchange("watch", "quiet", QUIET)
    initial = register(b"\xb2", b"3")
    update(b"\xb2", initial, b"4", reset=True)
    post()
    exchange("watch", "quiet", QUIET)
    final = request("write", 1, b"\xb3", 69)
    require(coap_payload(final) == b"5", "final value")
    return {"observe": seq, "final": "5"}


def capture(port, trace):
    with closing(socket.socket(socket.AF_INET, socket.SOCK_DGRAM)) as watcher, closing(socket.socket(socket.AF_INET, socket.SOCK_DGRAM)) as writer:
        channels = {"watch": watcher, "write": writer}
        for sock in channels.values():
            sock.bind(("127.0.0.1", 0))
        address = ("127.0.0.1", port)

        def exchange(who, action, arg):
            sock = channels[who]
            start = time.perf_counter_ns()
            if action == "send":
                packet = arg
                require(sock.sendto(packet, address) == len(packet), "short send")
            else:
                sock.settimeout(arg)
                try:
                    packet, source = sock.recvfrom(1473)
                    require(source == address and packet, "wrong peer or empty datagram")
                except socket.timeout:
                    packet = b""
            elapsed = time.perf_counter_ns() - start
            trace.append(dict(who=who, action=action, wire=packet.hex(),
                              port=sock.getsockname()[1], start=start, elapsed=elapsed))
            return validate(trace[-1], who, action, arg)

        return lifecycle(exchange)


def validate(row, who, action, arg):
    require((row["who"], row["action"]) == (who, action), "wrong endpoint or action")
    require(set(row) == {"who", "action", "wire", "port", "start", "elapsed"}, "server event fields")
    packet = bytes.fromhex(row["wire"])
    require(packet.hex() == row["wire"], "unexpected server wire encoding")
    elapsed = row["elapsed"]
    require(type(elapsed) is int and elapsed > 0, "elapsed time")
    if action == "send":
        require(packet == arg, "different request or receipt")
    elif action == "quiet":
        require(not packet and elapsed >= arg * 10**9, "short quiet window or stray datagram")
    else:
        require(5 <= len(packet) <= 1472 and elapsed <= arg * 10**9, "response deadline or length")
        # This compact counter profile omits Content-Format throughout and
        # permits only a single Observe option followed by an optional body.
        require(packet[0] & 15 == 1, "counter token length")
        pos = 5
        if packet[pos:pos+1] and 0x60 <= packet[pos] <= 0x63:
            pos += 1 + (packet[pos] & 15)
        require(pos == len(packet) or (pos + 1 < len(packet) and packet[pos] == 255),
                "unexpected counter option or empty payload marker")
    return packet


def replay(trace):
    ports = {}
    end = 0
    dispatched = None
    events = iter(trace)

    def exchange(who, action, arg):
        nonlocal end, dispatched
        row = next(events, None)
        require(row is not None, "missing event")
        port = row["port"]
        require(type(port) is int and 0 < port <= 65535 and ports.setdefault(who, port) == port,
                "endpoint changed")
        require(type(row["start"]) is int and row["start"] >= end, "overlapping events")
        packet = validate(row, who, action, arg)
        end = row["start"] + row["elapsed"]
        # Both the Changed reply and the resulting notification run from
        # the POST. Starting a new socket read must not restart the budget.
        if action == "send" and packet[0] == 0x41:
            dispatched = row["start"]
        elif action == "receive":
            require(dispatched is not None and end - dispatched <= arg * 10**9,
                    "response exceeded deadline from dispatch")
        return packet

    result = lifecycle(exchange)
    require(not list(events) and len(set(ports.values())) == 2, "trailing or shared socket")
    require(end - trace[0]["start"] < 128 * 10**9, "outside serial comparison window")
    return result

