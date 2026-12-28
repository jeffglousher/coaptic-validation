"""Offline audit of the common UDP capture, independent of the live runner.

Use the wire codec, but reconstruct message exchanges from the saved directions
and socket pairs. The captures have no per-packet timestamps or signatures.
This checks consistency, not authenticity or independent timing.
"""
from hashlib import sha256
import re

import wire


def require(condition, message):
    if not condition:
        raise ValueError(message)


class Trace:
    def __init__(self, role, packets):
        self.events = iter(packets)
        self.ports = {}
        self.role = role

    def packet(self, direction):
        event = next(self.events)
        require(event["direction"] == direction, f"expected {direction}")
        ports = event["local_port"], event["peer_port"]
        require(all(type(p) is int and 0 < p <= 65535 for p in ports), "invalid UDP port")
        side = "client" if "client" in direction else "server"
        require(self.ports.setdefault(side, ports) == ports, "changed socket pair")
        used = {port for pair in self.ports.values() for port in pair}
        require(len(used) == 2 * len(self.ports), "aliased UDP ports")
        data = bytes.fromhex(event["hex"])
        require(data.hex() == event["hex"], "noncanonical datagram hex")
        return data

    def transfer(self, sender, retry=False):
        if self.role == "pair":
            direction = sender + "-to-relay"
        elif sender == self.role:
            direction = sender + "-to-reference"
        else:
            direction = "reference-to-" + self.role
        data = self.packet(direction)
        if retry:
            require(self.packet(direction) == data, "retry differs from dropped request")
        if self.role == "pair":
            target = "server" if sender == "client" else "client"
            require(self.packet("relay-to-" + target) == data, "relay changed datagram")
        return data

    def response(self, request):
        # A separate response and its Empty ACK can arrive in either order.
        ack = reply = None
        for _ in range(2):
            raw = self.transfer("server")
            msg = wire.decode(raw)
            if msg.type == wire.ACK:
                require(request.type == wire.CON and msg.mid == request.mid and ack is None,
                        "unexpected ACK")
                ack = raw
                if msg.code == 0:
                    if reply is not None:
                        break
                    continue
            require(reply is None and msg.code and msg.token == request.token, "response correlation")
            reply = msg
            if msg.type == wire.CON:
                require(self.transfer("client") == wire.header(wire.ACK, 0, msg.mid),
                        "unacknowledged separate response")
            if request.type == wire.NON or ack is not None:
                break
        require(reply is not None and (request.type == wire.NON or ack), "incomplete exchange")
        return reply, ack


def request_for(trace, case, index, size, retry, *, receiver=False):
    data = trace.transfer("client", retry)
    msg = wire.received_get(data) if receiver else wire.decode(data)
    expected_type = wire.NON if case["kind"] == "non" else wire.CON
    require(msg.type == expected_type and msg.code == 1 and not msg.body, "wrong GET")
    segments = [value for n, value in msg.options if n == 11]
    require(segments == case["path"].encode("ascii").split(b"/"), "wrong path")
    for n, value in msg.options:
        require(n != 15, "unexpected query")
        if n == 3:
            require(value == b"127.0.0.1", "wrong host")
        if n == 7:
            require("client" in trace.ports and int.from_bytes(value, "big") == trace.ports["client"][0],
                    "wrong port")
    if trace.role == "server":
        if size is None:
            expected = wire.request(case["path"], expected_type)
        else:
            option = wire.block2_option(index, False, size, previous=11)
            expected = wire.request("large", mid=(0x1240 + index).to_bytes(2, "big"),
                                    token=(0x3a80 + index).to_bytes(2, "big"), extra_options=option)
        require(data == expected, "reference request changed")
    return data, msg


def check_block(request, reply, index, exponent, body, metadata):
    preference = wire.block2(request, required=index != 0)
    number, more, actual = wire.block2(reply)
    if index == 0:
        require(preference is None or (preference[:2] == (0, False) and actual <= preference[2]),
                "wrong initial Block2 negotiation")
        require(actual <= 2, "block exceeds profile")
        exponent = actual
    else:
        require(preference == (index, False, exponent), "incorrect Block2 continuation")
        require(actual == exponent or (not more and actual < exponent), "changed block size")
    require(number * (16 << actual) == len(body), "wrong Block2 offset")
    for n, value in reply.options:
        if n in (4, 12):
            item = value if n == 4 else int.from_bytes(value, "big")
            require(metadata.setdefault(n, item) == item, "changed representation")
    end = len(body) + (16 << exponent)
    require(reply.body == wire.LARGE_BODY[len(body):end] and reply.body, "wrong fragment bytes")
    body.extend(reply.body)
    require(more == (len(body) < len(wire.LARGE_BODY)), "wrong Block2 M bit")
    return exponent


def replay_udp(role, case, observed, *, receiver=False):
    require(not receiver or (role == "client" and case["kind"] == "block2"),
            "receiver diagnostics require the reference Block2 server")
    trace = Trace(role, observed["datagrams"])
    kind = case["kind"]
    blockwise = case.get("representation") == "offset-pattern-1024"
    drop = {"loss": 1, "pair-loss": 1, "block2-loss": 2, "pair-block2-loss": 2}.get(kind)
    if drop:
        delay = observed["request_retry_ms"]
        require(type(delay) is int and type(observed["elapsed_ms"]) is int
                and 1000 <= delay <= 6000 and delay <= observed["elapsed_ms"],
                "invalid retry time")
        if role == "pair":
            require(type(observed["dropped_request"]) is int and observed["dropped_request"] == drop,
                    "wrong relay loss index")
            fault = f"Relay dropped CON request {drop} before forwarding."
        else:
            fault = ("Dropped first CON request. The reference sent no reply." if drop == 1
                     else "Dropped the request for the second block.")
        require(observed["fault"] == fault, "wrong loss schedule")
    else:
        require(not {"fault", "dropped_request", "request_retry_ms"} & observed.keys(),
                "unexpected loss summary")
    body = bytearray()
    metadata = {}
    mids = set()
    exponent = 2 if blockwise else None
    for index in range(64 if blockwise else 1):
        raw, request = request_for(trace, case, index, exponent, drop == index + 1,
                                   receiver=receiver)
        require(request.mid not in mids, "reused request MID")
        mids.add(request.mid)
        reply, ack = trace.response(request)
        require(reply.code == case["code"], "wrong response code")
        if role == "client":
            if blockwise:
                preferred = request.block2_fields[2] if request.block2_fields else 2
                expected = (index, len(body) + (16 << min(preferred, 2)) < len(wire.LARGE_BODY),
                            min(preferred, 2))
                require(reply.block2_fields == expected and len(reply.options) == 1,
                        "wrong reference Block2 option")
            else:
                require(not reply.options and reply.body == case.get("body", "").encode("ascii"),
                        "wrong reference payload or options")
            if kind == "separate":
                # The client fixture records send order on its reference socket.
                # A peer's messages can arrive in either order on other routes.
                require(observed["datagrams"][1]["hex"] == wire.header(wire.ACK, 0, request.mid).hex(),
                        "reference must send Empty ACK before separate response")
                separate_mid = (int.from_bytes(request.mid, "big") ^ 0x8000).to_bytes(2, "big")
                require(reply.type == wire.CON and reply.mid == separate_mid, "wrong separate response")
            else:
                require(reply.type == wire.ACK, "wrong reference response")
        if kind == "duplicate":
            require(trace.transfer("client") == raw and trace.transfer("server") == ack,
                    "duplicate exchange changed")
        if not blockwise:
            for msg in (request, reply):
                require(msg.block2_fields is None or msg.block2_fields[:2] == (0, False),
                        "unexpected partial exchange")
            body.extend(reply.body)
            break
        exponent = check_block(request, reply, index, exponent, body, metadata)
        if len(body) == len(wire.LARGE_BODY):
            break
    end_marker = object()
    require(next(trace.events, end_marker) is end_marker, "extra datagrams")
    if not blockwise:
        require(not {"blocks", "assembled_body_sha256"} & observed.keys(), "unexpected block summary")
    if blockwise:
        require(type(observed["blocks"]) is int and observed["blocks"] == len(mids), "wrong block count")
        if role == "server":
            require(observed["assembled_body_sha256"] == sha256(body).hexdigest(), "wrong body hash")
    if kind == "discovery":
        from discovery import check_discovery
        require(role == "server", "invalid discovery role")
        check_discovery(reply)
    wire.check_response(case, reply.code, body)
    if role != "server":
        require(type(observed["client_exit"]) is int and type(observed["client_stdout"]) is str,
                "invalid client process receipt")
        parts = observed["client_stdout"].split()
        expected = ["RESULT", str(reply.code)] + ([body.hex()] if body else [])
        require(observed["client_exit"] == 0 and parts == expected, "client output differs from wire")


def replay_pass(case, row):
    role = row["role"]
    try:
        require(not case.get("pending"), "pending case cannot pass")
        observed = row["observed"]
        require(type(observed["elapsed_ms"]) is int and observed["elapsed_ms"] >= 0, "invalid duration")
        if case["kind"] == "oscore-c1":
            require(observed["vector"] == "RFC 8613 Appendix C.1"
                    and type(observed["exit"]) is int and observed["exit"] == 0
                    and observed["stdout"].split() == ["OSCORE-C1", *case["expected_" + role]]
                    and observed["datagrams"] == [], "wrong vector output")
        else:
            replay_udp(role, case, observed)
    except (ValueError, KeyError, TypeError, AttributeError, StopIteration, wire.Mismatch) as error:
        raise ValueError(f"{case['id']} {role}: invalid PASS evidence: {error}") from error


def replay_receipt(control):
    try:
        observed = control["observed"]
        challenge = observed["challenge"]
        require(control["status"] == "PASS" and re.fullmatch("[0-9a-f]{12}", challenge),
                "invalid client challenge")
        replay_udp("client", {"kind": "get", "path": "test", "code": 69, "body": challenge}, observed)
    except (ValueError, KeyError, TypeError, AttributeError, StopIteration, wire.Mismatch) as error:
        raise ValueError(f"invalid receipt evidence: {error}") from error
