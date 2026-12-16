"""Active RFC 9177 process fixtures. The v2 runner also serves immutable historical replays."""
import socket
import time

import run

PROFILE = "qblock-process/3"
CON, NON, ACK = 0, 1, 2
BODY = bytes(i % 251 for i in range(2000))


def require(ok, reason):
    if not ok:
        raise AssertionError(reason)


def single(options, number, length):
    values = options.get(number, [])
    require(len(values) == 1 and len(values[0]) <= length, f"option {number} count or length")
    return values[0]


def envelope(packet):
    """Round-trip the option stream to reject a bare marker or truncated extensions."""
    _, start = run.token_bounds(packet)
    options = run.decoded_options(packet)
    body = run.coap_payload(packet)
    encoded = run.coap_options([(key, v) for key, values in options.items() for v in values])
    require(packet[start:] == encoded + (b"\xff" + body if body else b""), "invalid payload marker or options")
    return options, body


def failure(error, label, trace):
    # Only bounded, unprotected loopback fixtures enter this record.
    err = run.QBlockConGradeError(error, family="loopback", schedule=label, endpoints={}, trace=[])
    # The relay limits its own capture to 8192 rows. Retain its complete failed
    # schedule including the first over-limit event rejected by the grader.
    err.evidence.update(profile=PROFILE, trace=trace, trace_count=len(trace), truncated=False)
    return err


def upload(server, window):
    trace = []
    with run.Server(server, "udp") as service, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        address = ("127.0.0.1", service.number)
        sock.bind(("127.0.0.1", 0))
        try:
            receipt = exercise_upload(sock, address, window, trace)
            live(service)
            return dict(receipt, server=address, client=sock.getsockname(), server_alive=True)
        except Exception as error:
            raise failure(error, "window" if window else "gap", trace) from error


def exercise_upload(sock, address, window, trace):
    size, tag = (168, b"w") if window else (40, b"h")
    issued, replies = set(), set()

    def send(packet):
        require(sock.sendto(packet, address) == len(packet), "short send")
        trace.append(dict(direction="request", hex=packet.hex(), time_ns=time.monotonic_ns()))

    def block(num):
        token = bytes([num + 1])
        issued.add(token)
        start = 16 * num
        send(run.qblock1_message(100 + num, token, num, start + 16 < size, 0,
                                 BODY[start:min(size, start + 16)], size, tag, non=True))

    def receive(code, tokens, ack=None):
        data = run.await_datagram(sock, address, 6)
        trace.append(dict(direction="response", hex=data.hex(), time_ns=time.monotonic_ns()))
        require(len(data) >= 5 and data[0] == (0x61 if ack else 0x51) and data[1] == code
                and run.packet_token(data) in tokens, "response type, code or request token")
        if ack:
            require(data[2:4] == ack[2:4], "counter ACK MID")
        else:
            require(data[2:4] not in replies, "duplicate response MID")
            replies.add(data[2:4])
        options, body = envelope(data)
        allowed = {69: {12}, 128: {12, 19}, run.INCOMPLETE: {12, 19}, run.CONTINUE: {19}}
        require(set(options) <= allowed[code], "unexpected upload option")
        if 19 in options:
            value = single(options, 19, 3)
            require(not value or run.block1_fields(value)[2] <= 6, "reserved UDP SZX")
        if 12 in options:
            single(options, 12, 2)
        return options, body

    def counters(mid, expected):
        token = bytes([mid])
        req = run.coap_message(1, mid, token, [(11, b"upload")])
        send(req)
        _, body = receive(69, {token}, req)
        require(body == expected, "unexpected accepted:calls readback")

    if window:
        for num in range(9):
            block(num)
        sock.settimeout(0.3)
        try:
            early, _ = sock.recvfrom(4096)
        except socket.timeout:
            pass
        else:
            trace.append(dict(direction="response", hex=early.hex(), time_ns=time.monotonic_ns()))
            raise AssertionError("response before the tenth block")
        block(9)
        opts, payload = receive(run.CONTINUE, issued)
        require(single(opts, 19, 3) == b"\x98" and not payload, "expected Continue NUM 9 M1 SZX0")
        detail = dict(window=10, continue_num=9)
        issued.clear()  # Tokens from the acknowledged set are released.
    else:
        block(0)
        block(2)
        opts, payload = receive(run.INCOMPLETE, issued)
        require(single(opts, 12, 2) == b"\x01\x10" and payload == b"\x01",
                "expected missing-blocks sequence [1]")
        detail = dict(missing=1, reported_format=272)
    counters(200, b"0:0")
    block(10 if window else 1)
    receive(128, issued)
    counters(201, b"0:1")
    return dict(profile=PROFILE, length=size, readback="0:1", accepted=0, calls=1, trace=trace,
                scope="Short fixture body reached the handler once and was rejected with 4.00.", **detail)


def qblock1_missing(server):
    return upload(server, False)


def qblock1_window(server):
    return upload(server, True)


def endpoint(value):
    require(isinstance(value, (tuple, list)) and len(value) in (2, 4)
            and value[0] == ("127.0.0.1" if len(value) == 2 else "::1")
            and type(value[1]) is int and 0 < value[1] < 65536, "loopback endpoint")
    return tuple(value)


def packets(trace, szx):
    require(isinstance(trace, list) and 3 <= len(trace) <= 128, "trace length")
    routes, ids = {}, set()
    last = 0
    for row in trace:
        direction, action = row["direction"], row["action"]
        require(direction in ("request", "response") and action in ("forward", "hold", "release", "drop"),
                "unknown relay event")
        source = bytes.fromhex(row["hex"])
        require(4 <= len(source) <= 1472 and source[0] >> 6 == 1 and source[0] & 15 <= 8, "header")
        envelope(source)
        sent = source
        if (direction == "request" and source[1] == 1 and szx != 6
                and run.decoded_options(source).get(11) == [b"large"]):
            before = run.block1_fields(single(run.decoded_options(source), 31, 3))
            require(before[2] == (6 if before[0] == 0 else szx), "source request SZX")
            sent = run.shrink_qblock2_szx(source, szx)
        require(row["hex"] == source.hex() and row["forwarded_hex"] == sent.hex(), "relay byte change")
        kind, mid = (source[0] >> 4) & 3, source[2:4]
        if action == "release":
            require(set(row) == {"direction", "action", "hex", "forwarded_hex"}, "invalid release envelope")
        else:
            now = row["time_ns"]
            require(type(now) is int and now > last, "relay clock")
            last = now
            route = tuple(endpoint(row[key]) for key in ("source", "destination", "relay"))
            require(routes.setdefault(direction, route) == route, "relay endpoint changed")
            if kind != ACK:
                require((direction, mid) not in ids, "reused MID")
                ids.add((direction, mid))
        yield direction, action, sent, kind, mid, last
    client, server, back = routes["request"]
    src, dst, front = routes["response"]
    require((src, dst) == (server, client) and len({front, back, server, client}) == 4
            and len({addr[0] for addr in (front, back, server, client)}) == 1, "relay route")


def check_body(packet, szx):
    opts = run.decoded_options(packet)
    require(set(opts) <= {4, 12, 14, 28, 31} and packet[1] == 69, "non-Q-Block2 content")
    etag = single(opts, 4, 8)
    require(etag and int.from_bytes(single(opts, 28, 4), "big") == len(BODY), "ETag or Size2")
    num, more, width = run.block1_fields(single(opts, 31, 3))
    size = 16 << szx
    require(width == szx and num * size < len(BODY) and more == ((num + 1) * size < len(BODY)),
            "NUM, M or SZX")
    require(run.coap_payload(packet) == BODY[num * size:(num + 1) * size], "wrong bytes at NUM")
    if 12 in opts:
        require(int.from_bytes(single(opts, 12, 2), "big") == 42, "Content-Format")
    if 14 in opts:
        single(opts, 14, 4)
    return num, (etag, opts.get(12))


def grade(trace, schedule, require_non=False):
    """Grade a particular schedule. A different legal exchange is outside this profile."""
    szx = {"window": 3, "repair": 4, "permanent": 4, "plain": 6, "reorder": 6}[schedule]
    count = (len(BODY) - 1) // (16 << szx) + 1
    loss = schedule in ("repair", "permanent")
    delivered, tokens, delays = [], [], []
    probes, ack_due = set(), set()
    held = metadata = last_payload = None
    drops = setup = 0
    train = None
    for direction, action, packet, kind, mid, now in packets(trace, szx):
        token = run.packet_token(packet)
        if direction == "request":
            require(action == "forward", "undelivered request")
            if kind == ACK:
                require(packet == b"\x60\x00" + mid and ("request", mid) in ack_due, "client ACK")
                ack_due.remove(("request", mid))
                continue
            opts = run.decoded_options(packet)
            require(kind in (CON, NON) and packet[1] == 1 and not run.coap_payload(packet), "GET required")
            if not tokens and opts.get(11) == [b".well-known", b"core"]:
                probes.add(token)
                setup += 1
                continue
            require(token not in probes and opts.get(11) == [b"large"] and set(opts) <= {11, 31, 292},
                    "unrelated request or fallback")
            if 292 in opts:
                single(opts, 292, 8)
            requested = run.block1_fields(single(opts, 31, 3))
            if not tokens:
                require(requested == (0, True, szx) and kind == (NON if require_non else CON),
                        "initial GET type or Q-Block2")
            elif schedule == "window":
                require(len(tokens) == 1 and requested == (10, True, 3)
                        and sorted(delivered) == list(range(10)), "Continue boundary or membership")
            else:
                require(loss and requested == (1, False, 4) and drops == len(tokens)
                        and sorted(delivered) == [0, 2, 3, 4, 5, 6, 7], "selective repair boundary")
                delays.append(now - last_payload)
                last_payload = now
            require(not require_non or kind == NON, "explicit NON request changed type")
            tokens.append(token)
            if kind == CON:
                ack_due.add(("response", mid))
            continue

        if not tokens:
            require(action == "forward" and probes and (token in probes or packet == b"\x60\x00" + mid),
                    "unattributed setup response")
            setup += 1
            continue
        if kind == ACK:
            require(action == "forward" and ("response", mid) in ack_due, "unmatched server ACK")
            ack_due.remove(("response", mid))
            if packet == b"\x60\x00" + mid:
                continue
            require(not delivered, "late piggyback")
        require(token == tokens[-1], "response not bound to the outstanding request")
        num, identity = check_body(packet, szx)
        metadata = metadata or identity
        require(identity == metadata, "representation changed")
        if not train:
            train = "NON" if kind == NON else "CON"
        if train == "CON":
            require(schedule == "plain" and kind in (ACK, CON), "mixed body train")
            if kind == CON:
                require(not ack_due, "outstanding CON before next payload")
                ack_due.add(("request", mid))
        else:
            require(kind == NON, "NON payload train required")
        if action == "hold":
            require(schedule == "reorder" and held is None and not delivered and num == 0, "wrong hold")
            held = packet
            continue
        if action == "release":
            require(packet == held and delivered == [1], "unmatched release")
            held = None
        if action == "drop":
            require(loss and num == 1 and len(tokens) == drops + 1
                    and (not drops or schedule == "permanent"), "unexpected loss")
            drops += 1
            continue
        if schedule == "window":
            require((num < 10) == (len(tokens) == 1), "wrong payload set")
        if loss:
            require((num == 1) == (len(tokens) > 1), "missing block outside recovery")
        require(num not in delivered, "duplicate block")
        delivered.append(num)
        last_payload = now

    expected = [i for i in range(count) if i != 1 or schedule != "permanent"]
    require(sorted(delivered) == expected and not ack_due and held is None, "delivery or ACK incomplete")
    if schedule == "reorder":
        require(delivered == [1, 0] and [r["action"] for r in trace if r["action"] != "forward"]
                == ["hold", "release"], "reordering was not injected")
    if loss:
        require(drops >= 1 and delays and (schedule != "permanent" or drops == len(tokens)), "loss schedule")
    proof = dict(profile=PROFILE, train=train,
                 correlation=("Repeated token. Request identity ambiguous." if len(tokens) > len(set(tokens))
                              else "Distinct request tokens."),
                 gets=len(tokens), blocks=len(delivered), szx=szx, order=delivered,
                 repeated_tokens=len(tokens) - len(set(tokens)), setup_datagrams=setup, trace=trace)
    if schedule == "window":
        proof.update(continue_num=10)
    if loss:
        proof.update(missing=1, drops=drops, retry_gaps_ns=delays,
                     timing="NOT TESTED. Relay intervals only. Endpoint timer parameters unavailable.")
    if schedule == "permanent":
        proof.update(complete=False, partial_bytes=len(BODY) - 256)
    else:
        proof.update(length=len(BODY))
    return proof


def checked(trace, schedule, non, result=None, *, non_train=False):
    try:
        if schedule == "permanent":
            run.expect_refusal(result)
            require(result["message"] == "request timed out" and not result.get("payload_hex")
                    and "code" not in result, "expected request timeout without an application response")
        elif result is not None:
            require(result.get("event") == "response" and type(result.get("exit_code")) is int,
                    "missing application receipt")
            run.expect(result, 69, BODY)
        proof = grade(trace, schedule, non)
        require(not non_train or proof["train"] == "NON", "declared Empty ACK and NON profile")
        if result is not None:
            proof["application"] = {key: result[key] for key in
                                    ("event", "exit_code", "code", "payload_hex", "message") if key in result}
        return proof
    except Exception as error:
        err = failure(error, schedule, trace)
        if result is not None:
            err.evidence["application"] = {key: result.get(key) for key in ("event", "exit_code", "code", "payload_hex", "message")}
        raise err from error


def live(service):
    require(service.proc.poll() is None and not service.stdout_after_ready
            and not service.stdout_after_ready_truncated and not service.stdout_after_ready_error,
            "server exited or emitted an unexpected event after readiness")


def route(trace, endpoints, interval, result, server_port, ipv6):
    if ipv6:
        ownership = run.grade_ipv6_relay(trace, endpoints)
        require(ownership["server"][1] == server_port, "IPv6 server port")
    else:
        server = ("127.0.0.1", server_port)
        front, back = (endpoint(endpoints[key]) for key in ("front", "back"))
        require(endpoints["family"] == "AF_INET" and front[0] == back[0] == server[0]
                and endpoint(endpoints["server"]) == server, "IPv4 relay identity")
        client = endpoint(trace[0]["source"])
        require(client[0] == server[0] and len({client, front, back, server}) == 4, "client identity")
        for row in trace:
            if row["action"] == "release":
                continue
            actual = tuple(endpoint(row[k]) for k in ("source", "destination", "relay"))
            expected = (client, server, back) if row["direction"] == "request" else (server, client, front)
            require(actual == expected, "packet outside live relay")
        ownership = dict(client=client, server=server, front=front, back=back)
    start, stop = interval
    clocks = [row["time_ns"] for row in trace if row["action"] != "release"]
    elapsed = result["host_total_ns"]
    require(type(elapsed) is int and start <= min(clocks) <= max(clocks) <= stop
            and max(clocks) - min(clocks) <= elapsed <= stop - start, "capture outside client lifetime")
    return ownership


def trial(service, client, schedule, non, *, ipv6=False, non_train=False):
    mode = {"plain": "dtls-reconnect", "reorder": "reorder-qblock2", "window": "dtls-reconnect",
            "repair": "drop-qblock2", "permanent": "drop-qblock2-permanent"}[schedule]
    deadline = {"window": 20000, "repair": 20000, "permanent": 6000}.get(schedule, 12000)
    family = "ipv6" if ipv6 else "ipv4"
    relay = run.Proxy(service.number, mode, family=family, qblock2_szx=3 if schedule == "window" else None)
    endpoints, result = {}, None
    try:
        with relay:
            if ipv6:
                endpoints = dict(family="AF_INET6" if relay.front.family == relay.back.family == socket.AF_INET6
                                 else "wrong", v6only=[s.getsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY)
                                                      for s in (relay.front, relay.back)],
                                 front=relay.front.getsockname(), back=relay.back.getsockname(), server=relay.dest)
            else:
                require(relay.front.family == relay.back.family == socket.AF_INET, "IPv4 sockets")
                endpoints = dict(family="AF_INET", front=relay.front.getsockname(),
                                 back=relay.back.getsockname(), server=relay.dest)
            require(endpoints["front"][1] == relay.number, "relay port")
            start = time.monotonic_ns()
            result = run.request(client, "udp", relay.number, path="large", family=family,
                                 timeout=deadline, qblock2=not non, qblock2_non=non)
            stop = time.monotonic_ns()
        live(service)
        ownership = route(relay.trace, endpoints, (start, stop), result, service.number, ipv6)
        if schedule == "permanent":
            require(result["host_total_ns"] >= deadline * 1_000_000, "premature client timeout")
        proof = checked(relay.trace, schedule, non, result, non_train=non_train)
        proof.update(receipt=dict(endpoints=endpoints, ownership=ownership, interval=[start, stop],
                                  host_total_ns=result["host_total_ns"], server_alive=True))
        return (dict(proof=proof, endpoints=endpoints, ownership=ownership, result=result, deadline_ms=deadline)
                if ipv6 else proof)
    except Exception as error:
        err = error if isinstance(error, run.QBlockConGradeError) else failure(error, schedule, relay.trace)
        err.evidence.update(family=family, endpoints=endpoints, deadline_ms=deadline)
        if result is not None:
            err.evidence["result"] = result
        err.evidence.update(server_exit=service.proc.poll(), post_ready_bytes=len(service.stdout_after_ready))
        if err is error:
            raise
        raise err from error


def qblock2_ipv6_loss(client, server):
    proofs = {}
    with run.Server(server, "udp", family="ipv6") as service:
        probe = run.ipv6_probe(service.number)
        for label, schedule in (("recovery", "repair"), ("partial_refusal", "permanent"),
                                ("fresh_recovery", "repair")):
            try:
                proofs[label] = trial(service, client, schedule, True, ipv6=True)
            except run.QBlockConGradeError as err:
                err.evidence.update(probe=probe, previous=proofs, phase=label)
                raise
    return dict(probe=probe, schedules=proofs)


def download(client, server, schedule, non=False, *, non_train=False):
    with run.Server(server, "udp") as service:
        return trial(service, client, schedule, non, non_train=non_train)


def qblock2_interop(client, server, *, non_train=False):
    return download(client, server, "plain", non_train=non_train)


def qblock2_reorder(client, server):
    return download(client, server, "reorder")


def qblock2_missing(client, server, *, non=False):
    return download(client, server, "repair", non)


def qblock2_window(client, server, *, non=False):
    return download(client, server, "window", non)
