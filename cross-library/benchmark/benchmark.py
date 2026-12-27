"""Run the same scoped CoAP profile against every configured implementation."""

import argparse
from contextlib import contextmanager
from hashlib import sha256
from importlib import metadata
from itertools import permutations
import json
import os
from pathlib import Path
import platform
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import tomllib

import wire


HERE = Path(__file__).resolve().parent
SUITE = HERE.parent
PEERS = SUITE / "peers"
TOOLS = SUITE.parent / "tools/benchmark/peers"
RUST_PEERS = ("coaptic", "coap-lite", "coap-rs")
STATUS = ("PASS", "FAIL", "PARTIAL", "NOT TESTED", "NOT IMPLEMENTED", "NOT APPLICABLE", "BLOCKED")
LOOPBACK = "127.0.0.1"


class Blocked(Exception):
    """The benchmark could not establish its prerequisites."""


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def capture(command, cwd=SUITE):
    process = subprocess.run(command, cwd=cwd, text=True, capture_output=True, timeout=10)
    if process.returncode:
        raise Blocked(f"exit {process.returncode}: {process.stderr.strip()[-800:]}")
    return process.stdout.strip()


def git(path, *args):
    try:
        return capture(["git", "-c", f"safe.directory={path.as_posix()}", "-C", str(path), *args])
    except (OSError, Blocked, subprocess.TimeoutExpired):
        return None


def implementations(args, inventory, lock):
    packages = {pkg["name"]: pkg["version"] for pkg in lock["package"]}
    suffix = ".exe" if os.name == "nt" else ""
    native = {
        "coap-rs": ("coap-rs-peer", packages["coap"]),
        "go-coap": ("common-coap", "3.6.0"),
        "libcoap": ("common-libcoap", "libcoap 4.3.5"),
        "coaptic": ("coaptic-udp", packages["coaptic"]),
        "coap-lite": ("coap-lite-peer", packages["coap-lite"]),
    }
    commands = {
        key: ([str(args.bin_dir / (binary + suffix))], version)
        for key, (binary, version) in native.items()
    }
    commands["aiocoap"] = ([sys.executable, str(PEERS / "aiocoap_peer.py")], "0.4.16")
    overrides = load(args.adapters) if args.adapters else {}
    for key, adapter in overrides.items():
        if key not in inventory:
            raise ValueError(f"unknown inventory implementation {key}")
        commands[key] = (adapter["argv"], adapter["version"])

    config = {
        "coap-rs": "coap without default features, Tokio current-thread, UDP client and listener, Block2.",
        "go-coap": "plgd/go-coap v3, UDP with native blockwise exchanges.",
        "libcoap": "Expected stock 851533c3cf63d16984d370ce39d586ecb3694971 profile, UDP, single body, maximum block 64, DTLS and OSCORE off.",
        "coaptic": "Constrained profile, std + oscore build, deterministic host setup. UDP uses an unprotected server with Block2 enabled and the client enables it for /large.",
        "coap-lite": "UDP, routing, ACK/NON framing and reply correlation are supplied by the codec adapter.",
        "aiocoap": "simplesocketserver + simple6, unprotected UDP for core cases.",
    }
    bundled_sources = {
        "go-coap": TOOLS / "go/cmd/common-coap/main.go",
        "coap-rs": PEERS / "coap-rs-peer/src/main.rs",
        "libcoap": PEERS / "common-libcoap.c",
        "coaptic": PEERS / "coaptic-udp" / "src" / "main.rs",
        "coap-lite": PEERS / "coap-lite-peer" / "src" / "main.rs",
        "aiocoap": PEERS / "aiocoap_peer.py",
    }

    for key, impl in inventory.items():
        if key not in commands:
            impl.update(adapter="NOT TESTED", reason="No benchmark adapter configured.")
            continue
        command, expected = commands[key]
        if not command or not all(isinstance(part, str) and part for part in command):
            raise ValueError(f"{key}: adapter argv must be a nonempty string array")
        bundled = key not in overrides
        impl.update(command=command, adapter="BLOCKED", expected_version=expected, bundled_adapter=bundled,
                    configuration=config[key] if bundled else overrides[key].get("configuration", "Unspecified external adapter."))
        program = Path(shutil.which(command[0]) or command[0])
        if program.is_file():
            impl["executable_sha256"] = digest(program)
        if bundled:
            if not bundled_sources[key].is_file():
                impl["reason"] = "Missing bundled adapter source."
                continue
            impl["bundled_adapter_source_sha256"] = digest(bundled_sources[key])
            if key == "aiocoap":
                impl["python_dependencies"] = {
                    name: package_version(name) for name in ("aiocoap", "cbor2", "cryptography", "filelock")
                }
        else:
            artifact = overrides[key].get("artifact")
            if not artifact or not Path(artifact).is_absolute() or not Path(artifact).is_file():
                impl["reason"] = "External adapter requires an absolute artifact file for provenance."
                continue
            if not Path(command[0]).is_absolute():
                impl["reason"] = "Override must invoke an absolute program path."
                continue
            script = program.is_file() and program.samefile(sys.executable)
            if not script and len(command) != 1:
                impl["reason"] = "Use a standalone executable or the runner's Python with one script."
                continue
            if script and (len(command) != 2 or not Path(command[1]).is_absolute()):
                impl["reason"] = "Python overrides require an absolute script in argv[1]."
                continue
            target = Path(command[1]) if script else program
            if not target.is_file() or not target.samefile(artifact):
                impl["reason"] = "Artifact must be the invoked executable or the Python script in argv[1]."
                continue
            impl["adapter_artifact_sha256"] = digest(target)
        try:
            actual = capture(command + ["version"])
            impl["observed_version"] = actual
            if actual != expected:
                raise Blocked(f"expected version {expected}, observed {actual}")
            impl["adapter"] = "READY"
        except (OSError, subprocess.TimeoutExpired, Blocked) as error:
            impl["reason"] = str(error)
    return overrides


def package_version(name):
    try:
        return metadata.version(name)
    except metadata.PackageNotFoundError:
        return None


def stop(process):
    if process.poll() is None:
        process.kill()
    process.wait(timeout=3)


@contextmanager
def server_readiness():
    # A separate reader can poll stdout without moving the writer's offset.
    with tempfile.TemporaryDirectory(prefix="coap-benchmark-") as tmp:
        ready = Path(tmp) / "stdout"
        try:
            yield ready
        finally:
            # Windows can still have a shared handle after the launcher
            # exits. Only retry this file's removal, after stopping the server.
            for attempt in range(26):
                try:
                    ready.unlink(missing_ok=True)
                    break
                except PermissionError as exc:
                    if getattr(exc, "winerror", None) != 32 or attempt == 25:
                        raise
                    time.sleep(0.02)


@contextmanager
def server(command, observation, *, include_pid=False, mode="benchmark-serve"):
    with tempfile.TemporaryFile() as stderr:
        with server_readiness() as ready:
            with ready.open("wb") as output:
                process = subprocess.Popen(command + [mode], stdout=output, stderr=stderr)
                try:
                    deadline = time.monotonic() + 5
                    while time.monotonic() < deadline and process.poll() is None:
                        with ready.open("rb") as reader:
                            content = reader.read(4096)
                        if b"\n" in content:
                            line = content.splitlines()[0].decode("ascii", errors="replace")
                            port = line.removeprefix("READY ")
                            if line.startswith("READY ") and port.isdecimal() and 0 < int(port) <= 65535:
                                yield (int(port), process.pid) if include_pid else int(port)
                                return
                            raise Blocked(f"invalid server readiness line: {line!r}")
                        time.sleep(0.02)
                    raise Blocked("server exited or did not become ready within five seconds")
                finally:
                    stop(process)
                    stderr.seek(0)
                    diagnostic = stderr.read(4096).decode("utf-8", errors="replace").strip()
                    if diagnostic:
                        observation["server_stderr"] = diagnostic


@contextmanager
def client(command, port, path):
    process = subprocess.Popen(
        command + ["benchmark-get", f"{LOOPBACK}:{port}", path],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace",
    )
    try:
        yield process
    finally:
        stop(process)
        process.stdout.close()
        process.stderr.close()


def client_result(process, case, observation):
    stdout, stderr = process.communicate(timeout=8)
    observation.update(client_exit=process.returncode, client_stdout=stdout.strip()[:4096])
    if stderr:
        observation["client_stderr"] = stderr.strip()[:4096]
    wire.check(process.returncode == 0, f"client exited with status {process.returncode}")
    parts = stdout.strip().split(maxsplit=2)
    wire.check(len(parts) in (2, 3) and parts[0] == "RESULT", "client emitted no valid RESULT")
    try:
        code = int(parts[1])
        body = bytes.fromhex(parts[2] if len(parts) == 3 else "")
    except ValueError:
        raise wire.Mismatch("client result has invalid code or payload hex") from None
    wire.check_response(case, code, body)


def datagram_socket():
    conn = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        conn.bind((LOOPBACK, 0))
        return conn
    except BaseException:
        conn.close()
        raise


def receive(conn, observation, timeout, direction):
    conn.settimeout(timeout)
    try:
        data, peer = conn.recvfrom(65535)
    except TimeoutError:
        raise wire.Mismatch(f"no {direction} datagram within {timeout:.2f} seconds") from None
    observation["datagrams"].append({"direction": direction, "hex": data.hex(),
                                     "local_port": conn.getsockname()[1], "peer_port": peer[1]})
    return data, peer


def send(conn, observation, direction, data, peer):
    conn.sendto(data, peer)
    observation["datagrams"].append({"direction": direction, "hex": data.hex(),
                                     "local_port": conn.getsockname()[1], "peer_port": peer[1]})


def single_block(message):
    block = wire.block2(message, required=False)
    wire.check(block is None or block[:2] == (0, False), "expected a complete single block")


def check_metadata(message, seen):
    # Optional for the immutable fixture. Never join contradictory representations.
    for number, raw in message.options:
        if number in (4, 12):
            value = raw if number == 4 else int.from_bytes(raw, "big")
            wire.check(seen.setdefault(number, value) == value,
                       f"representation changed at option {number}")


def check_request(raw, case, port=None, *, receiver=False):
    message = wire.received_get(raw) if receiver else wire.decode(raw)
    wire.check(message.type == wire.CON and message.code == 1, "expected a CON GET")
    wire.check(not message.body and all(n != 15 for n, _ in message.options),
               "fixture GET must omit request payload and Uri-Query")
    for number, value in message.options:
        if number == 3:
            wire.check(value == LOOPBACK.encode("ascii"), "wrong fixture Uri-Host")
        if number == 7:
            wire.check(int.from_bytes(value, "big") == port, "wrong fixture Uri-Port")
    if case["path"] != "large":
        single_block(message)
    paths = [value for number, value in message.options if number == 11]
    wire.check(paths == [segment.encode("ascii") for segment in case["path"].split("/")],
               f"incorrect Uri-Path segments: {paths!r}")
    return message


def server_exchange(conn, peer, observation, case, request, first=None):
    send(conn, observation, "reference-to-server", request, peer)
    deadline = time.monotonic() + 2.0
    ack = None
    separate = None
    original = wire.decode(request)
    while time.monotonic() < deadline:
        raw, source = receive(conn, observation, max(deadline - time.monotonic(), 0.001), "server-to-reference")
        wire.check(source == peer, "response came from a different endpoint")
        if first is not None:
            wire.check(raw == first, "duplicate request yielded a different ACK")
            return raw, wire.decode(raw)
        message = wire.decode(raw)
        if message.type == wire.ACK:
            wire.check(original.type == wire.CON and message.mid == original.mid, "ACK type or MID mismatch")
            if message.code == 0:
                wire.check(len(raw) == 4, "Empty ACK must have no token, options or payload")
                ack = raw
                if separate is not None:
                    return ack, separate
                continue
            wire.check(ack is None and separate is None, "piggybacked response after a separate exchange")
            ack = raw
        else:
            wire.check(message.type in (wire.CON, wire.NON), "expected a response, received Reset")
            if message.type == wire.CON:
                send(conn, observation, "reference-to-server", wire.header(wire.ACK, 0, message.mid), peer)
        wire.check(message.token == original.token, "server did not echo the request token")
        if case.get("path") != "large":
            single_block(message)
        if case.get("kind") == "discovery":
            from discovery import check_discovery
            check_discovery(message)
        wire.check_response(case, message.code, message.body)
        if original.type == wire.NON or ack is not None:
            return ack, message
        separate = message
    raise wire.Mismatch("server response or required ACK missing after two seconds")


def server_case(command, case, observation):
    with server(command, observation) as port, datagram_socket() as conn:
        peer = (LOOPBACK, port)
        kind = wire.NON if case["kind"] == "non" else wire.CON
        request = wire.request(case["path"], kind)
        ack, _ = server_exchange(conn, peer, observation, case, request)
        if case["kind"] == "duplicate":
            wire.check(ack is not None, "first CON had no ACK to compare")
            server_exchange(conn, peer, observation, case, request, first=ack)


def block2_server(command, case, observation):
    representation = wire.LARGE_BODY
    exponent = 2
    received = 0
    seen = {}
    observation["blocks"] = 0
    with server(command, observation) as port, datagram_socket() as conn:
        peer = (LOOPBACK, port)
        while received < len(representation):
            requested_number = received // (16 << exponent)
            mid = (0x1240 + observation["blocks"]).to_bytes(2, "big")
            token = (0x3a80 + observation["blocks"]).to_bytes(2, "big")
            option = wire.block2_option(requested_number, False, exponent, previous=11)
            request = wire.request("large", mid=mid, token=token, extra_options=option)
            _, message = server_exchange(conn, peer, observation, {"code": case["code"], "path": "large"}, request)
            check_metadata(message, seen)
            number, more, actual_exp = wire.block2(message)
            wire.check(actual_exp <= exponent and (received == 0 or not more or actual_exp == exponent),
                       "server chose an inconsistent block size")
            size = 16 << actual_exp
            limit = size if more else 16 << exponent
            exponent = actual_exp
            wire.check(number * size == received, "server returned the wrong block offset")
            segment = representation[received:received + limit]
            wire.check(message.body == segment, f"fixture mismatch at offset {received}")
            received += len(segment)
            wire.check(more == (received < len(representation)), "Block2 M bit contradicts the remaining fixture")
            observation["blocks"] += 1
    observation["assembled_body_sha256"] = sha256(representation).hexdigest()


def retry_delay(observation, started):
    elapsed = time.monotonic() - started
    observation["request_retry_ms"] = round(elapsed * 1000)
    wire.check(1 <= elapsed <= 6, "retry outside the one-to-six-second profile window")


def block2_client(command, case, observation, *, receiver=False):
    representation = wire.LARGE_BODY
    exponent = 2
    offset = 0
    used = set()
    observation["blocks"] = 0
    with datagram_socket() as conn, client(command, conn.getsockname()[1], "large") as process:
        while offset < len(representation):
            raw, peer = receive(conn, observation, 3, "client-to-reference")
            request = check_request(raw, case, conn.getsockname()[1], receiver=receiver)
            block = wire.block2(request, required=offset != 0)
            if offset == 0 and block is not None:
                exponent = min(exponent, block[2])
            size = 16 << exponent
            number = offset // size
            if block is not None:
                wire.check(block[0] == number and not block[1] and (offset == 0 or block[2] == exponent),
                           "client requested the wrong Block2 number or size")
            wire.check((peer, request.mid) not in used, "client reused a MID in the same transfer")
            used.add((peer, request.mid))
            if case["kind"] == "block2-loss" and offset == size:
                observation["fault"] = "Dropped the request for the second block."
                started = time.monotonic()
                retry, source = receive(conn, observation, 6, "client-to-reference")
                retry_delay(observation, started)
                wire.check(source == peer and retry == raw, "block retry changed the endpoint or request")
            segment = representation[offset:offset + size]
            offset += len(segment)
            option = wire.block2_option(number, offset < len(representation), exponent)
            reply = wire.response(wire.ACK, case["code"], request.mid, request.token, segment, options=option)
            send(conn, observation, "reference-to-client", reply, peer)
            observation["blocks"] += 1
        client_result(process, case, observation)


def client_case(command, case, observation):
    with datagram_socket() as conn, client(command, conn.getsockname()[1], case["path"]) as process:
        raw, peer = receive(conn, observation, 3, "client-to-reference")
        message = check_request(raw, case, conn.getsockname()[1])
        kind = case["kind"]
        if kind == "loss":
            observation["fault"] = "Dropped first CON request. The reference sent no reply."
            started = time.monotonic()
            retry, source = receive(conn, observation, 6, "client-to-reference")
            retry_delay(observation, started)
            wire.check(source == peer and retry == raw, "retry changed the endpoint or request bytes")
        body = case.get("body", "").encode("ascii")
        if kind == "separate":
            send(conn, observation, "reference-to-client", wire.header(wire.ACK, 0, message.mid), peer)
            mid = (int.from_bytes(message.mid, "big") ^ 0x8000).to_bytes(2, "big")
            send(conn, observation, "reference-to-client", wire.response(wire.CON, case["code"], mid, message.token, body), peer)
            reply, source = receive(conn, observation, 2, "client-to-reference")
            wire.check(source == peer and reply == wire.header(wire.ACK, 0, mid),
                       "client did not send the required Empty ACK for the separate response")
        else:
            send(conn, observation, "reference-to-client",
                 wire.response(wire.ACK, case["code"], message.mid, message.token, body), peer)
        client_result(process, case, observation)


def forward_exchange(upstream, server_addr, downstream, client_addr, raw, request, observation):
    send(upstream, observation, "relay-to-server", raw, server_addr)
    empty_ack = False
    separate = None
    for _ in range(2):
        raw, source = receive(upstream, observation, 2, "server-to-relay")
        wire.check(source == server_addr, "response came from a different endpoint")
        reply = wire.decode(raw)
        if reply.type == wire.ACK:
            wire.check(reply.mid == request.mid, "server ACK MID does not match the request")
            if reply.code == 0:
                wire.check(not empty_ack and len(raw) == 4, "invalid or repeated Empty ACK")
                empty_ack = True
                send(downstream, observation, "relay-to-client", raw, client_addr)
                if separate is not None:
                    return separate
                continue
            wire.check(not empty_ack and separate is None, "piggybacked response after a separate exchange")
        else:
            wire.check(separate is None and reply.type in (wire.CON, wire.NON), "invalid separate response")
        wire.check(reply.token == request.token, "server did not echo the request token")
        send(downstream, observation, "relay-to-client", raw, client_addr)
        if reply.type == wire.CON:
            ack, source = receive(downstream, observation, 2, "client-to-relay")
            wire.check(source == client_addr and ack == wire.header(wire.ACK, 0, reply.mid),
                       "client did not acknowledge the separate response")
            send(upstream, observation, "relay-to-server", ack, server_addr)
        if reply.type == wire.ACK or empty_ack:
            return reply
        separate = reply
    raise wire.Mismatch("exchange did not produce a CoAP response")


def pair_case(client_command, server_command, case, observation):
    # Use two sockets so endpoint-address checks work in both directions.
    with server(server_command, observation) as port, datagram_socket() as downstream, datagram_socket() as upstream:
        server_addr = (LOOPBACK, port)
        with client(client_command, downstream.getsockname()[1], case["path"]) as process:
            blockwise = case["kind"] in ("pair-block2", "pair-block2-loss")
            assembled = bytearray()
            seen = {}
            used = set()
            limit = 64 if blockwise else 1
            for index in range(limit):
                raw, client_addr = receive(downstream, observation, 3, "client-to-relay")
                request = check_request(raw, case, downstream.getsockname()[1])
                if index == 0:
                    initial_addr = client_addr
                wire.check(client_addr == initial_addr, "client endpoint changed during transfer")
                if case["kind"] == "pair-loss" or (case["kind"] == "pair-block2-loss" and index == 1):
                    observation["fault"] = f"Relay dropped CON request {index + 1} before forwarding."
                    observation["dropped_request"] = index + 1
                    started = time.monotonic()
                    retry, source = receive(downstream, observation, 6, "client-to-relay")
                    retry_delay(observation, started)
                    wire.check(source == client_addr and retry == raw, "retry changed the endpoint or request bytes")
                reply = forward_exchange(upstream, server_addr, downstream, client_addr, raw, request, observation)
                if not blockwise:
                    single_block(reply)
                    wire.check_response(case, reply.code, reply.body)
                    client_result(process, case, observation)
                    return
                wire.check(reply.code == case["code"], f"unexpected block response code {reply.code}")
                wire.check((client_addr, request.mid) not in used, "client reused a MID in the paired transfer")
                used.add((client_addr, request.mid))
                check_metadata(reply, seen)
                number, more, exponent = wire.block2(reply)
                size = 16 << exponent
                requested = wire.block2(request, required=index > 0)
                wire.check(number * size == len(assembled) and size <= 64, "unexpected block offset or size")
                if index == 0:
                    wire.check(requested is None or (requested[:2] == (0, False) and exponent <= requested[2]),
                               "first block exceeded the client preference or used an unexpected number")
                    negotiated = exponent
                else:
                    wire.check(requested == (len(assembled) // (16 << negotiated), False, negotiated)
                               and (exponent == negotiated or (not more and exponent < negotiated)),
                               "pair did not continue at the negotiated Block2 size")
                wire.check(len(reply.body) == size if more else 0 < len(reply.body) <= (16 << negotiated),
                           "response payload size disagrees with Block2")
                assembled.extend(reply.body)
                if not more:
                    if case["kind"] == "pair-block2-loss":
                        wire.check(observation.get("dropped_request") == 2, "required drop not exercised")
                    observation["blocks"] = index + 1
                    wire.check_response(case, reply.code, assembled)
                    client_result(process, case, observation)
                    return
            raise wire.Mismatch("pair transfer did not conclude within the fixture size budget")


def oscore_c1(command, role, case, observation):
    process = subprocess.run(command + ["benchmark-oscore-kat", role], text=True, capture_output=True, timeout=8)
    observation.update(vector="RFC 8613 Appendix C.1", exit=process.returncode,
                       stdout=process.stdout.strip()[:4096], stderr=process.stderr.strip()[:4096])
    if process.returncode == 77:
        raise Blocked(f"OSCORE adapter prerequisites unavailable: {observation['stderr']}")
    wire.check(process.returncode == 0, f"OSCORE vector command exited with status {process.returncode}")
    wire.check(process.stdout.split() == ["OSCORE-C1", *case[f"expected_{role}"]],
               "derived values differ from RFC 8613 Appendix C.1")


def artifact_ids(impl):
    if impl.get("bundled_adapter") and impl.get("id") == "aiocoap":
        return {impl["bundled_adapter_source_sha256"]}
    artifact = impl.get("adapter_artifact_sha256") or impl.get("executable_sha256")
    return {artifact} if artifact else set()


def run_cell(case, inventory, role, implementation=None, pair=None):
    row = {"case": case["id"], "role": role}
    if pair:
        row.update(client=pair[0], server=pair[1])
    else:
        row["implementation"] = implementation

    def outcome(status, reason):
        return dict(row, status=status, reason=reason)

    if case.get("pending"):
        return outcome("NOT TESTED", case["pending"])
    if (case["kind"] == "discovery" and implementation == "coap-lite"
            and inventory[implementation].get("bundled_adapter")):
        return outcome("NOT APPLICABLE", "Codec fixture has no server resource directory.")
    keys = pair or (implementation,)
    coap_lite_client = (pair[0] if pair else implementation if role == "client" else None) == "coap-lite"
    if (coap_lite_client and inventory["coap-lite"].get("bundled_adapter")
            and case["kind"] in ("separate", "loss", "pair-loss")):
        return outcome("NOT APPLICABLE", "The bundled codec adapter does not implement an exchange engine.")
    if (case["kind"] == "oscore-c1" and implementation in ("libcoap", "go-coap", "coap-rs")
            and inventory[implementation].get("bundled_adapter")):
        return outcome("NOT TESTED", "The bundled UDP adapter does not expose OSCORE derivation.")
    for key in keys:
        impl = inventory[key]
        if impl["adapter"] != "READY":
            return outcome(impl["adapter"], f"{impl['name']}: {impl['reason']}")
    if role in ("client", "pair") and case["kind"] != "oscore-c1":
        control = inventory[keys[0]].get("receipt_control")
        if control and control["status"] != "PASS":
            return outcome("BLOCKED", "Client receipt control did not pass. See implementation evidence.")
    if pair:
        left, right = (inventory[key] for key in pair)
        if left["command"] == right["command"] or artifact_ids(left) & artifact_ids(right):
            return outcome("BLOCKED", "Both IDs resolve to the same adapter command or artifact.")
    if case["kind"] == "oscore-c1" and inventory[implementation].get("bundled_adapter") and implementation == "coap-lite":
        return outcome("NOT APPLICABLE", "The selected coap-lite codec profile excludes OSCORE.")
    if case["kind"] in ("block2", "block2-loss") and implementation == "coap-lite" and inventory[implementation].get("bundled_adapter"):
        return outcome("NOT TESTED", "The bundled coap-lite fixture does not wire its block-wise API.")
    if case["kind"] in ("pair-block2", "pair-block2-loss") and "coap-lite" in keys and inventory["coap-lite"].get("bundled_adapter"):
        return outcome("NOT TESTED", "The bundled coap-lite fixture does not wire its block-wise API.")

    observation = {"datagrams": []}
    row["observed"] = observation
    start = time.monotonic()
    try:
        if case["kind"] == "oscore-c1":
            oscore_c1(inventory[implementation]["command"], role, case, observation)
        elif case["kind"] in ("block2", "block2-loss"):
            runner = block2_client if role == "client" else block2_server
            runner(inventory[implementation]["command"], case, observation)
        elif pair:
            pair_case(inventory[pair[0]]["command"], inventory[pair[1]]["command"], case, observation)
        elif role == "server":
            server_case(inventory[implementation]["command"], case, observation)
        else:
            client_case(inventory[implementation]["command"], case, observation)
        return outcome("PASS", "Observed the declared acceptance criteria.")
    except (wire.Mismatch, subprocess.TimeoutExpired) as error:
        return outcome("FAIL", str(error))
    except (Blocked, OSError) as error:
        return outcome("BLOCKED", str(error))
    finally:
        observation["elapsed_ms"] = round((time.monotonic() - start) * 1000)


def receipt_control(impl):
    # A known fixture alone cannot distinguish a receiver from canned stdout.
    case = {"kind": "get", "path": "test", "code": 69, "body": secrets.token_hex(6)}
    observed = {"datagrams": [], "challenge": case["body"]}
    try:
        client_case(impl["command"], case, observed)
        return {"status": "PASS", "observed": observed}
    except (wire.Mismatch, subprocess.TimeoutExpired) as error:
        return {"status": "FAIL", "reason": str(error), "observed": observed}
    except (Blocked, OSError) as error:
        return {"status": "BLOCKED", "reason": str(error), "observed": observed}


def run_cases(catalog, inventory):
    for case in catalog:
        if case["role"] == "pair":
            for pair in permutations(inventory, 2):
                yield run_cell(case, inventory, "pair", pair=pair)
        else:
            for role in ("client", "server") if case["role"] == "both" else (case["role"],):
                for implementation in inventory:
                    yield run_cell(case, inventory, role, implementation)


def validate_catalog(cases):
    ids = set()
    for case in cases:
        if case["id"] in ids or not case["expect"] or case["role"] not in ("both", "pair", "client", "server"):
            raise ValueError(f"invalid or repeated case: {case}")
        ids.add(case["id"])
        if not case.get("pending"):
            allowed = {"discovery": ("server",), "get": ("both",), "non": ("server",), "separate": ("client",),
                       "loss": ("client",), "duplicate": ("server",), "pair": ("pair",),
                       "pair-loss": ("pair",), "pair-block2": ("pair",), "pair-block2-loss": ("pair",), "oscore-c1": ("both",), "block2": ("both",),
                       "block2-loss": ("client",)}
            if case["role"] not in allowed.get(case.get("kind"), ()):
                raise ValueError(f"case has no applicable executor: {case['id']}")


def cargo_artifacts(output, directory):
    expected = {"coap-lite-peer", "coaptic-udp", "coap-rs-peer"}
    found = {}
    for line in output.splitlines():
        item = json.loads(line)
        if item["reason"] == "compiler-artifact" and item.get("executable"):
            name = item["target"]["name"]
            if name in expected:
                binary = Path(item["executable"])
                selected = directory / (name + (".exe" if os.name == "nt" else ""))
                if not binary.is_file() or not selected.is_file() or not binary.samefile(selected):
                    raise Blocked(f"Cargo emitted {binary} instead of {selected}")
                found[name] = {"sha256": digest(binary), "fresh": item["fresh"]}
    if found.keys() != expected:
        raise Blocked("Cargo did not report all three executable artifacts")
    return found


def build_peer(key, args):
    """Build from the pinned sources. A failed rebuild disqualifies any stale binary."""
    record = {"commands": []}
    binary = args.bin_dir / ({"go-coap": "common-coap", "libcoap": "common-libcoap"}[key]
                             + (".exe" if os.name == "nt" else ""))

    def run(command, cwd):
        record["commands"].append(command)
        subprocess.run(command, cwd=cwd, check=True, timeout=300)

    try:
        args.bin_dir.mkdir(parents=True, exist_ok=True)
        if key == "go-coap":
            run(["go", "build", "-mod=readonly", "-trimpath", "-o", str(binary),
                 "./cmd/common-coap"], TOOLS / "go")
            record["modules"] = capture(["go", "version", "-m", str(binary)], TOOLS / "go")
        else:
            source = args.libcoap_source.resolve()
            record["commit"] = git(source, "rev-parse", "HEAD")
            if git(source, "status", "--porcelain") != "":
                raise Blocked("libcoap needs a clean source checkout")
            build = SUITE / "target/common-c"
            run(["cmake", "-S", str(TOOLS / "libcoap"), "-B", str(build),
                 f"-DLIBCOAP_SOURCE={source.as_posix()}", "-DBENCH_COMMON_PEER=ON",
                 "-DBENCH_ENABLE_SECURITY=OFF", "-DCMAKE_BUILD_TYPE=Release",
                 f"-DCMAKE_RUNTIME_OUTPUT_DIRECTORY_RELEASE={args.bin_dir.as_posix()}"], source)
            run(["cmake", "--build", str(build), "--config", "Release",
                 "--target", "common-libcoap"], SUITE)
            record["cmake"] = capture(["cmake", "--version"])
            record["flags"] = [line for line in (build / "CMakeCache.txt").read_text().splitlines()
                               if line.startswith(("CMAKE_C_FLAGS:", "CMAKE_C_FLAGS_RELEASE:", "CMAKE_GENERATOR:"))]
            record["compiler"] = [line for path in build.glob("CMakeFiles/*/CMakeCCompiler.cmake")
                                  for line in path.read_text().splitlines()
                                  if line.startswith(("set(CMAKE_C_COMPILER_ID ", "set(CMAKE_C_COMPILER_VERSION "))]
        record["sha256"] = digest(binary)
    except (Blocked, OSError, subprocess.SubprocessError) as error:
        record["error"] = str(error)
    return record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    default_target = Path(os.environ.get("CARGO_TARGET_DIR", SUITE / "target"))
    parser.add_argument("--bin-dir", type=Path, default=default_target / "debug")
    parser.add_argument("--build", action="store_true", help="build bundled Rust endpoints with the lockfile")
    parser.add_argument("--out", type=Path, default=SUITE / "target" / "benchmark")
    parser.add_argument("--build-go", action="store_true", help="build the pinned Go endpoint")
    parser.add_argument("--libcoap-source", type=Path, help="build the C endpoint from this stock checkout")
    parser.add_argument("--adapters", type=Path, help="JSON adapter overrides for inventory implementations")
    parser.add_argument("--case", action="append", help="run and report this case ID; repeat for multiple cases")
    parser.add_argument("--implementation", action="append", help="include this implementation ID; repeat to compare")
    parser.add_argument("--strict", action="store_true", help="exit 1 after reporting any FAIL or BLOCKED")
    args = parser.parse_args()
    args.bin_dir = args.bin_dir.resolve()
    inputs = [HERE / "cases.json", HERE / "capabilities.json", SUITE / "Cargo.lock"]
    catalog, capability_document = [load(path) for path in inputs[:2]]
    inventory = {entry["id"]: dict(entry) for entry in capability_document["implementations"]}
    if len(inventory) != len(capability_document["implementations"]):
        raise ValueError("duplicate implementation IDs")
    validate_catalog(catalog["cases"])
    cases = catalog["cases"]
    if args.case:
        unknown = set(args.case) - {case["id"] for case in cases}
        if unknown:
            parser.error(f"unknown case IDs: {', '.join(sorted(unknown))}")
        cases = [case for case in cases if case["id"] in args.case]
    if args.implementation and set(args.implementation) - inventory.keys():
        parser.error("unknown implementation ID")
    if args.implementation and len(set(args.implementation)) < 2 and all(case["role"] == "pair" for case in cases):
        parser.error("pair cases require at least two distinct implementation IDs")
    subject = (SUITE / "../coaptic-benchmark-source").resolve()
    subject_commit = git(subject, "rev-parse", "HEAD")
    subject_status = git(subject, "status", "--porcelain")
    build = {"requested": args.build, "verified_clean_checkout": False}
    if args.build:
        if args.bin_dir.name != "debug":
            parser.error("--build requires a debug bin directory")
        command = ["cargo", "build", "--locked", "--message-format=json-render-diagnostics", "--target-dir", str(args.bin_dir.parent),
                   "-p", "coap-lite-peer", "-p", "coaptic-udp", "-p", "coap-rs-peer"]
        build["command"] = command
        try:
            process = subprocess.run(command, cwd=SUITE, timeout=180, stdout=subprocess.PIPE)
            if not process.returncode:
                build["artifacts"] = cargo_artifacts(process.stdout, args.bin_dir)
            build["exit"] = process.returncode
            if process.returncode:
                build["error"] = f"Cargo build exited with status {process.returncode}."
            elif (subject_commit and subject_status == ""
                  and subject_commit == git(subject, "rev-parse", "HEAD")
                  and git(subject, "status", "--porcelain") == ""):
                build["verified_clean_checkout"] = True
        except (Blocked, ValueError, OSError, subprocess.TimeoutExpired) as error:
            build["error"] = str(error)
    peers = {key: build_peer(key, args) for key, enabled in
             (("go-coap", args.build_go), ("libcoap", args.libcoap_source)) if enabled}
    overrides = implementations(args, inventory, tomllib.loads(inputs[2].read_text(encoding="utf-8")))
    for key, record in peers.items():
        if key in overrides:
            continue
        impl = inventory[key]
        if "error" in record or record.get("sha256") != impl.get("executable_sha256"):
            impl.update(adapter="BLOCKED", reason=record.get("error", "Built artifact changed"))
        else:
            impl["built_in_run"] = True
    if "error" in build:
        for key in RUST_PEERS:
            if key not in overrides:
                inventory[key].update(adapter="BLOCKED", reason=build["error"])
    for key in RUST_PEERS:
        if key not in overrides and inventory[key]["adapter"] == "READY" and build.get("exit") == 0:
            name = Path(inventory[key]["command"][0]).stem
            if build["artifacts"][name]["sha256"] != inventory[key]["executable_sha256"]:
                inventory[key].update(adapter="BLOCKED", reason="Cargo artifact changed before execution")
                continue
            inventory[key]["built_in_run"] = True
            if key == "coaptic" and build["verified_clean_checkout"]:
                inventory[key]["built_checkout_commit"] = subject_commit
    from report import render

    try:
        rustc = capture(["rustc", "-vV"])
    except (OSError, Blocked, subprocess.TimeoutExpired):
        rustc = None
    if args.implementation:
        inventory = {key: impl for key, impl in inventory.items() if key in args.implementation}
    if any(not case.get("pending") and case["role"] != "server" and case["kind"] != "oscore-c1"
           for case in cases):
        for impl in inventory.values():
            if impl["adapter"] == "READY":
                impl["receipt_control"] = receipt_control(impl)
    suite_status = git(SUITE.parent, "status", "--porcelain", "--", SUITE.name, "tools/benchmark/peers")
    inputs.extend([TOOLS / "go/go.mod", TOOLS / "go/go.sum", TOOLS / "libcoap/CMakeLists.txt"])
    report = {
        "schema": 1, "profile": catalog["profile"], "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "environment": {"platform": platform.platform(), "python": sys.version, "rustc_on_runner_path": rustc,
                        "transport": "IPv4 UDP loopback", "hardware_profile": None},
        "coaptic_checkout": {"candidate_commit": subject_commit,
                             "dirty": bool(subject_status) if subject_status is not None else None},
        "suite_checkout": {"commit": git(SUITE.parent, "rev-parse", "HEAD"),
                           "dirty": bool(suite_status) if suite_status is not None else None},
        "bundled_build": build, "peer_builds": peers,
        "input_sha256": {path.name: digest(path) for path in inputs + [Path(__file__), HERE / "wire.py", HERE / "discovery.py", HERE / "report.py"]},
        "standards": capability_document["standards"], "implementations": inventory, "cases": cases,
        "results": list(run_cases(cases, inventory)),
    }
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "results.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    (args.out / "matrix.md").write_text(render(report), encoding="utf-8")
    totals = [f"{status}={sum(row['status'] == status for row in report['results'])}" for status in STATUS]
    print(", ".join(totals))
    print(f"Wrote {args.out / 'matrix.md'} and {args.out / 'results.json'}")
    return int(args.strict and any(row["status"] in ("FAIL", "BLOCKED") for row in report["results"]))


if __name__ == "__main__":
    sys.exit(main())
