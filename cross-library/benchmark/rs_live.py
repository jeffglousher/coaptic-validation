"""Live acquisition only. One native coap-rs UDP endpoint per libedhoc session.

The C process handles bare EDHOC. This observer owns its CoAP envelope. Never
persist pipe traffic, exceptions, credential bytes, key or exporter digests.
The calling verifier pins the two executables and grades the redacted rows.
"""
import asyncio
import hmac
import os
from pathlib import Path
import re
import secrets
import socket
from time import perf_counter_ns as clock

import cgo_handshake as h
import provider_handshake as p

RUST, C = "rs-edhoc", "libedhoc"
HOST = "127.0.0.1"
QUIET = 100_000_000
PATH = "/.well-known/edhoc"
AUTH = b"EDHOC error: MacVerificationFailed"
ERRORS = {b"\x01\x78" + bytes([len(AUTH)]) + AUTH: "authentication",
          b"\x03\xf5": "credential"}
CONTROLS = {"clean": (), "wrong-identity": ("wrong-identity",),
            "unknown-kid": ("--unknown-kid",)}
require, same = p.require, h.same


def compact(text):
    value = p.canonical(text, 1)[0]
    require(value <= 0x17 or 0x20 <= value <= 0x37, "noncompact connection ID")
    return text


def owner(child, binary, role, args, port=None):
    import psutil
    proc = psutil.Process(child.pid)
    require(proc.ppid() == os.getpid() and proc.is_running() and child.returncode is None,
            "inactive child")
    image = Path(proc.exe()).resolve(strict=True)
    require(image == binary and proc.cmdline()[1:] == [role, *args], "unexpected launch")
    if port is not None:
        sockets = proc.net_connections(kind="udp4")
        require(len(sockets) == 1 and tuple(sockets[0].laddr) == (HOST, port),
                "unverified UDP owner")
    result = dict(pid=proc.pid, birth_us=round(proc.create_time() * 1_000_000),
                  image=p.digest(image.read_bytes()), role=role)
    require(proc.is_running() and child.returncode is None, "peer exited during inspection")
    return result


def frame(item, number):
    raw = p.canonical(item["hex"], p.LENGTHS[number-1])
    same(item, dict(message=number, hex=raw.hex()), "invalid C frame")
    inspect(raw, number)
    return raw


def inspect(raw, number):
    require(len(raw) == p.LENGTHS[number-1] and raw.startswith(p.PREFIX[number-1]),
            "incorrect EDHOC profile")
    if number == 1:
        compact(raw[-1:].hex())


def envelope(row, number):
    if number == 1:
        return p.POST, b"\xf5"
    if number == 3:
        return p.POST, p.canonical(compact(row["cr"]), 1)
    return p.ACK, b""


def inspect_datagram(row, number, wire, at):
    """Accept only the exact option sequence, then check EDHOC framing independently."""
    is_post = number % 2 == 1
    sender = row["initiator"] if is_post else (C if row["initiator"] == RUST else RUST)
    tkl = 0 if row["initiator"] == RUST else 8
    head = 4 + tkl
    require(len(wire) > head and wire[0] == ((0x40 if is_post else 0x60) | tkl),
            "CoAP header")
    code = wire[1]
    mid = int.from_bytes(wire[2:4], "big")
    token = wire[4:head]
    options, prefix = envelope(row, number)
    require(wire[head:].startswith(options + prefix), "CoAP options or prefix")
    body = wire[head + len(options) + len(prefix):]
    error = None
    if code == 128 and number == 4 and sender == RUST:
        error = ERRORS.get(body)
        require(error is not None, "unexpected EDHOC error")
    else:
        require(code == (2 if is_post else 68), "CoAP status")
        inspect(body, number)
    if not is_post:
        prior = row["events"][-1]
        require(prior["mid"] == mid and prior["token_sha256"] == p.digest(token),
                "unmatched ACK")
    elif number == 3:
        first = row["events"][0]
        require(mid == (first["mid"] + 1) % 65536, "unexpected request MID")
        if sender == C:
            require(first["token_sha256"] != p.digest(token), "reused C request token")
    event = dict(number=number, at=at, sender=sender, recipient=C if sender == RUST else RUST,
                 mid=mid, tkl=tkl,
                 token_sha256=p.digest(token), code=code, mtype=(wire[0] >> 4) & 3,
                 cf=65 if is_post else 64, path=PATH if is_post else "",
                 prefix=prefix.hex(), size=len(wire), body_size=len(body),
                 body_sha256=p.digest(body), wire_sha256=p.digest(wire), error=error)
    return event, body, wire[2:head]


def send(row, sock, target, number, body, echoed=None):
    if number % 2:
        mid = secrets.randbelow(65536) if number == 1 else (row["events"][0]["mid"] + 1) % 65536
        header = b"\x48\x02" + mid.to_bytes(2, "big") + secrets.token_bytes(8)
    else:
        require(len(echoed) == 2, "wrong Rust request token")
        header = b"\x60\x44" + echoed
    options, prefix = envelope(row, number)
    wire = header + options + prefix + body
    event, checked, _ = inspect_datagram(row, number, wire, 0)
    require(checked == body and event["sender"] == C, "changed C message")
    require(sock.sendto(wire, target) == len(wire), "short UDP send")
    event["at"] = clock()
    row["events"].append(event)


async def receive(row, sock, target, number):
    packet = await asyncio.get_running_loop().sock_recvfrom(sock, 1281)
    return received(row, target, number, packet)


def received(row, target, number, packet):
    wire, source = packet
    at = clock()
    require(source == target and len(wire) <= 1280, "unexpected datagram")
    event, body, echoed = inspect_datagram(row, number, wire, at)
    require(event["sender"] == RUST, "wrong native sender")
    row["events"].append(event)
    return body, echoed


async def third_or_exit(row, sock, target, child):
    # Cancelling an outstanding IOCP receive on process exit can consume a
    # racing M3 without delivering it to the observer. Never leave one pending.
    while True:
        try:
            packet = sock.recvfrom(1281)
        except BlockingIOError:
            if child.returncode is not None:
                return None
            await asyncio.sleep(0.001)
        else:
            return received(row, target, 3, packet)


def peer_ids(row, impl):
    ci, cr = compact(row["ci"]), compact(row["cr"])
    require(ci != cr, "colliding IDs")
    sender, recipient = (cr, ci) if row["initiator"] == impl else (ci, cr)
    return dict(method=3, suite=2, message4=True, sender_id=sender, recipient_id=recipient)


def rust_session(item, row):
    public = peer_ids(row, RUST)
    hashes = []
    for name, length in (("master_secret_sha256", 16), ("master_salt_sha256", 8)):
        value = item.pop(name)
        require(h.nonempty_digest(value) and value != p.digest(bytes(length)),
                "empty Rust export")
        hashes.append(value)
    require(hashes[0] != hashes[1], "duplicated Rust export")
    same(item, dict(public, complete=True), "Rust session receipt")
    return public, hashes


def c_session(item, row):
    role = int(row["initiator"] != C)
    public = peer_ids(row, C)
    hashes = []
    for key, length in (("master_secret", 16), ("master_salt", 8)):
        raw = p.canonical(item.pop(key), length)
        require(any(raw), "empty C export")
        hashes.append(p.digest(raw))
    require(hashes[0] != hashes[1], "duplicated C export")
    peer = p.canonical(item.pop("peer_credential"), 82)
    local = p.canonical(item.pop("local_credential"), 82)
    require(hmac.compare_digest(p.digest(peer), p.CCS[1-role]), "untrusted C peer")
    local_match = hmac.compare_digest(p.digest(local), p.CCS[role])
    # A fault may unexpectedly succeed. Verify the exact synthetic credential
    # before reporting that outcome, without treating it as a clean identity.
    if row["fault"] == "unknown-kid":
        require(local[9] == 23 and p.digest(local[:9] + bytes([role]) + local[10:]) == p.CCS[role],
                "incorrect substituted KID")
    elif row["fault"] == "wrong-identity":
        from cryptography.hazmat.primitives.asymmetric import ec
        def coordinates(scalar):
            key = ec.derive_private_key(scalar, ec.SECP256R1()).public_key().public_numbers()
            return key.x.to_bytes(32, "big") + b"\x22\x58\x20" + key.y.to_bytes(32, "big")
        require(local[15:] == coordinates(3) and
                p.digest(local[:15] + coordinates(role + 1)) == p.CCS[role], "wrong test identity")
    else:
        require(local_match, "unexpected C identity")
    exports = item.pop("exports")
    require(type(exports) is list, "C exporter shape")
    seen = set()
    for value, (label, count, length) in zip(exports, p.EXPORT, strict=True):
        raw = p.canonical(value.pop("hex"), length)
        require(any(raw) and p.digest(raw) not in seen, "invalid C exporter")
        seen.add(p.digest(raw))
        same(value, dict(label=label, context=bytes(range(count)).hex(), length=length),
             "C exporter inputs")
    public.update(ead_received=[0]*4, ead_after_success=0)
    same(item, public, "C session receipt")
    public.update(local_pin_match=local_match, peer_pin_match=True)
    return public, hashes


async def launch_rust(binary, row, procs, port):
    role = p.ROLES[int(row["initiator"] != RUST)]
    args = (str(port),)
    child = procs[RUST] = await h.launch(binary, role, args)
    start = await p.receive(child)
    match = re.fullmatch(r"127\.0\.0\.1:([1-9][0-9]{0,4})", start["local"])
    require(match and int(match[1]) <= 65535 and int(match[1]) != port, "invalid native endpoint")
    local = int(match[1])
    same(start, dict(ready=True, local=f"{HOST}:{local}"), "Rust readiness")
    record = owner(child, binary, role, args, port=local)
    row["ready"] = clock()
    row["owners"][RUST] = dict(record, ready=row["ready"], udp_owner=True)
    return HOST, local


def c_args(row):
    if row["initiator"] == C:
        args = ("--report-cid",)
    else:
        args = ("--cid", str(int(row["cr"], 16)))
    return (*args, *CONTROLS[row["fault"]])


async def launch_c(binary, row, procs):
    role = p.ROLES[int(row["initiator"] != C)]
    args = c_args(row)
    child = procs[C] = await h.launch(binary, role, args)
    first = await p.receive(child)
    if row["initiator"] == C:
        message = frame(first, 1)
        require(message[-1] == 0, "unexpected C initiator ID")
        row["ci"] = "00"
    else:
        same(first, dict(ready=True), "C readiness")
        message = None
    record = owner(child, binary, role, args)
    row["owners"][C] = dict(record, ready=clock())
    return message


async def messages(row, procs, c, sock, target):
    if row["initiator"] == RUST:
        first, echo = await receive(row, sock, target, 1)
        row["ci"] = compact(first[-1:].hex())
        row["cr"] = "00" if row["ci"] == "01" else "01"
        await launch_c(c, row, procs)
        peer = procs[C]
        await p.send(peer, first.hex().encode("ascii"))
        send(row, sock, target, 2, frame(await p.receive(peer), 2), echo)
        result = await third_or_exit(row, sock, target, procs[RUST])
        if result is None:
            return False
        third, echo = result
        await p.send(peer, third.hex().encode("ascii"))
        send(row, sock, target, 4, frame(await p.receive(peer), 4), echo)
        return True

    first = await launch_c(c, row, procs)
    peer = procs[C]
    send(row, sock, target, 1, first)
    second, _ = await receive(row, sock, target, 2)
    await p.send(peer, second.hex().encode("ascii"))
    # C_R is private to both parties until C has verified message 2. Never
    # guess or scan that value, or obtain it by consuming an early export.
    reported = await p.receive(peer)
    cr = compact(reported["peer_cid"])
    same(reported, dict(peer_cid=cr), "invalid C responder ID report")
    require(cr != row["ci"], "colliding CIDs")
    row["cr"] = cr
    send(row, sock, target, 3, frame(await p.receive(peer), 3))
    fourth, _ = await receive(row, sock, target, 4)
    if row["events"][-1]["error"] is not None:
        # The bare C peer expects only a message 4 here. Do not feed it an
        # EDHOC error as if it were message 4 or claim error processing.
        return False
    await p.send(peer, fourth.hex().encode("ascii"))
    return True


async def finish(work, procs, impl, refused=False):
    code, stderr = await h.finish(procs[impl])
    reason = None
    if not refused:
        require(code == 0 and not stderr, "unexpected process failure")
    elif impl == RUST:
        options = {b"ERROR authentication\n": "authentication", b"ERROR credential\n": "credential"}
        require(code == 1 and stderr in options, "unproven authentication refusal")
        reason = options[stderr]
    else:
        require(code == 1 and stderr == b"input-eof failed: -1\n", "unexpected C shutdown")
        reason = "input-eof"
    work["exits"][impl] = dict(at=clock(), code=code, error=reason)


def empty_socket(sock):
    try:
        sock.recvfrom(1281)
    except BlockingIOError:
        return
    raise ValueError("extra datagram")


async def quiet(work, sock):
    work["quiet"] = clock()
    while (left := work["quiet"] + QUIET - clock()) > 0:
        await asyncio.sleep(left / 1e9)
    empty_socket(sock)
    work["drained"] = clock()


async def close_sender(row, work, c, procs):
    peer = procs[C]
    recorded = row["owners"][C]
    running = owner(peer, c, recorded["role"], c_args(row))
    same(dict(running, ready=recorded["ready"]), recorded, "changed C child")
    require(not peer.stdin.is_closing() and peer.returncode is None, "C peer already stopped")
    work["close_c"] = clock()
    peer.stdin.close()
    same(await p.receive(peer), dict(error="input-eof", code=-1), "C closure acknowledgment")
    await finish(work, procs, C, refused=True)


async def receipts(row, procs, c, sock, reached_four):
    rust = procs[RUST]
    work = dict(rust=None, c=None, secret_equal=None, salt_equal=None, stopped=None,
                exits={}, quiet=None, drained=None, close_c=None)
    if reached_four:
        work["c"], c_hashes = c_session(await p.receive(procs[C]), row)
        await finish(work, procs, C)
        work["rust"], rust_hashes = rust_session(await p.receive(rust), row)
        work["secret_equal"] = hmac.compare_digest(rust_hashes[0], c_hashes[0])
        work["salt_equal"] = hmac.compare_digest(rust_hashes[1], c_hashes[1])
        del c_hashes, rust_hashes
    if row["initiator"] == RUST:
        await finish(work, procs, RUST, refused=not reached_four)
    await quiet(work, sock)
    if row["initiator"] == C:
        require(rust.returncode is None and not rust.stdin.is_closing(), "early server exit")
        await p.send(rust, b"STOP")
        stopped = await p.receive(rust)
        require(type(stopped["pending"]) is int and 0 <= stopped["pending"] <= 1 and
                type(stopped["sessions"]) is int and 0 <= stopped["sessions"] <= 1,
                "invalid hook counts")
        same(stopped, dict(stopped=True, pending=stopped["pending"], sessions=stopped["sessions"]),
             "invalid stop receipt")
        work["stopped"] = stopped
        await finish(work, procs, RUST)
    if not reached_four:
        await close_sender(row, work, c, procs)
    empty_socket(sock)
    return work


async def trial(rust, c, initiator, fault):
    """Measure one fresh pair. Retain bounded metadata even on an incomplete attempt."""
    require(initiator in (RUST, C) and fault in CONTROLS, "unknown trial")
    row = dict(initiator=initiator, fault=fault, start=clock(), ready=None, end=None,
               owners={}, events=[], ci=None, cr=None, work=None, issue=None)
    phase = "startup"
    procs = {}
    try:
        async with asyncio.timeout(p.BUDGET / 1e9):
            rust = Path(rust).resolve(strict=True)
            c = Path(c).resolve(strict=True)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.bind((HOST, 0))
                sock.setblocking(False)
                port = sock.getsockname()[1]
                target = await launch_rust(rust, row, procs, port)
                phase = "relay"
                reached_four = await messages(row, procs, c, sock, target)
                phase = "receipt"
                row["work"] = await receipts(row, procs, c, sock, reached_four)
                require(sock.getsockname() == (HOST, port), "changed observer socket")
    except TimeoutError:
        row.update(issue="deadline", work=None)
    except Exception:
        # Native stdout and exceptions may contain key material. The verifier
        # can credit only complete receipts, never an incomplete phase marker.
        row.update(issue=phase, work=None)
    finally:
        # Kill both children first, including a blocked C reader. Process
        # cleanup is bounded separately and never earns timely credit.
        for child in procs.values():
            if child.returncode is None:
                try:
                    child.kill()
                except ProcessLookupError:
                    pass
        try:
            await h.stop(procs)
        except Exception:
            row.update(issue="shutdown", work=None)
    row["end"] = clock()
    if row["end"] - row["start"] > p.BUDGET:
        row.update(issue="deadline", work=None)
    return row
