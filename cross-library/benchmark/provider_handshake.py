"""Independent aquilliam EDHOC and OSCORE vs Coaptic, method 3 suite 2.

The Go libraries own credential checks, EDHOC, key export and OSCORE. The Go
fixture supplies a narrow sequential CoAP envelope, not plgd/go-coap. Stdio
checks exporters. A fresh session over IPv4 loopback checks an actual PUT.
The observer retains only public metadata and equality decisions. In particular
the fixtures' raw output, exporter bytes and exporter hashes must stay private.
Replay checks a pinned projection. It cannot independently decrypt the traffic.
"""
import argparse
import asyncio
from hashlib import sha256
import hmac
import json
from pathlib import Path
import re
import select
import socket
import subprocess
import sys
from time import perf_counter_ns

HERE = Path(__file__).resolve().parent
GO, RUST = "aquilliam", "coaptic"
ROLES = ("initiator", "responder")
HOST = "127.0.0.1"
BUDGET = 8_000_000_000
EXPORT = [(32768, 0, 16), (65535, 23, 33), (32768, 24, 64),
          (32768, 255, 16), (32768, 256, 16)]
# Controls only target the Go receiver. Each row uses fresh processes and keys.
CASES = (("stdio", GO, 0), ("stdio", RUST, 0),
         ("stdio", GO, 2), ("stdio", RUST, 3), ("stdio", GO, 4),
         ("udp", GO, 0), ("udp", RUST, 0), ("udp", RUST, 5), ("udp", GO, 6))
REQUEST = b"coaptic-edhoc-udp-request\x00\xff"
RESPONSE = b"coaptic-edhoc-udp-response\xff\x00"
POST = b"\xbb.well-known\x05edhoc\x11\x41\xff"
ACK = b"\xc1\x40\xff"
OPTIONS = (POST + b"\xf5", ACK, POST + b"\x01", ACK, b"\x93\x09\x00\x01\xff", b"\x90\xff")
LENGTHS = (37, 45, 19, 9, 51, 40)
PREFIX = (b"\x03\x02\x58\x20", b"\x58\x2b", b"\x52", b"\x48", b"", b"")
# Public CCS credentials from tools/interop/edhoc.py. Index = authenticated
# peer's role. SHA-256 over CCS in Go and domain-separated BLAKE3 in Coaptic.
CCS = ("50a847ae5230378372138a9fbaa3c9251ce0e9c9eaa403b15cf91c2b3d74a36d",
       "7bd479256d5d41ec2b73ee83fa3623fa4b78685c126fe3fb7ddfe891942af84f")
PRINCIPAL = ("004bea190bddde64ca7d6e82414260f5ef86e24a3778a57530e4f46c60acfbac",
             "eeb3ea3256ac60c661e532dd3764134bb2a02e08812e93e3f6b3a61b1361a7b3")
SOURCE = {
    "main.go": "e76262ec233b7ee124e55e4de0367cc08d2bdf0ec967b490fa7c0ecce4e32bf3",
    "udp.go": "eb977b2283269b59fc63d939224cbfa04acb5d310fe6326efa695f3e781167df",
    "go.mod": "f1bbba8fc0e8628ccb3ef15f59286fbcc11f10c02f3cee4dbebe8ca0e7e85f44",
    "go.sum": "4b2c0c017ee42472eda2186c8b8d3354af31e047979578edef51cbd68f8b070a",
}
VERSION = dict(edhoc="v1.0.2", oscore="v1.0.2")
BUILD = dict(
    core="e07fcaddd5ba6526990d974eeef7570d9b73759a",
    rustc="1.99.0 b940084d7", target="x86_64-pc-windows-msvc",
    features=["default", "edhoc", "oscore", "std"],
    rust_build="2eeeb332ed45f8ac8ae1069b25359b9a5fcd44a7c670101c7e708d3728233769",
    rust_source_blobs=dict(edhoc_peer="106f97f93fa823ceb8372a66562ddaf6572cafdc",
                           edhoc_udp_peer="d9e0c73990557a5a4236f1d946b6f18b8d9a33da"),
    edhoc_peer="44eff1e8d3c3daf8d3ba4773a68da26099d98364c840810799ec41b54f10b481",
    edhoc_udp_peer="db7c309092a6574b5f6a5ff5171c5e0ef2a462a4513ab62f2e8b52c58a781bb7",
    go="go1.26.9 windows/amd64", modules=VERSION, go_source=SOURCE,
    flags="go build -mod=readonly -trimpath -buildvcs=false -ldflags=-s -o aq-edhoc.exe .",
    cgo_enabled=0, go_build="55bb242e45163b774684afc09729d06a2388d48fc8615f67cc24bc7b96f9de48",
    aq_edhoc="e4d21b1fea81df0858b4b24a2d62a4b666dbd2056903128ee530253c8f929fb9",
)
PROFILE = dict(schema="provider-handshake/1", method=3, cipher_suite=2, message4=True,
               budget_ns=BUDGET, python="3.14.4", windows_build=26300,
               scope="Sequential only, supervised IPv4 loopback and stdio, synthetic CCS",
               negative_receiver=GO, mutation="Live observer XORs final octet with 1 before delivery",
               replay_scope="Pinned metadata consistency only. No re-decryption, raw replay or proof of XOR.",
               references=["RFC 9528 sections 3.2, 3.3.3, 3.6, 4.2.1, 5.2-5.5, A.1, A.2.1",
                           "RFC 8613 sections 8.1-8.4", "RFC 9668 sections 2, 4.1"],
               build=BUILD)


def digest(data):
    return sha256(data).hexdigest()


def source_hash(path):
    return digest(path.read_bytes().replace(b"\r\n", b"\n"))


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def exact(a, b):
    # No bool/int equivalence or silent float coercion in native or replay rows.
    return json.dumps(a, sort_keys=True, allow_nan=False) == json.dumps(b, sort_keys=True, allow_nan=False)


def decode(data):
    def unique(items):
        result = dict(items)
        require(len(result) == len(items), "duplicate JSON key")
        return result
    return json.loads(data, object_pairs_hook=unique)


def hexdigest(value):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value) and value != "0" * 64


def canonical(value, length):
    require(isinstance(value, str) and len(value) == 2 * length, "wrong hex length")
    raw = bytes.fromhex(value)
    require(raw.hex() == value, "noncanonical hex")
    return raw


def pin(go, rust, root, diagnostic):
    require(sys.version_info[:3] == (3, 14, 4) and sys.getwindowsversion().build == 26300, "host")
    repo = root / "cross-library"
    peer = repo / "peers/aq-edhoc"
    if not diagnostic:
        require(HERE == (repo / "benchmark").resolve(), "external driver")
    paths = [repo / "benchmark/provider_handshake.py", *(peer / k for k in SOURCE)]
    def git(*args):
        return subprocess.check_output(["git", "-C", str(root), *args],
                                       stderr=subprocess.DEVNULL, timeout=5)
    head = git("rev-parse", "HEAD").strip().decode("ascii")
    if not diagnostic:
        require(not git("status", "--porcelain", "--untracked-files=all"), "dirty checkout")
        for path in paths:
            tracked = git("show", "HEAD:" + path.relative_to(root).as_posix())
            require(path.read_bytes().replace(b"\r\n", b"\n") == tracked, "source mismatch")
    for name, expected in SOURCE.items():
        require(digest((go / name).read_bytes()) == expected, "Go build input")
        if not diagnostic:
            require(source_hash(peer / name) == expected, "Go source pin")
    # The rebuild receipt pins dependencies, compiler, inputs, flags and output.
    for path, name in ((go / "rebuild.json", "go_build"), (rust / "build.log", "rust_build"),
                       (go / "aq-edhoc.exe", "aq_edhoc"), (rust / "edhoc_peer.exe", "edhoc_peer"),
                       (rust / "edhoc_udp_peer.exe", "edhoc_udp_peer")):
        require(digest(path.read_bytes()) == BUILD[name], "build receipt")
    result = subprocess.run([str(go / "aq-edhoc.exe"), "version"], capture_output=True,
                            timeout=3, check=True, creationflags=subprocess.CREATE_NO_WINDOW)
    require(not result.stderr and exact(decode(result.stdout), VERSION), "Go runtime")
    return head


def sides(client):
    return (client, RUST if client == GO else GO)


def session(impl, role):
    info = dict(complete=True, method=3, suite=2, message4=True,
                sender_id=f"{1-role:02x}", recipient_id=f"{role:02x}")
    if impl == GO:
        info["peer_ccs_sha256"] = CCS[1-role]
    else:
        info["principal"] = PRINCIPAL[1-role]
    return info


def observe_session(raw, impl, role, udp):
    # Consume all native fields. No raw JSON, secret or per-session digest is
    # propagated into the record, even on a native error or a failed assertion.
    exports = []
    if impl == RUST:
        for key, length in (("sender_key", 16), ("recipient_key", 16), ("common_iv", 13)):
            value = canonical(raw.pop(key), length)
            require(any(value), "empty material")
        if not udp:
            require(exact(raw.pop("ead_received"), [0] * 4)
                    and exact(raw.pop("ead_authenticated"), 0), "unexpected EAD")
    if not udp:
        for item, (label, size, length) in zip(raw.pop("exports"), EXPORT, strict=True):
            if impl == GO:
                value = item.pop("sha256")
                require(hexdigest(value), "export digest")
            else:
                value = digest(canonical(item.pop("hex"), length))
            require(exact(item, dict(label=label, context=bytes(range(size)).hex(), length=length)),
                    "export inputs")
            exports.append(value)
        require(len(set(exports)) == len(EXPORT), "repeated exporter")
    expected = session(impl, role)
    require(exact(raw, expected), "wrong handshake receipt")
    return expected, exports


def application(impl, role, mid, token):
    result = dict(mid=mid, token=token, content_format=42)
    if role == 0:
        result.update(response=True, code=68, mtype=2, payload=RESPONSE.hex())
    else:
        result.update(handled=True, code=3, mtype=0, count=1, path="provisioned", payload=REQUEST.hex())
        if impl == RUST:
            result.update(principal=PRINCIPAL[0],
                          options=[dict(number=11, hex=b"provisioned".hex()), dict(number=12, hex="2a")])
    return result


def wire(n, mid, token, ports):
    return dict(mid=mid, token=token, code=2 if n % 2 else 68, mtype=0 if n % 2 else 2,
                options_and_prefix=OPTIONS[n-1].hex(), size=12 + len(OPTIONS[n-1]) + LENGTHS[n-1],
                inbound=[ports[1-n%2], ports[2]], outbound=[ports[2], ports[n%2]])


def inspect(raw, n, ports):
    require(1 <= n <= (6 if ports else 4), "message number")
    outer = None
    body = raw
    if ports:
        outer = wire(n, int.from_bytes(raw[2:4], "big"), raw[4:12].hex(), ports)
        require(raw[:2] == (b"\x48\x02" if n % 2 else b"\x68\x44")
                and len(raw) == outer["size"] and raw[12:].startswith(OPTIONS[n-1]), "CoAP envelope")
        body = raw[12+len(OPTIONS[n-1]):]
    require(len(body) == LENGTHS[n-1] and body.startswith(PREFIX[n-1])
            and (n != 1 or body[-1] == 0), "message profile")
    return outer


def relay(raw, n, ports, fault, previous):
    outer = inspect(raw, n, ports)
    if outer is not None:
        if n % 2:
            require(all(outer["mid"] != event["wire"]["mid"] for event in previous), "reused MID")
        else:
            prior = previous[-1]["wire"]
            require(all(outer[k] == prior[k] for k in ("mid", "token")), "unmatched ACK")
    modified = n == fault
    delivered = raw[:-1] + bytes([raw[-1] ^ 1]) if modified else raw
    event = dict(number=n, size=len(raw), wire=outer, input_sha256=digest(raw),
                 output_sha256=digest(delivered), xor_last=int(modified))
    return delivered, event


def expected(transport, client, fault, events):
    """Independent public work and termination requirements for a complete run."""
    peers = sides(client)
    udp = transport == "udp"
    sessions, apps = {}, {}
    for role, impl in enumerate(peers):
        if udp or not fault or (fault == 4 and impl == RUST):
            sessions[impl] = session(impl, role)
        if udp and (not fault or (fault == 6 and impl == RUST)):
            link = events[4]["wire"]
            apps[impl] = application(impl, role, link["mid"], link["token"])
    exits = {GO: dict(code=0, error=""), RUST: dict(code=0, error="")}
    if fault:
        reason = "application decrypt" if udp else f"message_{fault} authentication"
        exits[GO] = dict(code=1, error="ERROR " + reason)
        if fault in (2, 3):
            exits[RUST] = dict(code=1, error="peer closed input")
    stats = None
    if udp:
        stats = dict(stats=True, complete=True, handled_count=int(client == GO),
                     response_count=int(client == RUST and not fault))
    checks = [] if udp or fault else [dict(label=l, context_bytes=c, length=n, equal=True)
                                     for l, c, n in EXPORT]
    return dict(sessions=sessions, applications=apps, exits=exits, stats=stats, exporters=checks)


def number(x, low, high):
    return type(x) is int and low <= x <= high


def check_failure(issue, case, events, work):
    transport, client, fault = case
    require(type(work) is dict, "no failure evidence")
    if issue == "application-mismatch":
        impl = work["receiver"]
        apps = expected(*case, events)["applications"]
        require(transport == "udp" and impl in apps, "no corresponding receipt")
        fields = work["fields"]
        require(type(fields) is list and fields and sorted(set(fields)) == fields
                and set(fields) <= set(apps[impl]) | {"unexpected-field"}, "invalid mismatch fields")
        want = dict(receiver=impl, stage="application", fields=fields)
    else:
        require(fault and sides(client)[fault%2] == GO, "wrong negative receiver")
        if fault in (2, 3):
            fingerprint = work["sha256"]
            require(hexdigest(fingerprint), "missing next-message digest")
            want = dict(receiver=GO, stage="message_" + str(fault+1),
                        size=LENGTHS[fault], sha256=fingerprint)
        elif fault == 4:
            want = dict(receiver=GO, stage="session", receipt=session(GO, 0))
        else:
            link = events[4]["wire"]
            want = dict(receiver=GO, stage="application",
                        receipt=application(GO, fault%2, link["mid"], link["token"]))
    require(exact(work, want), "invalid failure evidence")


def check_row(row, case, used):
    transport, client, fault = case
    udp = transport == "udp"
    keys = {"transport", "initiator", "responder", "fault", "ports", "events",
            "elapsed_ns", "issue", "work", "status"}
    require(isinstance(row, dict) and set(row) == keys, "row fields")
    require(exact([row["transport"], row["initiator"], row["fault"]], case)
            and row["responder"] == sides(client)[1], "case mismatch")
    ports, events, end = row["ports"], row["events"], row["elapsed_ns"]
    count = fault or (6 if udp else 4)
    require(type(events) is list and len(events) <= count and type(ports) is list, "event count")
    require(number(end, 1, 60 * BUDGET), "elapsed")
    if udp and (ports or events):
        require(len(ports) == 3 and all(number(p, 1, 65535) for p in ports)
                and len(set(ports)) == 3, "ports")
    else:
        require(not ports, "unexpected ports")
    last = 0
    seen = set()
    for n, event in enumerate(events, 1):
        wire_data = None
        if udp:
            w = event["wire"]
            require(number(w["mid"], 0, 65535), "MID")
            canonical(w["token"], 8)
            wire_data = wire(n, w["mid"], w["token"], ports)
            if n % 2:
                require(w["mid"] not in seen, "MID reuse")
                seen.add(w["mid"])
            else:
                require(all(w[k] == events[n-2]["wire"][k] for k in ("mid", "token")), "ACK")
        a, b = event["input_sha256"], event["output_sha256"]
        require(hexdigest(a) and hexdigest(b) and (a != b) == (n == fault)
                and a not in used and b not in used, "frame identity")
        used.update((a, b))
        t, u = event["seen_ns"], event["sent_ns"]
        require(number(t, last + 1, end - 1) and number(u, t + 1, end - 1), "relay chronology")
        last = u
        require(exact(event, dict(number=n, size=wire_data["size"] if udp else LENGTHS[n-1],
                                 wire=wire_data, input_sha256=a, output_sha256=b,
                                 xor_last=int(n == fault), seen_ns=t, sent_ns=u)), "event projection")
    if row["issue"] is not None:
        issue = row["issue"]
        require(issue in {"startup", "wire", "timeout", "native", "shutdown", "extra",
                          "accepted-corruption", "application-mismatch"}, "unrecognized failure")
        if issue in {"accepted-corruption", "application-mismatch"}:
            require(len(events) == count and end <= BUDGET, "unsupported failure attribution")
            check_failure(issue, case, events, row["work"])
            return "FAIL"
        require(row["work"] is None, "partial work")
        if issue == "startup":
            require(not events and not ports, "late startup error")
            return "BLOCKED"
        return "PARTIAL"
    require(len(events) == count and end <= BUDGET and bool(ports) == udp, "unfinished")
    want = expected(*case, events)
    if not fault and not udp:
        for item, exp in zip(row["work"]["exporters"], want["exporters"], strict=True):
            require(type(item["equal"]) is bool, "equality outcome")
            exp["equal"] = item["equal"]
    require(exact(row["work"], want), "unexpected work")
    return "PASS" if all(v["equal"] for v in want["exporters"]) else "FAIL"


def metadata(suite, diagnostic):
    require(type(diagnostic) is bool and re.fullmatch("[0-9a-f]{40}", suite), "source revision")
    return dict(**PROFILE, suite=suite, diagnostic=diagnostic, driver=source_hash(Path(__file__)))


def verify(record, suite, *, diagnostic=False):
    require(type(record) is dict and "cases" in record, "record type")
    require(exact({k: v for k, v in record.items() if k != "cases"}, metadata(suite, diagnostic)),
            "profile or source")
    if not diagnostic:
        peer = HERE.parent / "peers/aq-edhoc"
        require(source_hash(peer / "rebuild.json") == BUILD["go_build"], "rebuild receipt")
        for name, expected_hash in SOURCE.items():
            require(source_hash(peer / name) == expected_hash, "adapter changed")
    rows = record["cases"]
    require(type(rows) is list and len(rows) == len(CASES), "missing trial")
    used = set()
    for row, case in zip(rows, CASES, strict=True):
        require(row["status"] == check_row(row, case, used), "incorrect verdict")
    return [row["status"] for row in rows]


async def receive(proc):
    line = await proc.stdout.readline()
    require(line.endswith(b"\n") and len(line) <= 8192, "incomplete native output")
    item = decode(line)
    require(isinstance(item, dict), "native output shape")
    return item


async def send(proc, data):
    proc.stdin.write(data + b"\n")
    await proc.stdin.drain()


async def forward(sock, proc, row, n, start):
    ports, peers = row["ports"], sides(row["initiator"])
    src, dst = 1-n%2, n%2
    if ports:
        raw, address = await asyncio.get_running_loop().sock_recvfrom(sock, 1281)
        require(address == (HOST, ports[src]) and sock.getsockname() == (HOST, ports[2]), "foreign endpoint")
    else:
        item = await receive(proc[peers[src]])
        raw = canonical(item["hex"], LENGTHS[n-1])
        require(exact(item, dict(message=n, hex=raw.hex())), "invalid message line")
    seen = perf_counter_ns() - start
    delivered, event = relay(raw, n, ports, row["fault"], row["events"])
    if ports:
        target = (HOST, ports[dst])
        require(sock.sendto(delivered, target) == len(delivered), "short write")
        require(event["wire"]["inbound"] == [address[1], sock.getsockname()[1]]
                and event["wire"]["outbound"] == [sock.getsockname()[1], target[1]], "relay endpoints")
    else:
        await send(proc[peers[dst]], delivered.hex().encode())
    event.update(seen_ns=seen, sent_ns=perf_counter_ns() - start)
    row["events"].append(event)


class RejectedEvidence(Exception):
    """Only fixed, explicitly allowed reasons can reach disk."""


async def receipts(proc, case, events):
    transport, client, fault = case
    want = expected(*case, events)
    udp = transport == "udp"
    actual = dict(sessions={}, applications={}, exits={}, stats=None, exporters=[])
    hashes = {}
    for role, impl in enumerate(sides(client)):
        if impl in want["sessions"]:
            observed, hashes[impl] = observe_session(await receive(proc[impl]), impl, role, udp)
            actual["sessions"][impl] = observed
    if not udp and not fault:
        for check, a, b in zip(want["exporters"], hashes[GO], hashes[RUST], strict=True):
            actual["exporters"].append(dict(check, equal=hmac.compare_digest(a, b)))
    if fault:
        # Missing traffic or stderr, a timeout, and native errors other than the
        # exact authentication verdict do not constitute defensive passes.
        line = await proc[GO].stdout.readline()
        if line:
            response = decode(line)
            if udp:
                w = events[4]["wire"]
                app = application(GO, sides(client).index(GO), w["mid"], w["token"])
                require(exact(response, app), "unexpected negative receipt")
                failure = dict(receiver=GO, stage="application", receipt=app)
            elif fault in (2, 3):
                data = canonical(response["hex"], LENGTHS[fault])
                inspect(data, fault+1, [])
                require(exact(response, dict(message=fault+1, hex=data.hex())), "unexpected message")
                failure = dict(receiver=GO, stage="message_" + str(fault+1),
                               size=len(data), sha256=digest(data))
            else:
                public, _ = observe_session(response, GO, 0, False)
                failure = dict(receiver=GO, stage="session", receipt=public)
            raise RejectedEvidence("accepted-corruption", failure)
        if fault in (2, 3):
            proc[RUST].stdin.close()
    for impl, expected_app in want["applications"].items():
        observed = await receive(proc[impl])
        if not exact(observed, expected_app):
            if observed.get("handled") is True or observed.get("response") is True:
                fields = [k for k, v in expected_app.items() if not exact(observed.get(k), v)]
                if set(observed) - set(expected_app):
                    fields.append("unexpected-field")
                raise RejectedEvidence("application-mismatch",
                                       dict(receiver=impl, stage="application", fields=sorted(fields)))
            raise ValueError("missing work")
        actual["applications"][impl] = expected_app
    if udp:
        await send(proc[RUST], b"stop")
        require(exact(await receive(proc[RUST]), want["stats"]), "native counters")
        actual["stats"] = want["stats"]
    for impl, p in proc.items():
        code = await p.wait()
        out, err = await p.stdout.read(), await p.stderr.read()
        ok = want["exits"][impl]
        require(not out and code == ok["code"] and err == (
            (ok["error"] + "\n").encode() if ok["error"] else b""), "native termination")
        actual["exits"][impl] = dict(code=code, error=ok["error"])
    return actual


async def trial(go, rust, case):
    transport, client, fault = case
    udp = transport == "udp"
    procs = {}
    relay_socket = None
    row = dict(transport=transport, initiator=client, responder=sides(client)[1], fault=fault,
               ports=[], events=[], elapsed_ns=0, issue=None, work=None, status=None)
    start = perf_counter_ns()
    phase = "startup"
    try:
        async with asyncio.timeout(BUDGET / 1e9):
            args, endpoints = [], []
            if udp:
                relay_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                relay_socket.bind((HOST, 0))
                relay_socket.setblocking(False)
                relay_port = relay_socket.getsockname()[1]
                args = [HOST + ":0", f"{HOST}:{relay_port}"]
            for impl, role in zip(sides(client), ROLES, strict=True):
                binary = go / "aq-edhoc.exe" if impl == GO else rust / (
                    "edhoc_udp_peer.exe" if udp else "edhoc_peer.exe")
                p = await asyncio.create_subprocess_exec(
                    str(binary), role, *args, limit=8192, stdin=-1, stdout=-1, stderr=-1,
                    creationflags=subprocess.CREATE_NO_WINDOW)
                procs[impl] = p
                if udp:
                    item = await receive(p)
                    port = int(item["local"].rsplit(":", 1)[1])
                    require(0 < port <= 65535 and port not in endpoints + [relay_port]
                            and exact(item, dict(ready=True, local=f"{HOST}:{port}")), "endpoint")
                    endpoints.append(port)
                elif role == "responder":
                    require(exact(await receive(p), dict(ready=True)), "ready")
            if udp:
                row["ports"] = endpoints + [relay_port]
            phase = "wire"
            for n in range(1, (fault or (6 if udp else 4)) + 1):
                await forward(relay_socket, procs, row, n, start)
            phase = "native"
            work = await receipts(procs, case, row["events"])
            phase = "extra"
            if udp:
                require(not select.select([relay_socket], [], [], 0)[0], "extra traffic")
            row["work"] = work
    except TimeoutError:
        row["issue"] = "timeout"
    except RejectedEvidence as error:
        row["issue"], row["work"] = error.args
    except Exception:
        # Never retain peer JSON, stderr or exception text.
        row["issue"] = phase
    finally:
        if relay_socket is not None:
            relay_socket.close()
        for p in procs.values():
            if p.returncode is None:
                try:
                    p.kill()
                except ProcessLookupError:
                    pass
            await asyncio.wait_for(p.wait(), 2)
            if not p.stdin.is_closing():
                p.stdin.close()
    row["elapsed_ns"] = perf_counter_ns() - start
    if row["elapsed_ns"] > BUDGET:
        row.update(issue="timeout", work=None)
    row["status"] = check_row(row, case, set())
    return row


async def acquire(go, rust, root, diagnostic):
    suite = pin(go, rust, root, diagnostic)
    header = metadata(suite, diagnostic)
    rows = [await trial(go, rust, case) for case in CASES]
    require(pin(go, rust, root, diagnostic) == suite, "changed source")
    record = dict(**header, cases=rows)
    verify(record, suite, diagnostic=diagnostic)
    return record


def replay(data, suite, sha, *, diagnostic=False):
    data = data.replace(b"\r\n", b"\n")
    require(digest(data) == sha, "receipt digest")
    return verify(decode(data), suite, diagnostic=diagnostic)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=Path)
    parser.add_argument("--capture", type=Path, nargs=2, metavar=("GO_STAGE", "RUST_STAGE"))
    parser.add_argument("--suite-root", type=Path)
    parser.add_argument("--suite")
    parser.add_argument("--sha256")
    parser.add_argument("--diagnostic", action="store_true")
    args = parser.parse_args()
    if args.capture:
        require(not args.file.exists() and args.suite is None and args.sha256 is None, "capture mode")
        root = (args.suite_root or HERE.parents[1]).resolve()
        record = asyncio.run(acquire(*(p.resolve() for p in args.capture), root, args.diagnostic))
        data = (json.dumps(record, sort_keys=True, indent=2) + "\n").encode()
        suite, sha = record["suite"], digest(data)
        statuses = replay(data, suite, sha, diagnostic=args.diagnostic)
        with args.file.open("xb") as stream:
            stream.write(data)
    else:
        require(args.suite and args.sha256 and args.suite_root is None, "missing replay pins")
        suite, sha = args.suite, args.sha256
        statuses = replay(args.file.read_bytes(), suite, sha, diagnostic=args.diagnostic)
    print(json.dumps(dict(suite=suite, sha256=sha, diagnostic=args.diagnostic, statuses=statuses)))
    return int(any(status != "PASS" for status in statuses))


if __name__ == "__main__":
    try:
        result = main()
    except Exception as error:
        # Even malformed native output may contain cryptographic material.
        print("Provider evidence rejected (" + type(error).__name__ + ")", file=sys.stderr)
        result = 2
    raise SystemExit(result)
