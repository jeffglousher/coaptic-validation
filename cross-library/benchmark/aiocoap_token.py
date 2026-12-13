"""Exercise stock aiocoap token selection and separately its lower layers.

From cross-library/benchmark use python -B aiocoap_token.py NEW.json
--capture [--diagnostic]. Replay with FILE --suite COMMIT --sha256 DIGEST.
No explicit extended-token support is inferred from echoing a short token.
"""
import argparse
import asyncio
from datetime import datetime, timezone
from hashlib import sha256
from importlib import metadata
import json
from pathlib import Path
import platform
import re
import secrets
import subprocess
import sys
from time import perf_counter_ns as clock

STOCK = "aiocoap"
ADAPTED = "aiocoap-fixed-selector"
VERSION = "0.4.16"
PACKAGE = "bf920ac18e26fc0a4353feb695839db0fea2574f6434fc497916668fccc205bc"
# The supervisor validates the entire normalized distribution both before and
# after the campaign. Pin the loaded modules again inside each isolated worker.
MODULES = {
    "protocol": "9f638cee767465f2fd6316a2b0578f7b2fdbe3dd309c8d198f6e62c1f010580c",
    "message": "5326287eef0b16f1f6e08ef89a42172f41c3894c4982e638d6790523daa28843",
    "messagemanager": "5edbd8fa9ccd7fed6b96354d8728c4fbe5e5915734efad23cfc2861b98c7ad84",
    "tokenmanager": "dacde154331bdfdd1423eb97456a0a3d9826516be8e288f87acd789961f7bd54",
    "transports.simple6": "e5aef1a96900bfdec4a97ad84f0f18b86b2034c8e668b1e7f4fe0156a8cdf201",
}
HOST = "127.0.0.1"
LENGTHS = [8, 9, 12, 13, 32, 8]
PLAN = [(client, n) for client in (STOCK, ADAPTED) for n in LENGTHS]
POLICY = dict(
    case="P-EXT-TOKEN", role="client", version=VERSION, obligation="Conditional extension",
    rfc=["8974#section-2.1", "8974#section-2.2.2", "7252#section-5.3.1", "7252#section-5.3.2"],
    requirement="Where supported, originate the chosen extended token and complete an exact echoed GET.",
    procedure="Fresh isolated -I -B simple6 client for each length. Unprotected IPv4 loopback CON GET /test. "
              "Initialize public Message.copy(token=...) with 01 through length, then use Context.request. "
              "Record initial and final native token, read-only counter, MID, source port and actual reply. "
              "A preconfigured 32-byte-capable origin returns 2.05 only for in-profile requests, "
              "including identical retries. RFC 8974 section 2.2.2 is context only. "
              "Time the ACK immediately before send. Require app delivery after send starts and within "
              "two seconds of submission. Later observed retries leave the sample inconclusive.",
    native="Stock Context.create_client_context. Message.token is library managed, not a configuration "
           "promise. tokenmanager.py:63-67,231 unconditionally assigns a 64-bit counter token. "
           "Confirm overwrite, exact generated token on wire and app completion independently.",
    adapted="Separate diagnostic only. Compose Context as protocol.py:143-154,189-203 with a TokenManager "
            "subclass overriding only next_token. Keep native request tracking, message manager, "
            "Message.encode/decode, simple6, response correlation and delivery.",
    expected="Exact request and matched application challenge. A replaced token plus the pinned native "
             "selector ceiling establishes absent extended origination on this stock request path. "
             "An out-of-profile adapted request fails that diagnostic on its bytes, never on silence.",
    oracle="token_clients.decode/reflect/challenge and aiocoap_token.outcome. SHA-256 prefix over a fresh "
           "128-bit nonce, client label, desired length, origin and peer ports, full request.",
    limits="Only stock rows above 8 can address the scheduled cell. Stock controls verify ordinary GETs, "
           "not actual 8-byte selection. Adapted results cannot grade stock support. No UDP discovery, "
           "server, same-session recovery, performance or other transport conclusion.",
    clients=[STOCK, ADAPTED], lengths=LENGTHS, worker_modules=MODULES, flags="-I -B", deadline_ms=3000, watchdog_ms=5000,
    request_wait_ms=2000, max_packets=8)


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def exact(a, b):
    return json.dumps(a, sort_keys=True, allow_nan=False) == json.dumps(b, sort_keys=True, allow_nan=False)


def digest(data):
    return sha256(data).hexdigest()


def source(path):
    return digest(path.read_bytes().replace(b"\r\n", b"\n"))


def isolated():
    import aiocoap
    package = metadata.distribution(STOCK)
    root = Path(package.locate_file(STOCK))
    require(sys.flags.isolated and sys.dont_write_bytecode
            and Path(aiocoap.__file__).samefile(root / "__init__.py")
            and package.version == VERSION, "wrong isolated package")
    loaded = {}
    for name, expected in MODULES.items():
        path = Path(sys.modules["aiocoap." + name].__file__)
        require(path.samefile(root / (name.replace(".", "/") + ".py")), "wrong import path")
        loaded[name] = source(path)
        require(loaded[name] == expected, "different worker source")
    return dict(version=VERSION, worker_modules=loaded, python=platform.python_version(),
                executable=digest(Path(sys.executable).read_bytes()), flags=POLICY["flags"],
                platform=platform.platform(), target=platform.machine())


async def worker(client, port, n, start):
    from aiocoap import Context, Message, Reliable
    from aiocoap.messagemanager import MessageManager
    from aiocoap.numbers.codes import Code
    from aiocoap.tokenmanager import TokenManager
    from aiocoap.transports.simple6 import MessageInterfaceSimple6

    identity = isolated()
    require((client, n) in PLAN and 0 < port < 65536, "worker parameters")
    token = bytes(range(1, n+1))
    if client == STOCK:
        context = await Context.create_client_context(transports=["simple6"])
        manager, = context.request_interfaces
        require(type(manager) is TokenManager, "non-stock selector")
    else:
        class FixedSelector(TokenManager):
            def next_token(self):
                return token

        # The library does not publish a token policy switch. This separate
        # composition is solely a measurement of the layers below selection.
        context = Context(loop=asyncio.get_running_loop())
        manager = FixedSelector(context)
        messages = MessageManager(manager)
        messages.message_interface = await MessageInterfaceSimple6.create_client_transport_endpoint(
            messages, log=context.log, loop=context.loop)
        manager.token_interface = messages
        context.request_interfaces.append(manager)
    try:
        require(type(manager.token_interface) is MessageManager
                and type(manager.token_interface.message_interface) is MessageInterfaceSimple6
                and type(manager).request is TokenManager.request
                and type(manager).process_response is TokenManager.process_response, "changed transport")
        msg = Message(code=Code.GET, uri=f"coap://{HOST}:{port}/test",
                      transport_tuning=Reliable()).copy(token=token)
        initial, before = msg.token.hex(), manager._token
        submitted = clock() - start
        try:
            reply = await asyncio.wait_for(context.request(msg).response, POLICY["request_wait_ms"] / 1000)
            observed = clock() - start
            receipt = dict(code=int(reply.code), mtype=int(reply.mtype), token=reply.token.hex(),
                           mid=reply.mid, payload=reply.payload.hex(), same_request=reply.request is msg,
                           same_endpoint=reply.remote is msg.remote)
        except TimeoutError:
            observed = clock() - start
            receipt = "timeout"
        host, peer = msg.remote.hostinfo_local.rsplit(":", 1)
        require(host == HOST, "not loopback")
        native = dict(client=client, identity=identity, initial=initial, before=before, after=manager._token,
                      selected=msg.token.hex(), mid=msg.mid, peer=int(peer), submitted=submitted,
                      observed=observed, receipt=receipt)
    finally:
        await context.shutdown()
    print(json.dumps(native, sort_keys=True))


if __name__ == "__main__" and sys.argv[1:2] == ["--worker"]:
    _, _, client, port, length, start = sys.argv
    asyncio.run(worker(client, int(port), int(length), int(start)))
    raise SystemExit(0)


# Only the supervisor imports the existing independent reference. Worker
# isolation excludes the checkout, user site and inherited PYTHONPATH.
import token_clients as origin


def inputs():
    files = [Path(__file__).resolve(), *(origin.b.HERE / (name + ".py") for name in
              ("token_clients", "benchmark", "wire", "replay", "observe_peer"))]
    sources = {f.name: source(f) for f in files}
    require(len(sources) == len(files), "conflicting files")
    return sources


def identity(diagnostic):
    require(diagnostic or origin.b.git(origin.ROOT, "status", "--porcelain") == "", "dirty checkout")
    if not diagnostic:
        file = Path(__file__).resolve()
        require(file.parent == origin.b.HERE, "external supervisor")
        name = file.relative_to(origin.ROOT).as_posix()
        require(origin.b.git(origin.ROOT, "ls-files", "--error-unmatch", "--", name) == name,
                "untracked supervisor")
    info = origin.o.identity()
    require(info["suite"] and info["version"] == VERSION and info["package_sha256"] == PACKAGE,
            "wrong client")
    origin.check_python()
    return dict(suite=info["suite"], diagnostic=diagnostic, policy=POLICY, sources=inputs(),
                program=dict(version=VERSION, package=PACKAGE, python=platform.python_version(),
                             executable=info["executable_sha256"], flags=POLICY["flags"],
                             platform=info["os"], target=info["target"]))


def parse(data):
    def unique(items):
        out = dict(items)
        require(len(items) == len(out), "duplicate key")
        return out
    return json.loads(data, object_pairs_hook=unique)


def number(value, low, high):
    return type(value) is int and low <= value <= high


def verdict(client, n, status, reason, actual=None):
    return dict(status=status, reason=reason, actual_length=actual,
                scheduled=client == STOCK and n > 8)


def outcome(row, program):
    fields = {"client", "length", "port", "nonce", "events", "killed", "ns",
              "exit", "native", "stderr_sha256", "stdout_sha256"}
    require(set(row) in (fields, fields | {"result"}), "wrong row shape")
    client, n = row["client"], row["length"]
    require(type(n) is int and (client, n) in PLAN, "unknown case")
    require(re.fullmatch("[0-9a-f]{32}", row["nonce"]) and number(row["port"], 1, 65535)
            and type(row["exit"]) is int and type(row["killed"]) is bool
            and number(row["ns"], 1, 60_000_000_000), "invalid process")
    require(not row["killed"] or row["ns"] >= POLICY["watchdog_ms"] * 1_000_000, "early termination")
    for stream in ("stdout_sha256", "stderr_sha256"):
        require(re.fullmatch("[0-9a-f]{64}", row[stream]), "bad process digest")
    events = row["events"]
    require(isinstance(events, list) and len(events) <= POLICY["max_packets"], "wrong trace size")
    last = 0
    for event in events:
        require(set(event) == {"peer", "start", "send", "end", "tx", "rx"}
                and number(event["peer"], 1, 65535) and event["peer"] != row["port"]
                and event["peer"] == events[0]["peer"], "endpoint")
        require(number(event["start"], last+1, row["ns"]-2)
                and number(event["end"], event["start"]+1, row["ns"]-1), "chronology")
        last = event["end"]
        require(isinstance(event["tx"], str) and 8 <= len(event["tx"]) <= 4096, "packet bounds")
        packet = bytes.fromhex(event["tx"])
        require(packet.hex() == event["tx"] == events[0]["tx"], "altered retry or invalid encoding")
        body = origin.challenge(row, packet, event["peer"])
        ack = origin.reflect(packet, body)
        require(event["rx"] == (ack.hex() if ack else None), "wrong reference ACK")
        require(number(event["send"], event["start"]+1, event["end"]-1) if ack
                else event["send"] is None, "invalid ACK timing")
    native = row["native"]
    clean = row["exit"] == 0 and not row["killed"] and row["stderr_sha256"] == digest(b"")
    if native is None:
        require(not clean or row["stdout_sha256"] == digest(b""), "missing native output")
        return verdict(client, n, "PARTIAL" if events else "BLOCKED", "No complete worker receipt")
    require(row["stdout_sha256"] == digest((json.dumps(native, sort_keys=True) + "\n").encode()),
            "substituted worker output")
    worker_info = {k: v for k, v in program.items() if k != "package"}
    worker_info["worker_modules"] = MODULES
    require(set(native) == {"identity", "client", "initial", "before", "after", "selected", "mid",
                            "peer", "submitted", "observed", "receipt"}
            and exact(native["identity"], worker_info) and native["client"] == client, "worker identity")
    token = bytes(range(1, n+1))
    seed = native["before"]
    require(native["initial"] == token.hex() and number(seed, 0, 65535), "wrong initial state")
    after = seed + int(client == STOCK)
    selected = after.to_bytes(8, "big").lstrip(b"\0") if client == STOCK else token
    require(exact(native["after"], after) and native["selected"] == selected.hex(),
            "native selector inconsistent with pinned code")
    require(number(native["mid"], 0, 65535) and number(native["peer"], 1, 65535)
            and number(native["submitted"], 1, row["ns"]-2)
            and number(native["observed"], native["submitted"]+1, row["ns"]-1), "native observations")
    if not events:
        require(native["receipt"] == "timeout" and native["observed"] - native["submitted"]
                >= POLICY["request_wait_ms"] * 1_000_000, "receipt without traffic")
        return verdict(client, n, "BLOCKED", "No packet observed")
    require(native["peer"] == events[0]["peer"]
            and native["submitted"] < events[0]["start"] < native["observed"], "native wire mismatch")
    # Verify the exact unmodified serializer independently of the RFC oracle.
    # In particular, the library currently uses len(token) & 0x0f.
    expected_wire = (bytes([0x40 | (len(selected) & 15), 1]) + native["mid"].to_bytes(2, "big")
                     + selected + b"\xb4test")
    require(packet == expected_wire, "wire differs from native message")
    receipt = native["receipt"]
    timed_out = receipt == "timeout"
    if timed_out:
        require(native["observed"] - native["submitted"] >= POLICY["request_wait_ms"] * 1_000_000,
                "early cancellation")
    else:
        require(type(receipt) is dict and set(receipt) == {"code", "mtype", "token", "mid", "payload",
                                                          "same_request", "same_endpoint"}
                and number(receipt["code"], 0, 255) and number(receipt["mid"], 0, 65535)
                and number(receipt["mtype"], 0, 3) and type(receipt["same_request"]) is bool
                and type(receipt["same_endpoint"]) is bool and re.fullmatch("(?:[0-9a-f]{2}){0,32}", receipt["token"])
                and re.fullmatch("(?:[0-9a-f]{2}){0,64}", receipt["payload"]), "invalid response data")
    if not timed_out:
        require(events[0]["send"] is not None and events[0]["send"] < native["observed"],
                "receipt before ACK")
        if native["observed"] - native["submitted"] > POLICY["request_wait_ms"] * 1_000_000:
            return verdict(client, n, "PARTIAL", "Delivery after request deadline")
    if events[-1]["start"] >= native["observed"]:
        return verdict(client, n, "PARTIAL", "Traffic observed after native completion")
    actual = origin.decode(packet)
    timely = row["ns"] <= POLICY["deadline_ms"] * 1_000_000
    if actual is None:
        require(client == ADAPTED and n in (13, 32) and timed_out, "unsupported failure attribution")
        detail = ("Adapted sender omitted the TKL extension at 13 bytes"
                  if n == 13 else "Adapted sender wrapped 32 bytes to TKL 0")
        if not clean or not timely:
            return verdict(client, n, "PARTIAL", detail + ". Worker or timing budget inconclusive")
        return verdict(client, n, "FAIL", detail)
    require(actual == selected, "wrong parsed token")
    if not clean or not timely:
        return verdict(client, n, "PARTIAL", "Worker or timing budget inconclusive", len(actual))
    expected = dict(code=69, mtype=2, mid=native["mid"], token=actual.hex(), payload=body.hex(),
                    same_request=True, same_endpoint=True)
    if not exact(receipt, expected):
        return verdict(client, n, "PARTIAL" if timed_out else "FAIL", "No exact challenge delivery", len(actual))
    if client == STOCK:
        if n == 8:
            return verdict(client, n, "PASS", "Ordinary managed GET only", len(actual))
        return verdict(client, n, "NOT IMPLEMENTED", "Stock assignment limited to 64 bits. "
                       "Initialized token replaced. Ordinary managed GET completed.", len(actual))
    return verdict(client, n, "PASS", "Adapted selector only, full native echo and delivery", len(actual))


def probe(client, n, program):
    with origin.b.datagram_socket() as sock:
        port = sock.getsockname()[1]
        row = dict(client=client, length=n, port=port, nonce=secrets.token_hex(16),
                   events=[], killed=False)
        start = clock()
        deadline = start + POLICY["watchdog_ms"] * 1_000_000
        command = [sys.executable, "-I", "-B", str(Path(__file__).resolve()), "--worker",
                   client, str(port), str(n), str(start)]
        with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE) as proc:
            try:
                while True:
                    if clock() >= deadline:
                        row["killed"] = True
                        origin.b.stop(proc)
                        break
                    exited = proc.poll() is not None
                    sock.settimeout(0.01)
                    try:
                        tx, addr = sock.recvfrom(2049)
                    except TimeoutError:
                        if exited:
                            break
                        continue
                    seen = clock()-start
                    require(addr[0] == HOST and len(tx) <= 2048
                            and len(row["events"]) < POLICY["max_packets"], "unexpected traffic")
                    rx = origin.reflect(tx, origin.challenge(row, tx, addr[1]))
                    sending = clock()-start if rx else None
                    if rx:
                        require(sock.sendto(rx, addr) == len(rx), "short response")
                    row["events"].append(dict(start=seen, send=sending, end=clock()-start, tx=tx.hex(),
                                              rx=rx.hex() if rx else None, peer=addr[1]))
                out, err = proc.communicate(timeout=1)
            finally:
                origin.b.stop(proc)
        out = out.replace(b"\r\n", b"\n")
        row.update(ns=clock()-start, exit=proc.returncode, stderr_sha256=digest(err),
                   stdout_sha256=digest(out), native=parse(out) if out and not proc.returncode else None)
        row["result"] = outcome(row, program)
        return row


def verify(doc, suite, *, diagnostic=False):
    require(set(doc) == {"suite", "diagnostic", "policy", "sources", "program", "rows", "finished"}
            and re.fullmatch("[0-9a-f]{40}", suite) and suite == doc["suite"]
            and type(diagnostic) is bool and doc["diagnostic"] is diagnostic
            and exact(doc["policy"], POLICY) and exact(doc["sources"], inputs()), "source or policy")
    program = doc["program"]
    require(set(program) == {"version", "package", "python", "executable", "flags", "platform", "target"}
            and program["version"] == VERSION and program["package"] == PACKAGE
            and re.fullmatch(r"3\.[0-9]+\.[0-9]+", program["python"])
            and re.fullmatch("[0-9a-f]{64}", program["executable"]) and program["flags"] == POLICY["flags"]
            and program["platform"].strip() and program["target"].strip()
            and datetime.fromisoformat(doc["finished"]).tzinfo, "invalid platform")
    require(type(doc["rows"]) is list and len(doc["rows"]) == len(PLAN), "incomplete plan")
    nonces, exchanges = set(), set()
    results = {STOCK: [], ADAPTED: []}
    for row, (client, n) in zip(doc["rows"], PLAN, strict=True):
        require((row["client"], row["length"]) == (client, n) and "result" in row
                and exact(row["result"], outcome(row, program)), "different profile or verdict")
        require(row["nonce"] not in nonces, "reused nonce")
        nonces.add(row["nonce"])
        if row["events"]:
            first = row["events"][0]
            link = (row["port"], first["peer"], first["tx"])
            require(link not in exchanges, "reused exchange")
            exchanges.add(link)
        results[client].append(row["result"]["status"])
    return results


def replay(data, suite, sha, *, diagnostic=False):
    data = data.replace(b"\r\n", b"\n")
    require(digest(data) == sha, "receipt digest")
    return verify(parse(data), suite, diagnostic=diagnostic)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=Path)
    parser.add_argument("--capture", action="store_true")
    parser.add_argument("--diagnostic", action="store_true")
    parser.add_argument("--suite")
    parser.add_argument("--sha256")
    args = parser.parse_args()
    if args.capture:
        require(not args.file.exists() and not (args.suite or args.sha256), "choose fresh acquisition")
        info = identity(args.diagnostic)
        rows = [probe(c, n, info["program"]) for c, n in PLAN]
        require(exact(identity(args.diagnostic), info), "inputs changed")
        doc = dict(**info, rows=rows, finished=datetime.now(timezone.utc).isoformat())
        data = (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode()
        suite, sha = info["suite"], digest(data)
        results = replay(data, suite, sha, diagnostic=args.diagnostic)
        with args.file.open("xb") as out:
            out.write(data)
    else:
        require(args.suite and args.sha256, "missing receipt pins")
        suite, sha = args.suite, args.sha256
        results = replay(args.file.read_bytes(), suite, sha, diagnostic=args.diagnostic)
    print(json.dumps(dict(suite=suite, sha256=sha, diagnostic=args.diagnostic, results=results)))


if __name__ == "__main__":
    main()
