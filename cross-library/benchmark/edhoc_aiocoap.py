"""Observe native sequential EDHOC mapping. No independent EDHOC credit.

Run with -B from benchmark using requirements-replay.txt. The retained Windows
fixture is pinned by edhoc-current.json. Neither raw transcripts nor exported
secrets leave the two application adapters and the in-memory UDP relay.
"""
import argparse
import asyncio
from datetime import datetime, timezone
from hashlib import sha256
from importlib import metadata
import json
import logging
from pathlib import Path
import re
from time import perf_counter_ns

import benchmark as b
import edhoc_current
import observe_peer
import wire
from replay import require

CONTROL = b.HERE / "evidence/windows-20261211/extended/edhoc-current.json"
LIBRARY = "2bb605277c0bdb610901133a58cfda4462b4ebeab333b407030704347a1a1e27"
VERSIONS = {"aiocoap": "0.4.16", "lakers-python": "0.6.2", "cryptography": "49.0.0", "cbor2": "5.8.0"}
ROLES = {"aiocoap->coaptic": "responder", "coaptic->aiocoap": "initiator"}
REQUEST = b"coaptic-edhoc-udp-request\x00\xff"
RESPONSE = b"coaptic-edhoc-udp-response\xff\x00"
NS = 1_000_000_000
BUDGET = 8 * NS
POLICY = dict(
    id="S-EDHOC-COAP-LAKERS-MAPPING", parent="S-EDHOC-COAP",
    rfc=["9528#appendix-A.2", "9528#appendix-A.2.1", "9528#section-10.9", "9668#section-2", "9668#section-5"],
    obligation="Conditional sequential mapping. The selected Coaptic profile requires "
               "Content-Format 65 on POST and 64 on Changed. No universal MUST is inferred.",
    applicability="Coaptic and aiocoap 0.4.16 with lakers-python 0.6.2 share Lakers ancestry. "
                  "Distinct CoAP and OSCORE paths. Both directions on Windows IPv4 loopback.",
    procedure="Trigger one protected PUT /provisioned per direction via a byte-preserving UDP "
              "relay. Public fixture identities, method 3, suite 2, KID references, mandatory "
              "message 4, combined mode disabled. Native randomness and retransmission.",
    expected="Two sequential exchanges at /.well-known/edhoc, then an authenticated PUT and "
             "2.04 response observed in an 8 s relay window. Require both application "
             "receipts and clean shutdown. No application latency claim.",
    oracle="Correlated datagram metadata, retry fingerprints, application checks and final stats. "
           "A missing format is an empirical mapping failure only with repeated delivery and "
           "no completion at the deadline. Other incomplete evidence stays inconclusive.",
    limits="Redacted metadata cannot reauthenticate a transcript or prove the cause of silence. "
           "No independent handshake, setup timing, combined request or persistence grade. "
           "See edhoc-current.json for separate independent libedhoc controls.",
    budget_ns=BUDGET, packet_limit=20, independent=False,
)


def receipt():
    record = b.load(CONTROL)
    edhoc_current.verify(record)
    return dict(core=record["core"], build=record["build_sha256"], lock=record["lock_sha256"],
                executable=record["units"]["edhoc_udp_peer"]["sha256"],
                control=edhoc_current.BUILD, lakers=LIBRARY, aiocoap=observe_peer.PACKAGE_SHA256)


def source_digests():
    paths = [Path(__file__), *(b.HERE / n for n in ("benchmark.py", "observe_peer.py",
             "edhoc_current.py", "edhoc_evidence.py", "replay.py", "requirements-replay.txt",
             "requirements-oscore.txt", "requirements.txt", "wire.py"))]
    return {p.name: observe_peer.digest(p) for p in paths}


def identity(args):
    import aiocoap
    import lakers

    source = observe_peer.identity()
    require(source["suite"] and (args.diagnostic or not source["dirty"]), "clean suite required")
    require(b.git(args.core.resolve(), "rev-parse", edhoc_current.CORE + "^{commit}") == edhoc_current.CORE,
            "missing fixture revision")
    expected = receipt()
    log = args.build_log or args.coaptic.with_name("build.log")
    require(b.digest(args.coaptic) == expected["executable"] and b.digest(log) == expected["build"],
            "different retained fixture")
    package = metadata.distribution("lakers-python")
    native = package.locate_file("lakers/lakers.cp314-win_amd64.pyd")
    require(package.version == "0.6.2" and native.samefile(lakers.lakers.__file__)
            and b.digest(native) == LIBRARY, "different Lakers binding")
    require(Path(aiocoap.__file__).samefile(
        metadata.distribution("aiocoap").locate_file("aiocoap/__init__.py")), "shadowed aiocoap")
    versions = {k: metadata.version(k) for k in VERSIONS}
    require(versions == VERSIONS, "unexpected Python dependencies")
    return dict(suite=source["suite"], dirty=source["dirty"], versions=versions, fixture=expected,
                runtime={k: source[k] for k in ("python", "os", "target", "executable_sha256")},
                sources=source_digests())


def credentials(initiator):
    from aiocoap.edhoc import CoseKeyForEdhoc, EdhocCredentials

    # The exact public scalar-1/scalar-2 identities in examples/edhoc_udp_peer.rs.
    def identity(kid):
        key = {1: 2, -1: 1, -4: (kid + 1).to_bytes(32, "big")}
        ccs = CoseKeyForEdhoc.from_map(key).as_ccs(kid=bytes([kid]), subject=None)
        return key, ccs

    private, own = identity(0 if initiator else 1)
    _, peer = identity(1 if initiator else 0)
    return EdhocCredentials(suite=2, method=3, own_cred=own, own_cred_style="by-key-id",
                            private_key=private, peer_cred=peer, use_combined_edhoc=False)


async def python_server(receipts):
    import aiocoap
    from aiocoap.credentials import CredentialsMap
    from aiocoap.oscore_sitewrapper import OscoreSiteWrapper
    from aiocoap.resource import Resource, Site

    class Provisioned(Resource):
        async def render_put(self, request):
            if (list(request.remote.authenticated_claims) != [label] or request.payload != REQUEST
                    or request.opt.content_format != 42):
                return aiocoap.Message(code=aiocoap.BAD_REQUEST)
            receipts.append(True)
            return aiocoap.Message(code=aiocoap.CHANGED, payload=RESPONSE, content_format=42)

    site = Site()
    site.add_resource(("provisioned",), Provisioned())
    with b.datagram_socket() as available:
        address = available.getsockname()
    keys = CredentialsMap()
    label = f"coap://{b.LOOPBACK}:{address[1]}/*"
    keys[label] = credentials(False)
    server = await aiocoap.Context.create_server_context(
        OscoreSiteWrapper(site, keys), bind=address, transports=["simplesocketserver"])
    return server, address


def packet(raw, sender, at):
    """Project headers, correlations and public profile checks. Never export bytes."""
    # Independent parser for this UDP profile. A parser inside the tested
    # endpoint cannot also certify what appeared on the wire.
    require(len(raw) >= 4 and raw[0] >> 6 == 1, "header")
    tkl = raw[0] & 15
    pos = 4+tkl
    require(tkl <= 8 and pos <= len(raw), "invalid token")
    opts, path, fmt, number = [], [], None, 0
    body = b""
    while pos < len(raw):
        header = raw[pos]
        pos += 1
        if header == 255:
            require(pos < len(raw), "empty payload marker")
            body = raw[pos:]
            break
        delta, pos = wire.extended(raw, pos, header >> 4)
        length, pos = wire.extended(raw, pos, header & 15)
        number += delta
        require(number <= 65535 and pos+length <= len(raw), "invalid option")
        value = raw[pos:pos+length]
        pos += length
        opts.append(number)
        if number == 11:
            path.append(value)
        if number == 12:
            require(fmt is None and length <= 2, "invalid Content-Format")
            fmt = int.from_bytes(value, "big")
    first = len(body) == 38 and body[:5] == b"\xf5\x03\x02\x58\x20" and body[-1] < 24
    return dict(sender=sender, at=at, size=len(raw), sha256=sha256(raw).hexdigest(),
                exchange=sha256(raw[2:4+tkl]).hexdigest(), tkl=tkl,
                mid_sha256=sha256(raw[2:4]).hexdigest(),
                kind=(raw[0] >> 4) & 3, code=raw[1], options=opts, format=fmt,
                path=path == [b".well-known", b"edhoc"], payload=len(body),
                method3_suite2=first, cid_collision=first and sender == "aiocoap" and body[-1] == 1)


async def relay(sock, rust, python, row):
    """Forward from the same loopback port in both directions, without re-encoding."""
    loop = asyncio.get_running_loop()
    started = perf_counter_ns()
    while (left := BUDGET - (perf_counter_ns() - started)) > 0:
        try:
            raw, peer = await asyncio.wait_for(loop.sock_recvfrom(sock, 2049), left / NS)
        except TimeoutError:
            continue
        at = perf_counter_ns() - started
        require(at <= BUDGET, "late datagram")
        require(len(row["packets"]) < POLICY["packet_limit"] and 4 <= len(raw) <= 2048, "budget")
        require(peer[0] == b.LOOPBACK and peer != sock.getsockname(), "unexpected peer")
        if python is None:
            require(peer != rust, "unexpected first speaker")
            python = peer
        require(peer in (rust, python) and python != rust, "changed socket")
        dest = python if peer == rust else rust
        require(sock.sendto(raw, dest) == len(raw), "short relay write")
        row["packets"].append(packet(raw, "coaptic" if peer == rust else "aiocoap", at))
    row["elapsed"] = perf_counter_ns() - started


def rust_result(data, role, packets):
    # The fixture reports keys in a completion record. Inspect them only in memory.
    records = [json.loads(line) for line in data.splitlines()]
    if records == [dict(stats=True, complete=False, handled_count=0, response_count=0)]:
        return "waiting"
    require(len(records) == 3, "unexpected fixture records")
    session, app, stats = records
    client = role == "initiator"
    require(session.get("complete") is True and session.get("message4") is True
            and session["method"] == 3 and session["suite"] == 2, "incomplete session")
    require(stats == dict(stats=True, complete=True, handled_count=int(not client),
                          response_count=int(client)), "wrong work counts")
    require(app.get("response" if client else "handled") is True
            and app["content_format"] == 42 and app["code"] == (68 if client else 3)
            and app["payload"] == (RESPONSE if client else REQUEST).hex(), "wrong application work")
    observed = packets[-1 if client else -2]
    identifier = app["mid"].to_bytes(2,"big")+bytes.fromhex(app["token"])
    require(app["mtype"] == (2 if client else 0)
            and sha256(identifier).hexdigest() == observed["exchange"], "wrong application exchange")
    return "authenticated"


async def attempt(exe, role):
    import aiocoap

    row = dict(packets=[], elapsed=0, coaptic="unavailable", aiocoap="unavailable", issue=None)
    proc = context = future = None
    receipts = []
    with b.datagram_socket() as sock:
        sock.setblocking(False)
        host, port = sock.getsockname()
        stage = "setup"
        try:
            python = None
            if role == "initiator":
                context, python = await asyncio.wait_for(python_server(receipts), 4)
            else:
                context = await asyncio.wait_for(aiocoap.Context.create_client_context(
                    transports=["oscore", "simple6"]), 4)
                uri = f"coap://{host}:{port}/"
                context.client_credentials[uri + "*"] = credentials(True)
            proc = await asyncio.create_subprocess_exec(
                str(exe), role, host + ":0", f"{host}:{port}",
                stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL)
            ready = json.loads(await asyncio.wait_for(proc.stdout.readline(), 3))
            ip, number = ready["local"].rsplit(":", 1)
            rust = ip, int(number)
            require(ready["ready"] is True and ip == host and 0 < rust[1] <= 65535
                    and rust != sock.getsockname(), "wrong fixture endpoint")
            if role == "responder":
                request = aiocoap.Message(code=aiocoap.PUT, uri=uri + "provisioned",
                                          content_format=42, payload=REQUEST)
                future = context.request(request).response
            stage = "relay"
            await relay(sock, rust, python, row)
            stage = "receipt"
            if future is not None and future.done():
                reply = future.result()
                require(reply.code == aiocoap.CHANGED and reply.payload == RESPONSE
                        and reply.opt.content_format == 42, "bad application response")
                receipts.append(True)
            row["aiocoap"] = "authenticated" if receipts == [True] else "waiting"
            require(len(receipts) <= 1, "duplicate application delivery")
        except Exception as error:
            # Exception messages can embed credentials and packet contents.
            row["issue"] = stage + "/" + type(error).__name__
        finally:
            if proc is not None:
                try:
                    output, _ = await asyncio.wait_for(proc.communicate(b"stop\n"), 2)
                    require(proc.returncode == 0, "fixture exit")
                    row["coaptic"] = rust_result(output, role, row["packets"])
                except Exception as error:
                    row["issue"] = row["issue"] or "shutdown/" + type(error).__name__
                finally:
                    if proc.returncode is None:
                        proc.kill()
                        await proc.wait()
            if future is not None and not future.done():
                future.cancel()
            if context is not None:
                try:
                    await asyncio.wait_for(context.shutdown(), 3)
                except Exception as error:
                    row["issue"] = row["issue"] or "shutdown/" + type(error).__name__
    return row


def shape(p, sender, kind, code, options, fmt=None):
    return (p["sender"] == sender and p["kind"] == kind and p["code"] == code
            and p["options"] == options and p["format"] == fmt and p["payload"] > 0
            and p["path"] == (11 in options))


def complete(packets, client, server):
    if len(packets) != 6:
        return False
    first, second, third, fourth, put, response = packets
    return (first["method3_suite2"] and not first["cid_collision"]
            and all(shape(p, client, 0, 2, [11, 11, 12], 65) for p in (first, third))
            and all(shape(p, server, 2, 68, [12], 64) for p in (second, fourth))
            and shape(put, client, 0, 2, [9]) and shape(response, server, 2, 68, [9])
            and len({p["mid_sha256"] for p in packets[::2]}) == 3
            and all((a["mid_sha256"],a["tkl"]) == (b["mid_sha256"],b["tkl"])
                    for a,b in zip(packets[::2], packets[1::2]))
            and len({p["exchange"] for p in packets}) == 3
            and all(a["exchange"] == b["exchange"] for a, b in zip(packets[::2], packets[1::2])))


def outcome(direction, row):
    if row["issue"]:
        return ("BLOCKED" if row["issue"].startswith("setup/") else "PARTIAL", row["issue"])
    packets = row["packets"]
    client, server = direction.split("->")
    require(row["elapsed"] >= BUDGET, "short observation")
    if (row["coaptic"] == row["aiocoap"] == "authenticated" and complete(packets, client, server)
            and packets[-1]["at"] <= BUDGET):
        return "PASS", "Sequential application mapping only, shared Lakers ancestry"
    if row["coaptic"] == row["aiocoap"] == "waiting" and packets:
        first = packets[0]
        python_client = client == "aiocoap"
        stride = 1 if python_client else 2
        # Silence on its own establishes nothing. Require a real retransmission
        # and the same specific wire mismatch across repeated deliveries.
        if (first["method3_suite2"] and not first["cid_collision"]
                and len(packets) >= 2 * stride and len(packets) % stride == 0
                and packets[stride]["at"] - first["at"] >= 1_900_000_000
                and all(p["sha256"] == packets[i % stride]["sha256"]
                        for i, p in enumerate(packets))):
            if python_client and shape(first, client, 0, 2, [11, 11]):
                return "FAIL", "POST lacks Content-Format 65, no message 2 before deadline"
            if (not python_client and shape(first, client, 0, 2, [11, 11, 12], 65)
                    and shape(packets[1], server, 2, 68, [])
                    and all(first[k] == packets[1][k] for k in ("exchange","tkl","mid_sha256"))):
                return "FAIL", "Changed lacks Content-Format 64, no message 3 before deadline"
    return "PARTIAL", "No conclusive sequential exchange or repeated mapping mismatch"


def verify_row(direction, row):
    require(set(row) == {"packets", "elapsed", "coaptic", "aiocoap", "issue", "status", "reason"}
            and type(row["elapsed"]) is int and row["elapsed"] >= 0, "invalid row")
    require(row["issue"] is None or re.fullmatch(
        r"(setup|receipt|relay|shutdown)/[a-zA-Z0-9_]{1,64}", row["issue"]), "unredacted issue")
    states = ("waiting", "authenticated") + (("unavailable",) if row["issue"] else ())
    require(row["coaptic"] in states and row["aiocoap"] in states, "invalid receipt")
    require(len(row["packets"]) <= POLICY["packet_limit"], "extra packets")
    seen, previous = {}, -1
    for p in row["packets"]:
        require(set(p) == {"sender", "at", "size", "sha256", "exchange", "kind", "code", "mid_sha256", "tkl",
                           "options", "format", "path", "payload", "method3_suite2",
                           "cid_collision"}, "unexpected wire fields")
        require(p["sender"] in ("coaptic", "aiocoap")
                and all(type(p[k]) is int for k in ("at", "size", "kind", "code", "payload"))
                and all(type(p[k]) is bool for k in ("path", "method3_suite2", "cid_collision"))
                and all(re.fullmatch("[0-9a-f]{64}", p[k]) for k in ("sha256", "exchange", "mid_sha256"))
                and previous < p["at"] <= min(row["elapsed"] or BUDGET, BUDGET)
                and 4 <= p["size"] <= 2048 and 0 <= p["payload"] <= p["size"] - 4
                and 0 <= p["kind"] <= 3 and 0 <= p["code"] <= 255
                and all(type(n) is int and 0 <= n <= 65535 for n in p["options"])
                and (p["format"] is None or type(p["format"]) is int)
                and (12 in p["options"]) == (p["format"] is not None)
                and (not p["method3_suite2"] or p["payload"] == 38), "invalid wire data")
        overhead = (4 + len(p["options"]) + bool(p["payload"]) + 16*p["path"]
                    + int(bool(p["format"])))
        require(type(p["tkl"]) is int and 0 <= p["tkl"] <= 8 and
                p["size"] >= overhead+p["tkl"]+p["payload"], "impossible datagram")
        previous = p["at"]
        content = {k: v for k, v in p.items() if k != "at"}
        require(seen.setdefault(p["sha256"], content) == content, "inconsistent retry")
    require((row["status"], row["reason"]) == outcome(direction, row), "incorrect verdict")


def verify(doc, *, allow_diagnostic=False):
    require(doc["diagnostic"] is False or allow_diagnostic, "diagnostic only")
    require(set(doc) == {"policy", "source", "started", "diagnostic", "rows"}
            and doc["policy"] == POLICY and type(doc["diagnostic"]) is bool, "different profile")
    source = doc["source"]
    require(datetime.fromisoformat(doc["started"]).tzinfo == timezone.utc and
            all(isinstance(source["runtime"][k], str) and
                1 <= len(source["runtime"][k]) <= 200 and source["runtime"][k].isprintable()
                for k in ("os","python","target")), "invalid time or runtime")
    require(set(source) == {"suite", "dirty", "versions", "fixture", "runtime", "sources"}
            and source["sources"] == source_digests()
            and set(source["runtime"]) == {"python", "os", "target", "executable_sha256"}
            and re.fullmatch("[0-9a-f]{64}", source["runtime"]["executable_sha256"])
            and source["fixture"] == receipt() and re.fullmatch("[0-9a-f]{40}", source["suite"])
            and type(source["dirty"]) is bool and (doc["diagnostic"] or not source["dirty"])
            and source["versions"] == VERSIONS,
            "unverified input")
    require(set(doc["rows"]) == set(ROLES), "both roles required")
    for direction, row in doc["rows"].items():
        verify_row(direction, row)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("coaptic", "core", "output", "build-log", "verify"):
        parser.add_argument("--" + name, type=Path)
    parser.add_argument("--diagnostic", action="store_true")
    args = parser.parse_args()
    if args.verify:
        if args.coaptic or args.core or args.output or args.build_log:
            parser.error("--verify does not acquire evidence")
        verify(b.load(args.verify), allow_diagnostic=args.diagnostic)
        print("Verified both redacted mapping observations")
        return
    if not (args.coaptic and args.core and args.output):
        parser.error("acquisition requires --coaptic, --core and --output")
    require(not args.output.exists(), "new output required")
    # aiocoap debug and error logs can contain packet contents. Keep only
    # stage and exception type in the diagnostic record.
    logging.disable(logging.CRITICAL)
    doc = dict(policy=POLICY, source=identity(args), started=datetime.now(timezone.utc).isoformat(),
               diagnostic=args.diagnostic, rows={})
    for direction, role in ROLES.items():
        row = asyncio.run(attempt(args.coaptic.resolve(), role))
        row["status"], row["reason"] = outcome(direction, row)
        doc["rows"][direction] = row
        print(direction, row["status"], row["reason"], flush=True)
    require(identity(args) == doc["source"], "inputs changed during capture")
    verify(doc, allow_diagnostic=args.diagnostic)
    with args.output.open("x", encoding="utf8", newline="\n") as output:
        json.dump(doc, output, indent=2, allow_nan=False)
        output.write("\n")


if __name__ == "__main__":
    main()
