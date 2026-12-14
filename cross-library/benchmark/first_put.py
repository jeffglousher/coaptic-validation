"""Time positive method-3 provisioning separately from the first protected PUT."""
import argparse
import asyncio
from datetime import datetime, timezone
from hashlib import sha256
import importlib.metadata
import json
import logging
from pathlib import Path
import platform
import secrets
import sys
from time import perf_counter_ns as now
from types import SimpleNamespace

import rs_direct as direct
from rs_direct import b, live, require, rs

I, R = "initiator", "responder"
CORE = direct.build.CORE
OLD = direct.build.edhoc_current.CORE
C = "96c3ca28f003d7e454dd02fca95cd1d17e0574cbbbd3c3126bed34c480ddb423"
MANIFEST = "666387548394ec9b8799d43e44d428c6a9cc88b8d3c33a842059816b82d5ed18"
EARLY = "db7c309092a6574b5f6a5ff5171c5e0ef2a462a4513ab62f2e8b52c58a781bb7"
NATIVE = direct.build.edhoc_current.PEER
ORDER = [[n, role, core, k > 1]
         for n in range(4)
         for role in ((I, R) if n % 2 == 0 else (R, I))
         for k, core in enumerate((CORE, OLD, OLD, CORE) if (n+int(role == I)) % 2
                                  else (OLD, CORE, CORE, OLD))]
POLICY = dict(
    case="S-EDHOC-FIRST-PUT", rfc=["9528#section-3.3.3", "9528#appendix-A.1",
         "9528#appendix-A.2.1", "9668#section-2", "8613#section-8.1", "8613#section-8.2",
         "8613#section-8.3", "8613#section-8.4"],
    obligation="Optional sequential EDHOC with explicit Content-Formats and a protected application.",
    profile="Method 3, suite 2, message 4. Public test CCS by KID. Fresh ephemeral material. "
            "NSTART 1, 384 B bootstrap and 1280 B datagram, constrained App, no blockwise. "
            "IPv4 loopback. libedhoc handles EDHOC, Python supplies its envelope and aiocoap "
            "0.4.16 processes OSCORE. No native aiocoap EDHOC credit.",
    procedure="Four rounds alternate first role. Two builds per role in ABBA order, then BAAB. "
              "Every process is fresh. Repeats use identical executables. No drops or retries. "
              "One protected PUT from the initiator to /provisioned, Content-Format 42. "
              "Keep every attempt. Stop on setup error. No second use of a context.",
    expected="Four correlated messages. Independent credential, principal, role, derived key "
             "and IV checks. One exact authenticated binary PUT and Changed reply. Check "
             "application bytes on both sides, terminal counts and exits. No repeated export.",
    oracle="first_put.run_one and first_put_view.grade",
    timing="Observer spans from M1 to M4 and from the first protected request to its ACK. "
           "Stamp immediately before send or after receive. Also time from M1 until the final "
           "application receipt is checked. Durations include observer work. No subtraction.",
    limits="Debug Rust builds differ in source and codegen units. No speed rank or CPU claim. "
           "M1–M4 excludes initiator preparation and final processing. The PUT interval can "
           "exclude queued time. The two observer roles see different work. No combined mode, "
           "endurance, fault, restart or physical persistence credit.",
    budget_s=6, timeout_s=2, repetitions=4,
    grades="PASS only for all positive checks in one trial. An incomplete observation is BLOCKED. "
           "A protocol check failure stops the trial and needs independent attribution before "
           "any product verdict. Timing only for a complete balanced campaign.")


def sources():
    here = Path(__file__).parent
    return {name: direct.p.source_hash(path) for name, path in [
        ("first_put.py", Path(__file__)), ("rs_live.py", here/"rs_live.py"),
        ("rs_pair_build.py", here/"rs_pair_build.py"),
        *((x, b.SUITE.parent/"tools/interop"/x) for x in
          ("edhoc_udp.py", "edhoc_profiles.py", "edhoc.py", "libedhoc/peer.c"))]}


def image(stage, core):
    return (stage/("edhoc-rs-1" if core == CORE else "edhoc-candidate")/"edhoc_udp_peer.exe").resolve(strict=True)


def inputs(args):
    import edhoc_profiles as profiles
    import edhoc_udp as udp

    native = profiles.native_build_identity(args)
    require(native["sha256"] == MANIFEST and native["source_revisions"]["libedhoc"] == NATIVE
            and b.digest(args.libedhoc) == C, "different C driver")
    current = args.stage/"edhoc-rs-1"
    receipt = b.load(current/"build.json")
    require(b.digest(current/"build.json") == direct.BUILD and receipt["core"] == CORE
            and receipt["log"] == b.digest(current/"build.log")
            and b.digest(image(args.stage, CORE)) == receipt["image"], "different current build")
    require(b.digest(image(args.stage, OLD)) == EARLY and b.digest(args.stage/"edhoc-candidate/build.log")
            == direct.build.edhoc_current.LOG, "different control build")
    src = {}
    for name, root in (("core", args.core), ("suite", args.companion)):
        record = profiles.source_identity(root)
        src[name] = {k: record[k] for k in ("commit", "tree")}
    require(src["core"]["commit"] == CORE and
            direct.p.source_hash(args.core/"examples/edhoc_udp_peer.rs") == receipt["example"],
            "candidate moved")
    return dict(source=src, files=sources(), images={OLD: EARLY, CORE: receipt["image"], "libedhoc": C},
                builds={OLD: direct.build.edhoc_current.BUILD, CORE: direct.BUILD, "libedhoc": MANIFEST},
                native=native["source_revisions"], os=platform.platform(), python=sys.version,
                interpreter=b.digest(Path(sys.executable)), oscore=direct.p.source_hash(Path(udp.oscore.__file__)),
                versions={k: importlib.metadata.version(k) for k in
                          ("aiocoap", "psutil", "cryptography", "blake3", "cbor2")},
                bodies=[dict(size=len(x), sha256=sha256(x).hexdigest()) for x in (udp.REQUEST, udp.RESPONSE)])


async def establish(udp, wire, remote, fixture, other, role, record, seen):
    if role == I:
        require(await other.read() == {"ready": True}, "C readiness")
    mid = secrets.randbelow(50000)
    token = secrets.token_bytes(8)
    used = set()
    for n in (1, 3):
        if role == I:
            _, req = await wire.receive(remote, f"M{n}", POLICY["timeout_s"])
            await other.send(udp.validate_bootstrap_request(req, n))
            body = await udp.independent_message(other, n+1)
            reply = udp.bootstrap_response(body, req)
            await wire.send(reply, remote, f"M{n+1}")
        else:
            body = await udp.independent_message(other, n)
            req = udp.bootstrap_request(body, n, mid+(n == 3), token)
            await wire.send(req, remote, f"M{n}")
            _, reply = await wire.receive(remote, f"M{n+1}", POLICY["timeout_s"])
            await other.send(udp.validate_bootstrap_response(reply, req))
        require(req.mid not in used, "reused bootstrap MID")
        used.add(req.mid)
    foreign = await other.read()
    local = await fixture.event(lambda v: v.get("complete") is True and "sender_key" in v)
    validated = udp.validate_completion(local, foreign, role)
    ctx = udp.VolatileContext(foreign)
    require(ctx.recipient_key.hex() == local["sender_key"] and ctx.sender_key.hex() == local["recipient_key"]
            and ctx.common_iv.hex() == local["common_iv"], "OSCORE context mismatch")
    secret = validated["master_secret"]
    require(secret not in seen, "non-fresh context")
    seen.add(secret)
    record["validated"] = validated
    return ctx


def project(event):
    packet = bytes.fromhex(event["hex"])
    n = packet[0] & 15
    return dict(at=event["elapsed_ns"], direction=event["direction"], size=len(packet),
                code=packet[1], kind=(packet[0] >> 4) & 3, tkl=n,
                opts=[v["number"] for v in event["coap"]["options"]],
                exchange=sha256(packet[2:4+n]).hexdigest(), mid=sha256(packet[2:4]).hexdigest(),
                sha256=sha256(packet).hexdigest())


async def run_one(args, case, seen):
    import edhoc_udp as udp

    _, role, core, _ = case
    opposite = R if role == I else I
    binary = image(args.stage, core)
    record = dict(datagrams=[])
    wire = udp.Wire(record)
    other = udp.Peer(args.libedhoc, "libedhoc", opposite, args.timeout)
    fixture = udp.Fixture(binary, role, (direct.HOST, 0), wire.local, args.timeout)
    result = dict(case=case, issue=None, start=wire.started)
    phase = "launch"
    try:
        async with asyncio.timeout(POLICY["budget_s"]):
            await other.start()
            await fixture.start()
            ready = await fixture.event(lambda v: v.get("ready") is True)
            remote = udp.endpoint_parse(ready["local"])
            result["owners"] = {
                "libedhoc": live.owner(other.process, args.libedhoc, opposite, ()),
                "coaptic": live.owner(fixture.process, binary, role, fixture.command[2:], remote[1])}
            result["ready"] = now()
            phase = "provision"
            ctx = await establish(udp, wire, remote, fixture, other, role, record, seen)
            result.update(context_at=now()-wire.started, checks=record["validated"]["checks"])
            phase = "PUT"
            if role == I:
                await udp.outgoing_application(args, wire, fixture, ctx, remote, record)
            else:
                await udp.incoming_application(args, wire, fixture, ctx, remote, record, 59000, 1)
            result["verified_at"] = now()-wire.started
            phase = "receipt"
            await other.wait()
            require(len(record["datagrams"]) == 6, "unexpected datagram count")
    except Exception as exc:
        result["issue"] = phase+"/"+type(exc).__name__
    finally:
        wire.close()
        await fixture.stop()
        if other.process is not None and other.process.returncode is None:
            await other.stop()
        result["end"] = now()
    stats = [v for v in fixture.record["records"] if v.get("stats") is True]
    result["stats"] = [{k: v.get(k) for k in ("complete", "handled_count", "response_count")} for v in stats]
    result["stops"] = [dict(exit=p.record.get("exit_code"), diagnostic=bool(p.record.get("stderr")),
                            cleanup="cleanup_error" in p.record or "cleanup_killed" in p.record)
                       for p in (fixture, other)]
    result["events"] = [project(e) for e in record["datagrams"] if "coap" in e]
    if not result["issue"] and (result["stats"] != [dict(complete=True, handled_count=int(role == R),
                                                        response_count=int(role == I))] or
            result["stops"] != [dict(exit=0, diagnostic=False, cleanup=False)]*2):
        result["issue"] = "receipt/counts-or-exit"
    return result


async def capture(args):
    args.companion = b.SUITE.parent
    args.timeout = POLICY["timeout_s"]
    args.libedhoc = args.libedhoc.resolve(strict=True)
    dest = args.out.resolve()
    require(not dest.exists() and not any(dest.is_relative_to(r.resolve())
            for r in (args.companion, args.core)), "new private destination required")
    logging.disable(logging.CRITICAL)
    data = dict(inputs=inputs(args), policy=POLICY, started=datetime.now(timezone.utc).isoformat(), rows=[])
    seen = set()
    for case in ORDER:
        result = await run_one(args, case, seen)
        data["rows"].append(result)
        if result["issue"]:
            print("Observation stopped", len(data["rows"]), result["issue"])
            break
    data["finished"] = datetime.now(timezone.utc).isoformat()
    require(inputs(args) == data["inputs"], "different final inputs")
    raw = rs.encode(data)
    require(len(raw) <= 160*1024, "capture budget")
    with dest.open("xb") as stream:
        stream.write(raw)
    print(len(data["rows"]), len(seen), sha256(raw).hexdigest(), len(raw))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("core", "stage", "libedhoc", "out"):
        parser.add_argument(arg, type=Path)
    asyncio.run(capture(parser.parse_args()))
