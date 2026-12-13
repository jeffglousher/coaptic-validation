"""Constrained Coaptic GETs across UDP oversize refusal, same-Call rescue and reuse."""
import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
from hashlib import sha256, shake_256
import json
from pathlib import Path
import platform
import re
import secrets
import select
import sys

import client_soak as control
from client_soak import b, clock, observe, wire
from replay import require

ROOT = b.SUITE.parent
CORE = ROOT / "coaptic-benchmark-source"
RUST = b.PEERS / "coaptic-udp/examples/coaptic-limit.rs"
CANDIDATE = "c4d74784f8b8f10dc37ab493b093b6e22ce46f46"
BUILT = "fe134227b730946a2119fab8aa3ab2d640b2cacb"
FLAGS = ["cargo", "+1.99.0", "build", "--locked", "--offline", "--release", "-p", "coaptic-udp",
         "--example", "coaptic-limit", "--config", "profile.release.package.coaptic.codegen-units=41",
         "--config", "profile.release.package.coaptic-udp.codegen-units=41",
         "--message-format=json-render-diagnostics"]
SIZES = (1151, 1152, 1153, 1154, 1501, 25, 25)
QUIET = 120_000_000
NS = 1_000_000_000
POLICY = dict(
    case="R-CAPACITY", role="client", actor="coaptic", version="0.0.10",
    rfc=["7252#section-4.6", "7252#section-5.2.1", "7252#section-5.3.2"],
    obligation="Configured datagram boundary. No universal RFC size or ranking claim.",
    profile="Constrained UDP on Windows IPv4 loopback. Unprotected serial CON GET /test. "
            "Two 1152-byte RX and TX slots, one Call, one full-response credit, 1153-byte "
            "UdpSocketIo scratch, no blockwise bodies, routes, deferred or installed security "
            "contexts. Dedup 4, Observe 2. Default timers with deterministic test IDs.",
    source="src/storage/io.rs:324-352, src/app/client.rs:1537-1565 and src/app/tests.rs:17347-17371. "
           "Compiled revision differs from candidate only in PLAN.md.",
    procedure="First ACK sizes include CoAP headers. After each InvalidData and pending Call "
              "receipt, listen for 120 ms, then send a distinct 25-byte reply to the original "
              "MID and token without a new GET. Two subsequent GETs exercise released slots.",
    expected="Accept 1151/1152. Refuse 1153,1154,1501 with one rx_error apiece, no payload "
             "delivery and one pending Call and TX slot each. Seven complete useful receipts, no extra "
             "traffic, no live Call, reply or datagram occupancy after each completion.",
    oracle="Compare entire datagrams, timing, receipt bytes and native counters. Four-second "
           "Call watchdog. Positive event spans, 250 ms gaps max, two seconds per event or "
           "causal interval (command through GET, ACK through refusal or last receipt, "
           "STOP through exit), seven seconds after READY. 120 ms quiet "
           "after each collection, each refusal and process exit.",
    limits="One process and one socket. Occupancy and InvalidData are native reports. "
           "The two larger probes exceed the guard byte. No OS error code, admission queue, "
           "other profiles, persistence, protected traffic or allocator inference.",
    seed="Fresh secret per run. SHAKE256(seed || operation || replacement flag || GET).",
    sizes=list(SIZES), cargo=FLAGS, features=["oscore", "std"], target="x86_64-pc-windows-msvc",
)


def sources():
    paths = [Path(__file__), RUST, RUST.parent.parent/"Cargo.toml", b.SUITE/"Cargo.lock"]
    paths.extend(b.HERE/(n+".py") for n in
                 ("benchmark", "wire", "replay", "observe_peer", "client_soak", "stability"))
    return {p.relative_to(ROOT).as_posix(): observe.digest(p) for p in paths}


def reply(seed, n, raw, request, replacement):
    length = 25 if replacement else SIZES[n-1]
    body = shake_256(seed + bytes([n, int(replacement)]) + raw).digest(length-5-len(request.token))
    return wire.response(wire.ACK, 69, request.mid, request.token, body), body


def exercise(step, seed):
    outcomes = []
    refused = recovered = useful = 0
    for n, size in enumerate(SIZES, 1):
        command = step("cmd", f"GET {n}")
        request = step("rx")
        require(request["end"]-command["start"] <= 2*NS, "late request")
        raw = bytes.fromhex(request["value"])
        req = wire.decode(raw)
        require(raw == wire.request("test", mid=req.mid, token=req.token)
                and req.mid == n.to_bytes(2, "big") and req.token == n.to_bytes(4, "big"),
                "wrong request, replay or changed resource")
        packet, body = reply(seed, n, raw, req, False)
        sent = step("tx", packet.hex())
        first = step("app")
        require(first["at"] > sent["end"] and first["end"]-sent["start"] <= 2*NS,
                "early or late application event")
        rejected = first["value"].startswith("INVALID_DATA ")
        if rejected:
            refused += 1
            # Ordinary pending CON holds a request row and TX slot, no reply row.
            # See admission_failed_completion_releases_rx_credit_before_collection.
            expected = f"INVALID_DATA {n} {refused} {n-1} {n} 1 0 0 0 1"
            require(first["value"] == expected, "invalid refusal counters")
            step("quiet")
            packet, body = reply(seed, n, raw, req, True)
            sent = step("tx", packet.hex())
            first = step("app")
            require(first["at"] > sent["end"], "early rescue")
        header = re.fullmatch(fr"RESULT {n} 69 {int.from_bytes(req.mid, 'big')} {req.token.hex()} "
                              r"(0|[1-9][0-9]{0,3}) (0|[1-9][0-9]{0,3}) (true|false)", first["value"])
        require(header and int(header[1]) <= 1500, "wrong reply status, MID, token or size")
        data = bytearray()
        for i in range((int(header[1])+767)//768):
            line = step("app")["value"]
            require(line.startswith(f"BODY {n} {i} "), "wrong receipt chunk")
            piece = bytes.fromhex(line.split(" ", 3)[3])
            require(line == f"BODY {n} {i} {piece.hex()}"
                    and len(piece) == min(768, int(header[1])-len(data)), "invalid chunk")
            data.extend(piece)
        final = step("app")
        require(final["end"]-sent["start"] <= 2*NS and final["end"]-command["start"] <= 4*NS,
                "late receipt")
        idle = final["value"]
        require(re.fullmatch(fr"IDLE {n}( \d+){{8}}", idle), "missing occupancy sample")
        step("quiet")
        if idle != f"IDLE {n} {refused} {n} {n} 0 0 0 0 0":
            outcomes.append("residual state or counter mismatch")
        elif rejected != (size > 1152):
            outcomes.append("unexpected refusal" if rejected else "oversized delivery")
        elif data != body or int(header[2]) != len(body) or header[3] != "false":
            outcomes.append("incomplete or corrupt")
        else:
            useful += 1
            recovered += int(rejected)
            outcomes.append("same Call recovered" if rejected else "exact")
    stop = step("cmd", "STOP")
    require(step("exit", "0")["end"]-stop["start"] <= 2*NS, "late shutdown")
    step("quiet")
    return dict(status="PASS" if (useful, refused, recovered) == (7, 3, 3) else "FAIL",
                useful=useful, refused=refused, recovered=recovered, outcomes=outcomes)


def replay(row):
    require(set(row) == {"port", "peer", "seed", "commitment", "trace"}
            and all(type(p) is int and 0 < p <= 65535 for p in (row["port"], row["peer"]))
            and row["port"] != row["peer"] and re.fullmatch("[0-9a-f]{64}", row["seed"]),
            "invalid endpoints or seed")
    seed = bytes.fromhex(row["seed"])
    require(sha256(seed).hexdigest() == row["commitment"], "seed changed")
    require(type(row["trace"]) is list and all(type(e) is dict for e in row["trace"]), "bad trace")
    events, previous, last_line = iter(row["trace"]), 0, 0

    def step(action, value=None):
        nonlocal previous, last_line
        event = next(events, None)
        keys = {"action", "start", "end", "value"}
        if action in ("rx", "tx"):
            keys.add("peer")
        if action == "app":
            keys.add("at")
        require(event and set(event) == keys and event["action"] == action
                and (value is None or event["value"] == value), "wrong event, order or value")
        start, end = event["start"], event["end"]
        require(type(start) is type(end) is int and previous <= start <= previous+250_000_000
                and start < end <= 7*NS and end-start <= 2*NS, "invalid timing")
        previous = end
        if action in ("rx", "tx"):
            require(type(event["peer"]) is int and event["peer"] == row["peer"]
                    and bytes.fromhex(event["value"]).hex() == event["value"], "changed socket or wire")
        if action == "app":
            require(type(event["at"]) is int and last_line < event["at"] <= end,
                    "invalid receipt timestamp")
            last_line = event["at"]
        if action == "quiet":
            require(end-start >= QUIET and event["value"] is None, "short quiet interval")
        return event

    verdict = exercise(step, seed)
    require(next(events, None) is None, "unexpected trailing event")
    return verdict


def capture(exe, row):
    seed = secrets.token_bytes(32)
    row.update(commitment=sha256(seed).hexdigest(), trace=[])
    with ExitStack() as stack:
        sock, proc, stream, _, pump = control.start(stack, [str(exe)])
        row["port"] = sock.getsockname()[1]
        origin = clock()

        def step(action, value=None):
            event = dict(action=action, start=clock()-origin, value=value)
            row["trace"].append(event)
            if action in ("cmd", "tx"):
                require(stream.empty() and not select.select([sock], [], [], 0)[0], "early activity")
            if action == "cmd":
                command = (value+"\n").encode()
                require(proc.stdin.write(command) == len(command), "short command")
            elif action == "rx":
                raw, addr = observe.receive_for(sock, 2*NS)
                require(addr and addr[0] == b.LOOPBACK, "missing loopback request")
                row.setdefault("peer", addr[1])
                event.update(peer=addr[1], value=raw.hex())
                require(addr[1] == row["peer"], "changed client")
            elif action == "tx":
                packet = bytes.fromhex(value)
                event.update(peer=row["peer"])
                sent = sock.sendto(packet, (b.LOOPBACK, row["peer"]))
                require(sent == len(packet), "short datagram")
            elif action == "app":
                at, text = stream.get(timeout=2)
                require(re.fullmatch(r"(RESULT|BODY|IDLE|INVALID_DATA) [1-7] [a-z0-9 ]+", text),
                        "unexpected application output")
                event.update(at=at-origin, value=text)
            elif action == "quiet":
                while (left := origin+event["start"]+QUIET-clock()) > 0:
                    require(not select.select([sock], [], [], left/NS)[0], "extra datagram")
            elif action == "exit":
                event.update(value=str(proc.wait(timeout=2)))
                pump.join(1)
                require(not pump.is_alive() and stream.qsize() == 1 and stream.get()[1] == "",
                        "extra application output")
            else:
                raise ValueError(action)
            event["end"] = clock()-origin
            return event

        try:
            result = exercise(step, seed)
        finally:
            row["seed"] = seed.hex()
    require(json.dumps(replay(row), sort_keys=True) == json.dumps(result, sort_keys=True),
            "capture differs from replay")
    return result


def build_receipt(stage):
    log = stage / "build.log"
    records = [json.loads(line) for line in log.read_bytes().splitlines() if line.startswith(b"{")]
    receipt = records.pop()
    exe = stage / "coaptic-limit.exe"
    require(receipt["reason"] == "coaptic-limit-build" and receipt["command"] == FLAGS
            and receipt["candidate"] == CANDIDATE and receipt["actual"] == BUILT
            and b.git(CORE, "diff", "--name-only", CANDIDATE, BUILT) == "PLAN.md"
            and receipt["source"] == b.digest(RUST) and receipt["binary"] == b.digest(exe)
            and receipt["lock"] == b.digest(b.SUITE / "Cargo.lock")
            and receipt["helper"] == b.digest(CORE / "examples/support/udp_wait.rs")
            and "host: " + POLICY["target"] in receipt["rustc"].splitlines()
            and receipt["rustc"].startswith("rustc 1.99.0 (b940084d7 "), "wrong build receipt")
    units = {
        "coaptic": ("#coaptic@0.0.10", CORE / "src/lib.rs", POLICY["features"]),
        "coaptic-limit": ("coaptic-udp#0.1.0", RUST, []),
    }
    seen = set()
    for r in records:
        if r.get("reason") != "compiler-artifact" or r["target"]["name"] not in units:
            continue
        name = r["target"]["name"]
        suffix, src, features = units[name]
        require(name not in seen and r["fresh"] is False and r["package_id"].endswith(suffix)
                and Path(r["target"]["src_path"]).resolve() == src.resolve()
                and r["profile"]["opt_level"] == "3" and not r["profile"]["debug_assertions"]
                and not r["profile"]["test"] and r["features"] == features, "wrong or stale unit")
        if name == "coaptic-limit":
            require(Path(r["executable"]).name == exe.name, "wrong executable")
        seen.add(name)
    require(seen == set(units) and records[-1] == {"reason": "build-finished", "success": True},
            "missing build units or unsuccessful build")
    return dict(binary=receipt["binary"], build=b.digest(log), rustc=receipt["rustc"])


def identity(stage, diagnostic):
    suite = b.git(b.SUITE, "rev-parse", "HEAD")
    require(sys.platform == "win32" and suite and
            (diagnostic or b.git(b.SUITE, "status", "--porcelain") == ""), "clean Windows checkout")
    build = build_receipt(stage)
    require(b.capture([str((stage / "coaptic-limit.exe").resolve()), "version"]) == "0.0.10 1152",
            "wrong Coaptic or feature limit")
    return dict(suite=suite, sources=sources(), diagnostic=diagnostic, policy=POLICY, **build,
                candidate=CANDIDATE, compiled=BUILT, os=platform.platform(), python=sys.version,
                python_sha256=b.digest(Path(sys.executable)))


def verify(doc, suite, *, allow_diagnostic=False):
    require(set(doc) == {"suite", "sources", "diagnostic", "policy", "binary", "build", "rustc",
                         "os", "python", "python_sha256", "finished", "row", "result",
                         "candidate", "compiled"}
            and datetime.fromisoformat(doc["finished"]).tzinfo == timezone.utc, "wrong schema")
    require(type(doc["diagnostic"]) is bool and (allow_diagnostic or not doc["diagnostic"])
            and re.fullmatch("[a-f0-9]{40}", suite) and doc["suite"] == suite
            and doc["candidate"] == CANDIDATE and doc["compiled"] == BUILT
            and doc["sources"] == sources()
            and json.dumps(doc["policy"], sort_keys=True) == json.dumps(POLICY, sort_keys=True),
            "different acquisition")
    require(all(re.fullmatch("[a-f0-9]{64}", doc[k]) for k in ("binary", "build", "python_sha256"))
            and doc["rustc"].startswith("rustc 1.99.0 (b940084d7 ")
            and "host: "+POLICY["target"] in doc["rustc"].splitlines()
            and doc["os"].startswith("Windows-") and doc["python"].isprintable(), "wrong host")
    verdict = replay(doc["row"])
    require(json.dumps(doc["result"], sort_keys=True) == json.dumps(verdict, sort_keys=True),
            "changed capacity verdict")
    return verdict


def collect(stage, path, diagnostic):
    failed = path.with_suffix(".incomplete.json")
    require(not path.exists() and not failed.exists(), "choose a fresh output")
    doc = identity(stage, diagnostic)
    try:
        doc["row"] = {}
        doc["result"] = capture((stage/"coaptic-limit.exe").resolve(), doc["row"])
        require(all(doc[k] == v for k, v in identity(stage, diagnostic).items()), "changed input")
        doc["finished"] = datetime.now(timezone.utc).isoformat()
        verify(doc, doc["suite"], allow_diagnostic=diagnostic)
    except Exception as error:
        control.save(failed, dict(doc, interruption=type(error).__name__))
        raise
    control.save(path, doc)
    print(doc["result"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("record", type=Path)
    parser.add_argument("--capture", type=Path)
    parser.add_argument("--diagnostic", action="store_true")
    parser.add_argument("--suite")
    parser.add_argument("--sha256")
    args = parser.parse_args()
    if args.capture:
        collect(args.capture, args.record, args.diagnostic)
    else:
        raw = args.record.read_bytes().replace(b"\r\n", b"\n")
        require(args.suite and args.sha256 == sha256(raw).hexdigest(), "pinned digest and revision")
        print(verify(json.loads(raw), args.suite, allow_diagnostic=args.diagnostic))
