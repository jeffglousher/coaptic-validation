"""Native coap-rs UDP datagram boundaries, distinct from exchange admission."""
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

NS = 1_000_000_000
QUIET = 120_000_000
NORMAL = 25  # 4-byte header, 2-byte token, payload marker and 18 application bytes.
SIZES = (NORMAL, NORMAL, 0, NORMAL, 1499, 1500, 1501, NORMAL, NORMAL)
RUST = b.PEERS / "coap-rs-peer/examples/rs-limit.rs"
FLAGS = ["cargo", "+1.99.0", "build", "--locked", "--offline", "--release", "-p", "coap-rs-peer",
         "--example", "rs-limit", "--config", "profile.release.package.coap.codegen-units=37",
         "--config", "profile.release.package.coap-lite.codegen-units=37",
         "--config", "profile.release.package.coap-rs-peer.codegen-units=37",
         "--message-format=json-render-diagnostics"]
POLICY = dict(
    case="R-CAPACITY", actor="coap-rs", role="client", version="0.29.0",
    rfc=["7252#section-4.6", "7252#section-5.10.1"],
    obligation="Configured implementation boundary, not a universal RFC size limit.",
    profile="Windows IPv4 loopback. One UdpCoAPClient and socket, serial unprotected CON GET /test. "
            "set_transport_retries(1) means one attempt. Default 2 s and 1.5 random factor.",
    source="coap 0.29.0 src/client.rs:73-80, 161-204, 261-296, 344-346. "
           "coap-lite 0.13.3 src/packet.rs:364-371, 644-645, 728-737.",
    procedure="Request sizes 1279,1280,1281 with five Uri-Query values, then a small control. "
              "Next receive 1499,1500,1501-byte piggybacked 2.05 responses, then two small controls. "
              "Datagram lengths include CoAP headers. No socket or client replacement.",
    expected="Exact delivery through each limit. Explicit local InvalidData and no datagram "
             "at TX+1. Native too-large error at RX+1, no prefix delivery. All controls recover. "
             "A receive timeout alone is inconclusive. A truncated result or failed reuse fails.",
    oracle="Independent byte comparison, fresh MID, echoed token, exact body, native errors, "
           "120 ms silence after each attempt, 2 s to request, 4 s native guard, 4.5 s to receipt, 5 s per step, 24 s total.",
    seed="Fresh secret per run, SHAKE256(seed || operation || request), disclosed after exit.",
    limits="Host receive behavior can depend on Winsock. No NSTART, queue, heap, sustained "
           "capacity, independent stack, failure on another platform or ranking inference.",
    tx=1280, rx=1500, sizes=list(SIZES), cargo=FLAGS, target="x86_64-pc-windows-msvc",
    features={"coap": [], "coap_lite": ["default", "lru_time_cache", "std"]},
)


def sources():
    paths = [Path(__file__), RUST, RUST.parent.parent / "Cargo.toml", b.SUITE / "Cargo.lock"]
    paths += [b.HERE / (n + ".py") for n in
              ("benchmark", "wire", "replay", "client_soak", "observe_peer", "stability")]
    return {p.relative_to(b.SUITE.parent).as_posix(): observe.digest(p) for p in paths}


def expected_get(n, mid):
    opts = b""
    if n <= 3:
        # Independent RFC 7252 option encoding. Uri-Path 11 to Uri-Query 15.
        for i, length in enumerate((252, 252, 252, 252, 249+n)):
            opts += bytes([0x4d if i == 0 else 0x0d, length-13]) + b"x"*length
    return wire.request("test", mid=mid, token=n.to_bytes(2, "big"), extra_options=opts)


def response(seed, n, get):
    body = shake_256(seed + bytes([n]) + get).digest(SIZES[n-1]-7)
    return wire.response(wire.ACK, 69, get[2:4], get[4:6], body)


# English Winsock on the pinned host. The cloned error may have lost its code.
# Unknown localizations are inconclusive on that path.
SIZE_MESSAGE = "37b04b78c598ed344ab76dcba4f5b97a4bbb1501acb91c2656e8e92a44ac0c96"


def result(lines, n, body):
    header, *parts = lines
    if header.startswith("ERROR "):
        match = re.fullmatch(fr"ERROR {n} ([A-Za-z]+) (-?\d+) ([0-9a-f]+)", header)
        require(match and not parts, "unexpected native error")
        kind, raw, detail = match.groups()
        text = bytes.fromhex(detail).decode()
        if (kind == "InvalidData" and raw == "0" and
                text == "CoAP error: invalid packet length, consider using BlockHandler"):
            return "encoder refusal"
        if kind == "TimedOut" and raw == "0" and text == "send timeout":
            return "receive timeout"
        # TransportSynchronizer::clone_err preserves the string but may lose raw_os_error.
        if kind == "Uncategorized" and raw in ("0", "10040"):
            if sha256(bytes.fromhex(detail)).hexdigest() == SIZE_MESSAGE:
                return "WSAEMSGSIZE"
            return "unconfirmed transport error"
        return "other native error"
    match = re.fullmatch(fr"RESULT {n} 69 {n:04x} (0|[1-9][0-9]*)", header)
    require(match and n != 3, "wrong status, token or operation")
    length = int(match[1])
    require(0 <= length <= 1500 and len(parts) == (length+767)//768, "incomplete receipt")
    data = bytearray()
    for i, line in enumerate(parts):
        require(line.startswith(f"BODY {n} {i} "), "wrong body association")
        piece = bytes.fromhex(line.split(" ", 3)[3])
        require(len(piece) == min(768, length - len(data))
                and line == f"BODY {n} {i} {piece.hex()}", "incomplete body")
        data.extend(piece)
    if data == body:
        return "exact"
    if len(data) < len(body) and body.startswith(data):
        return "truncated"
    return "corrupt"


def replay(row):
    require(set(row) == {"seed", "commitment", "port", "peer", "steps", "exit", "exit_at", "closed"}
            and type(row["exit"]) is int and row["exit"] == 0 and len(row["steps"]) == len(SIZES),
            "missing boundary case or bad exit")
    require(all(type(n) is int and 0 < n < 65536 for n in (row["port"], row["peer"]))
            and row["port"] != row["peer"], "wrong ports")
    require(isinstance(row["steps"], list) and all(isinstance(s, dict) for s in row["steps"]),
            "expected a sequence of steps")
    seed = bytes.fromhex(row["seed"])
    require(len(seed) == 32 and seed.hex() == row["seed"]
            and sha256(seed).hexdigest() == row["commitment"], "changed seed")
    previous, seen, outcomes = 0, set(), []
    for n, step in enumerate(row["steps"], 1):
        keys = {"command", "start", "lines", "quiet", "end"}
        start, quiet, end = step["start"], step["quiet"], step["end"]
        require(step["command"] == f"GET {n}" and all(type(t) is int for t in (start, quiet, end))
                and previous <= start <= previous + 250_000_000
                and start <= quiet <= end-QUIET and end-start <= 5*NS, "invalid step timing")
        previous, body, receipt_floor = end, b"", start
        if n != 3:
            keys |= {"peer", "get", "rx", "tx", "reply"}
            get = bytes.fromhex(step["get"])
            mid = get[2:4]
            require(type(step["peer"]) is int and step["peer"] == row["peer"]
                    and len(mid) == 2 and mid not in seen and step["get"] == expected_get(n, mid).hex(),
                    "wrong source, request, MID or size")
            seen.add(mid)
            expected = response(seed, n, get)
            require(type(step["rx"]) is type(step["tx"]) is int
                    and start < step["rx"] < step["tx"] < quiet and step["rx"]-start <= 2*NS
                    and step["reply"] == expected.hex(), "wrong response or order")
            body, receipt_floor = expected[7:], step["tx"]
        require(set(step) == keys and 1 <= len(step["lines"]) <= 3, "unexpected event")
        values, last = [], start
        for line in step["lines"]:
            require(set(line) == {"at", "text"} and type(line["at"]) is int
                    and last <= line["at"] <= quiet, "invalid receipt timing")
            values.append(line["text"])
            last = line["at"]
        outcome = result(values, n, body)
        # A stored transport error may be reported before the reference can reply.
        if n in (8, 9) and ("error" in outcome or outcome == "WSAEMSGSIZE"):
            receipt_floor = start
        require(receipt_floor < step["lines"][0]["at"] <= last <= start+4_500_000_000,
                "receipt outside response window")
        if outcome == "receive timeout":
            require(last-start >= 1_900_000_000, "premature timeout")
        outcomes.append(outcome)
    require(type(row["closed"]) is type(row["exit_at"]) is int
            and previous <= row["exit_at"] <= previous+3*NS
            and row["exit_at"] + QUIET <= row["closed"] <= 24*NS,
            "incomplete shutdown or total budget")
    tx = outcomes[:4] == ["exact", "exact", "encoder refusal", "exact"]
    rx = "FAIL"
    if outcomes[4:6] == outcomes[7:9] == ["exact", "exact"]:
        if outcomes[6] == "WSAEMSGSIZE":
            rx = "PASS"
        elif outcomes[6] in ("receive timeout", "unconfirmed transport error"):
            rx = "PARTIAL"
    return dict(status=rx if tx else "FAIL", tx="PASS" if tx else "FAIL", rx=rx,
                outcomes=outcomes, useful=sum(outcomes[i-1]=="exact" for i in (1,2,4,5,6,8,9)),
                recovered=sum(v=="exact" for v in outcomes[7:]))


def capture(exe, row):
    seed = secrets.token_bytes(32)
    row.update(commitment=sha256(seed).hexdigest(), steps=[])
    with ExitStack() as stack:
        sock, proc, stream, _, pump = control.start(stack, [str(exe)])
        row["port"] = sock.getsockname()[1]
        origin = clock()

        def quiet():
            start = clock()
            while (left := start + QUIET - clock()) > 0:
                require(not select.select([sock], [], [], left/NS)[0], "extra datagram")

        for n in range(1, 10):
            require(stream.empty() and not select.select([sock], [], [], 0)[0], "early result")
            step = dict(command=f"GET {n}", start=clock()-origin, lines=[])
            row["steps"].append(step)
            proc.stdin.write((step["command"] + "\n").encode())
            if n != 3:
                get, addr = observe.receive_for(sock, 2*NS)
                require(addr and addr[0] == b.LOOPBACK, "missing loopback request")
                row.setdefault("peer", addr[1])
                step.update(peer=addr[1], get=get.hex(), rx=clock()-origin)
                require(row["peer"] == addr[1] and get == expected_get(n, get[2:4]), "wrong request")
                reply = response(seed, n, get)
                step.update(reply=reply.hex(), tx=clock()-origin)
                require(sock.sendto(reply, addr) == SIZES[n-1], "short write")

            def line():
                at, text = stream.get(timeout=4.5)
                require(re.fullmatch(r"(ERROR|RESULT|BODY) [1-9] [a-zA-Z0-9 -]+", text),
                        "unexpected application output")
                step["lines"].append(dict(at=at-origin, text=text))
                return text

            header = line()
            if header.startswith("RESULT "):
                length = int(header.split()[-1])
                require(0 <= length <= 1500, "impossible length")
                for _ in range((length+767)//768):
                    line()
            step["quiet"] = clock()-origin
            quiet()
            step["end"] = clock()-origin
        proc.stdin.write(b"STOP\n")
        row["exit"] = proc.wait(timeout=2)
        pump.join(1)
        require(not pump.is_alive() and stream.qsize() == 1 and stream.get()[1] == "",
                "extra application output")
        row["exit_at"] = clock()-origin
        quiet()
        row.update(closed=clock()-origin, seed=seed.hex())
    return replay(row)


def build_receipt(stage):
    units = {}
    log = stage / "build.log"
    records = [json.loads(line) for line in log.read_bytes().splitlines() if line.startswith(b"{")]
    receipt = records.pop()
    exe = stage / "rs-limit.exe"
    require(receipt["reason"] == "rs-limit-build" and receipt["command"] == FLAGS
            and receipt["source"] == b.digest(RUST) and receipt["binary"] == b.digest(exe)
            and receipt["lock"] == b.digest(b.SUITE / "Cargo.lock")
            and "host: " + POLICY["target"] in receipt["rustc"].splitlines()
            and receipt["rustc"].startswith("rustc 1.99.0 (b940084d7 "), "wrong build receipt")
    names = {"coap": "#coap@0.29.0", "coap_lite": "#coap-lite@0.13.3",
             "tokio": "#tokio@1.54.1", "rs-limit": "coap-rs-peer#0.1.0"}
    for r in records:
        if r.get("reason") != "compiler-artifact" or r["target"]["name"] not in names:
            continue
        name = r["target"]["name"]
        require(name not in units and r["package_id"].endswith(names[name])
                and r["profile"]["opt_level"] == "3" and not r["profile"]["debug_assertions"],
                "different package or profile")
        if name != "tokio":
            require(r["fresh"] is False and r["features"] == POLICY["features"].get(name, []),
                    "stale or changed features")
        if name == "rs-limit":
            require(Path(r["executable"]).name == exe.name
                    and Path(r["target"]["src_path"]).resolve() == RUST.resolve(), "wrong fixture")
        units[name] = True
    require(set(units) == set(names) and records[-1] == {"reason":"build-finished","success":True},
            "missing build units or unsuccessful build")
    return dict(binary=receipt["binary"], build=b.digest(log), rustc=receipt["rustc"])


def identity(stage, diagnostic):
    suite = b.git(b.SUITE, "rev-parse", "HEAD")
    require(sys.platform == "win32" and suite and
            (diagnostic or b.git(b.SUITE, "status", "--porcelain") == ""), "clean Windows checkout")
    build = build_receipt(stage)
    require(b.capture([str((stage / "rs-limit.exe").resolve()), "version"]) == "0.29.0 0.13.3 1280",
            "wrong coap-rs or feature limit")
    return dict(suite=suite, sources=sources(), diagnostic=diagnostic, policy=POLICY, **build,
                os=platform.platform(), python=sys.version, python_sha256=b.digest(Path(sys.executable)))


def verify(doc, suite, *, allow_diagnostic=False):
    require(set(doc) == {"suite", "sources", "diagnostic", "policy", "binary", "build", "rustc",
                         "os", "python", "python_sha256", "finished", "row", "result"}
            and datetime.fromisoformat(doc["finished"]).tzinfo == timezone.utc, "wrong schema")
    require(type(doc["diagnostic"]) is bool and (allow_diagnostic or not doc["diagnostic"])
            and re.fullmatch("[a-f0-9]{40}", suite) and doc["suite"] == suite
            and doc["sources"] == sources() and doc["policy"] == POLICY, "different acquisition")
    require(all(re.fullmatch("[a-f0-9]{64}", doc[k]) for k in ("binary", "build", "python_sha256"))
            and doc["rustc"].startswith("rustc 1.99.0 (b940084d7 ")
            and "host: "+POLICY["target"] in doc["rustc"].splitlines()
            and doc["os"].startswith("Windows-") and doc["python"].isprintable(), "wrong host")
    verdict = replay(doc["row"])
    require(json.dumps(doc["result"], sort_keys=True) == json.dumps(verdict, sort_keys=True), "changed capacity verdict")
    return verdict


def collect(stage, path, diagnostic):
    failed = path.with_suffix(".incomplete.json")
    require(not path.exists() and not failed.exists(), "choose a fresh output")
    doc = identity(stage, diagnostic)
    try:
        doc["row"] = {}
        doc["result"] = capture((stage/"rs-limit.exe").resolve(), doc["row"])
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
