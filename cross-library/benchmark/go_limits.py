"""Client R-CAPACITY. Hold two native Go requests open across separate responses."""
import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
from hashlib import sha256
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

POLICY = dict(
    case="R-CAPACITY", actor="go-coap", role="client", version="3.6.0",
    rfc=["7252#section-4.7", "7252#section-5.2.2", "7252#section-5.3.2"],
    obligation="Configured resource contract, native Go request queues",
    profile="Unprotected CON GET on one IPv4 loopback UDP connection, NSTART 1, "
            "WithLimitClientParallelRequest(2), WithLimitClientEndpointParallelRequest(2). "
            "Native SZX64 blockwise enabled, all responses single datagram.",
    procedure="Admit two /test requests, each followed by Empty ACK. Hold both separate replies. "
              "Probe /test and /other sequentially with 400 ms contexts, then complete B before A. "
              "Repeat two pending requests after release and complete a final /other.",
    expected="Five CON GETs, five separate CON 2.05 deliveries with exact ACKs and receipts. "
             "The first timeout must identify the Uri-Path queue and the next the connection limit. "
             "No probe packet, 120 ms quiet after each timeout and after exit.",
    oracle="Native error branch and context deadline, port continuity, raw UDP and stdout trace. "
           "Per-event 2 s and overall 7 s. Require 390 to 1200 ms native waits within "
           "the enclosing monotonic command-to-receipt intervals, allowing 10 ms clock tolerance.",
    seed="Private run-local 16-byte challenge seed. ACK bodies derived from index and request.",
    limits="A queued operation expiring is distinct from immediate refusal. This checks admission "
           "and reuse on two paths only. No heap, sustained fairness or ranking claim.",
    toolchain="go1.26.9 windows/amd64, -mod=readonly -trimpath, GOWORK=off, CGO_ENABLED=1")
ROOT = b.SUITE.parent
GO = b.TOOLS / "go"
QUIET = 120_000_000
LIMIT = 2_000_000_000


def sources():
    paths = [Path(__file__), GO/"cmd/limit-client/main.go", GO/"go.mod", GO/"go.sum"]
    paths.extend(b.HERE/(name+".py") for name in
                 ("benchmark","wire","replay","observe_peer","client_soak","stability"))
    return {p.relative_to(ROOT).as_posix(): observe.digest(p) for p in paths}


def exercise(step, seed):
    active, seen_mid, seen_token, waits = {}, set(), set(), {}
    def distinct(token):
        require(re.fullmatch("[a-f0-9]{16}", token) and token not in seen_token, "token reuse")
        seen_token.add(token)

    def begin(n):
        issued = step("cmd", f"GET {n}")
        event = step("rx")
        require(event["end"]-issued["start"] <= LIMIT, "late transmission")
        raw = bytes.fromhex(event["value"])
        req = wire.decode(raw)
        path = b"other" if n == 7 else b"test"
        require(req.type == wire.CON and req.code == 1 and not req.body and
                req.options == [(11,path)] and req.mid not in seen_mid, "wrong GET or reused MID")
        seen_mid.add(req.mid)
        distinct(req.token.hex())
        active[n] = (req.token, sha256(seed+bytes([n])+raw).digest()[:16])
        step("tx", wire.header(wire.ACK, 0, req.mid).hex())

    def finish(n):
        token, body = active.pop(n)
        mid = (0x7b00+n).to_bytes(2, "big")
        sent = step("tx", wire.response(wire.CON, 69, mid, token, body).hex())
        ack = step("rx", wire.header(wire.ACK, 0, mid).hex())
        require(ack["end"]-sent["start"] <= LIMIT, "late ACK")
        delivered = step("app", f"RESULT {n} 69 {token.hex()} {body.hex()}")
        require(0 < delivered["received"]-sent["start"] <= LIMIT, "response timing")

    for n in (1, 2):
        begin(n)
    for n, name in ((3, "endpoint"), (4, "client")):
        start = step("cmd", f"GET {n}")["start"]
        line = step("app")
        match = re.fullmatch(rf"TIMEOUT {n} {name} ([a-f0-9]{{16}}) ([1-9][0-9]{{0,6}})",line["value"])
        require(match, "wrong native queue response")
        distinct(match[1])
        waits[name] = us = int(match[2])
        require(390000 <= us <= 1200000 and us*1000-10_000_000 <= line["received"]-start <= LIMIT,
                "queue time outside observation")
        step("quiet")
    for pair in ((2,1),(6,5),(7,)):
        if pair[0] != 2:
            for n in reversed(pair):
                begin(n)
        for n in pair:
            finish(n)
    step("cmd", "STOP")
    step("exit", "0")
    step("quiet")
    return dict(status="PASS", completions=len(seen_mid), deadline_us=waits,
                queued_timeouts=len(waits), immediate_refusals=0, reused=3)


def replay(row):
    require(set(row) == {"port","peer","trace","seed","commitment"} and
            all(type(p) is int and 0 < p < 65536 for p in (row["port"],row["peer"]))
            and row["peer"] != row["port"], "invalid ports")
    seed = bytes.fromhex(row["seed"])
    require(len(seed)==16 and row["commitment"] == sha256(seed).hexdigest(), "wrong seed")
    require(isinstance(row["trace"],list) and all(type(e) is dict for e in row["trace"]),
            "unexpected event")
    events, previous = iter(row["trace"]), 0

    def step(action, value=None):
        nonlocal previous
        event = next(events,None)
        keys = {"start","end","action","value"}
        if action in ("rx","tx"):
            keys.add("peer")
        if action == "app":
            keys.add("received")
        require(event and set(event)==keys and event["action"]==action and
                (value is None or event["value"]==value), "wrong event or value")
        start, end = event["start"], event["end"]
        require(type(start) is type(end) is int and previous <= start < end <= 7_000_000_000
                and end-previous <= LIMIT, "invalid event budget")
        previous = end
        if action in ("rx","tx"):
            require(type(event["peer"]) is int and event["peer"] == row["peer"] and
                    bytes.fromhex(event["value"]).hex() == event["value"], "changed socket or wire")
        if action == "app":
            require(type(event["received"]) is int and 0 <= event["received"] <= end,
                    "invalid receipt timestamp")
        if action == "quiet":
            require(end-start>=QUIET and event["value"] is None, "missing quiet interval")
        return event
    verdict = exercise(step,seed)
    require(next(events,None) is None, "trailing event")
    return verdict


def capture(exe, row):
    seed = secrets.token_bytes(16)
    row.update(commitment=sha256(seed).hexdigest(), seed=seed.hex(), trace=[])
    with ExitStack() as stack:
        sock, process, lines, _, pump = control.start(stack,[str(exe)])
        row["port"] = sock.getsockname()[1]
        origin = clock()

        def step(action, expected=None):
            start = clock()-origin
            event = dict(action=action, start=start, value=expected)
            if action == "cmd":
                require(not select.select([sock],[],[],0)[0] and lines.empty(), "unexpected early result")
                process.stdin.write((expected+"\n").encode("ascii"))
            elif action == "tx":
                raw = bytes.fromhex(expected)
                event["peer"] = row["peer"]
                require(sock.sendto(raw,(b.LOOPBACK,row["peer"])) == len(raw), "short transmission")
            elif action == "rx":
                raw, address = observe.receive_for(sock,LIMIT)
                require(address and address[0] == b.LOOPBACK,"missing loopback packet")
                row.setdefault("peer",address[1])
                event.update(value=raw.hex(), peer=address[1])
            elif action == "app":
                at, value = lines.get(timeout=2)
                if not re.fullmatch(r"(TIMEOUT [1-7] (endpoint|client) [a-f0-9]{16} [0-9]{1,9}"
                                    r"|RESULT [1-7] [0-9]{1,3} [a-f0-9]{16} [a-f0-9]{0,32})",value):
                    row["diagnostic_sha256"] = sha256(value.encode()).hexdigest()
                    raise ValueError("unexpected diagnostic")
                event.update(value=value, received=at-origin)
            elif action == "quiet":
                while (left:=origin+start+QUIET-clock())>0:
                    require(not select.select([sock],[],[],left/1e9)[0],"extra datagram")
            elif action == "exit":
                event["value"] = str(process.wait(timeout=2))
                pump.join(1)
                require(not pump.is_alive() and lines.qsize()==1 and lines.get()[1]=="","trailing output")
            else:
                raise ValueError(action)
            event["end"] = clock()-origin
            row["trace"].append(event)
            require(expected is None or expected == event["value"],"unexpected response")
            return event
        result = exercise(step,seed)
    require(replay(row)==result, "replay disagreement")
    return result


def identity(stage, diagnostic):
    exe = stage/"limit-client.exe"
    version = b.capture([str(exe),"version"])
    require(version == POLICY["version"],"unexpected module")
    text = (stage/"build.log").read_text(encoding="utf-8-sig")
    lines = [line.strip() for line in text.splitlines()]
    dep = "dep\tgithub.com/plgd-dev/go-coap/v3\tv3.6.0\th1:GczDqDxS2ZKBfaXD4LkCOuJ8WH+1HLJd3igqgtPNeQI="
    expected = [dep, "path\tcoaptic-benchmark-peer/cmd/limit-client", "limit-client.exe: go1.26.9",
                "toolchain go version go1.26.9 windows/amd64",
                "Flags: go build -mod=readonly -trimpath -o limit-client.exe ./cmd/limit-client",
                "Executable SHA256 "+b.digest(exe),
                "Source SHA256 "+observe.digest(GO/"cmd/limit-client/main.go"),
                "build\t-trimpath=true", "build\tCGO_ENABLED=1",
                "build\tGOARCH=amd64", "build\tGOOS=windows"]
    require(all(lines.count(line)==1 for line in expected) and
            not any(line.startswith("=>") for line in lines), "unverified Go build")
    suite = b.git(ROOT, "rev-parse", "HEAD")
    require(suite and (diagnostic or b.git(ROOT,"status","--porcelain") == ""), "dirty checkout")
    return dict(suite=suite, policy=POLICY, diagnostic=diagnostic, sources=sources(),
                binary=b.digest(exe), build=observe.digest(stage/"build.log"), version=version,
                os=platform.platform(), python=sys.version, python_sha256=b.digest(Path(sys.executable)))


def verify(doc, suite):
    fields = {"suite","policy","diagnostic","sources","binary","build","version","os","python",
              "python_sha256","row","result","finished"}
    require(set(doc)==fields and datetime.fromisoformat(doc["finished"]).tzinfo==timezone.utc and
            all(isinstance(doc[k],str) and 1<=len(doc[k])<=200 and doc[k].isprintable()
                for k in ("os","python")), "incomplete build or capture identity")
    # Apply stricter timing checks to the original, separately pinned collector too.
    expected = sources()
    if suite == "bc4c7270ee87176664ab7a9b50ea2713ce3a19f7":
        expected["cross-library/benchmark/go_limits.py"] = "e13dc4aa7ec2fa5d26a3b0376751a3b01a411df4eb085edcc7f4a5864e22b4d8"
    require(doc["os"].startswith("Windows-") and doc["suite"] == suite and re.fullmatch("[a-f0-9]{40}",suite) and
            doc["policy"] == POLICY and doc["version"] == POLICY["version"] and
            doc["sources"] == expected and doc["diagnostic"] is False, "unsupported acquisition")
    for key in ("binary","build","python_sha256"):
        require(re.fullmatch("[a-f0-9]{64}",doc[key]),"bad digest")
    result = replay(doc["row"])
    require(json.dumps(result,sort_keys=True) == json.dumps(doc["result"],sort_keys=True), "changed verdict")
    return result


def collect(stage, path, diagnostic):
    failed = path.with_suffix(".incomplete.json")
    require(not path.exists() and not failed.exists(),"choose a fresh output")
    report = identity(stage, diagnostic)
    row = report["row"] = {}
    try:
        report["result"] = capture(stage/"limit-client.exe",row)
        for key, value in identity(stage,diagnostic).items():
            require(report[key] == value,"changed identity")
        report["finished"] = datetime.now(timezone.utc).isoformat()
        if not diagnostic:
            verify(report,report["suite"])
    except Exception as exc:
        control.save(failed, dict(**report, interruption=type(exc).__name__))
        raise
    control.save(path, report)
    print(report["result"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("record",type=Path)
    parser.add_argument("--capture",type=Path)
    parser.add_argument("--suite")
    parser.add_argument("--sha256")
    parser.add_argument("--diagnostic",action="store_true")
    args = parser.parse_args()
    if args.capture:
        collect(args.capture, args.record, args.diagnostic)
    else:
        raw = args.record.read_bytes().replace(b"\r\n", b"\n")
        require(args.suite and args.sha256==sha256(raw).hexdigest() and not args.diagnostic,
                "supply the separately pinned release digest and revision")
        print(verify(json.loads(raw),args.suite))
