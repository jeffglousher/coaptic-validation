"""Probe RFC 8974 client boundaries with stock UDP endpoints and an independent origin.

From cross-library/benchmark run python -B token_clients.py NEW.json --capture STAGE.
Use --diagnostic for uncommitted pilots only. Replay with --suite COMMIT --sha256 DIGEST.
The SHA-256 must come from the separate release manifest for an accepted acquisition.
"""
from argparse import ArgumentParser
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
from time import perf_counter_ns as clock

import benchmark as b
import observe_peer as o
from replay import require

ROOT = b.SUITE.parent
LENGTHS = (8, 9, 12, 13, 32, 8)
PLAN = {"coap-rs": (8, 9, 8), "go-coap": LENGTHS, "aiocoap": (None,)}
VERSIONS = {"coap-rs": "0.29.0", "coap-lite": "0.13.3", "go-coap": "3.6.0", "aiocoap": "0.4.16"}
OPEN = {
    "coap-rs": {"lengths": [12, 13, 32], "reason": "Boundary only. coap-lite 0.13.3 "
                "Header::set_token_length stores a bare nibble and asserts above 15."},
    "aiocoap": {"lengths": [8, 9, 12, 13, 32], "reason": "Context owns token selection. "
                "Message(token=...) is deprecated without replacement. Ordinary GET is a control only."},
}
POLICY = dict(
    case="P-EXT-TOKEN", role="client", obligation="Conditional extension",
    rfc=["8974#section-2.1", "8974#section-2.2.2", "7252#section-5.3.1", "7252#section-5.3.2"],
    requirement="Where configured, send the requested token and complete a GET with its exact echo.",
    procedure="Fresh stateful client per request. Preconfigured 32-byte-capable reference on IPv4 "
              "UDP loopback, unprotected CON GET /test. Send 2.05 with echoed token and MID for "
              "every valid request including retries. Explicit tokens contain bytes 01 through length. "
              "Only the Rust and Go public request APIs select token bytes. Each probe gets a fresh "
              "128-bit nonce. A 16-byte SHA-256 prefix binds the response to the nonce, client, "
              "requested length (zero for automatic), both ports and complete request.",
    expected="Exact native result and challenge within three seconds including startup, shutdown "
             "and a post-exit UDP drain. Record typed local "
             "rejection without packets separately from malformed wire and failed completion.",
    limits="No discovery, pair, stateless or performance claim. Ordinary controls cannot prove extended "
           "support. Fresh trailing controls cannot prove same-session recovery. Untested lengths stay open.",
    oracle="token_clients.outcome", deadline_ms=3000, watchdog_ms=5000, max_packets=8,
    plan={k: list(v) for k, v in PLAN.items()}, unexercised=OPEN,
)
GO_DEP = "dep\tgithub.com/plgd-dev/go-coap/v3\tv3.6.0\th1:GczDqDxS2ZKBfaXD4LkCOuJ8WH+1HLJd3igqgtPNeQI="
RUST = {"coap": ("#coap@0.29.0", []), "coap_lite": ("#coap-lite@0.13.3", ["default", "lru_time_cache", "std"]),
        "rs-extended": ("/coap-rs-peer#0.1.0", [])}
PYTHON_FLAGS = "-I -B, simple6, Context-managed token"
ROW_FIELDS = {"client", "length", "control", "port", "nonce", "events", "killed", "ns", "exit",
              "stdout", "stderr_sha256"}


def sources():
    paths = ["cross-library/benchmark/" + p + ".py" for p in
             ("token_clients", "benchmark", "observe_peer", "wire", "replay")]
    paths += ["cross-library/" + p for p in ("Cargo.lock", "Cargo.toml", "peers/aiocoap_peer.py",
              "peers/coap-rs-peer/Cargo.toml", "peers/coap-rs-peer/examples/rs-extended.rs")]
    paths += ["tools/benchmark/peers/go/" + p for p in ("go.mod", "go.sum", "cmd/extended-client/main.go")]
    return {p: o.digest(ROOT / p) for p in paths}


def decode(tx):
    """Return the actual request token, including b'' for TKL 0. None means outside this fixture."""
    if len(tx) < 9 or tx[0] >> 4 != 4 or tx[1] != 1:
        return None
    n, start = tx[0] & 15, 4
    if n == 13:
        n, start = 13 + tx[4], 5
    # TKL 14 starts at length 269, outside this 32-byte profile. TKL 15 is reserved.
    elif n > 13:
        return None
    if n > 32 or tx[start + n:] != b"\xb4test":
        return None
    return tx[start:start + n]


def challenge(row, tx, peer):
    # No caller receives the nonce. Retries of the same request must get identical ACKs.
    data = (bytes.fromhex(row["nonce"]) + row["client"].encode("ascii") + bytes([row["length"] or 0])
            + row["port"].to_bytes(2, "big") + peer.to_bytes(2, "big") + tx)
    return sha256(data).digest()[:16]


def reflect(tx, body):
    if decode(tx) is None:
        return None
    return bytes([tx[0] + 32, 69]) + tx[2:-5] + b"\xff" + body


def outcome(row):
    """Grade only the requested profile. A timeout alone never establishes a missing feature."""
    require(set(row) in (ROW_FIELDS, ROW_FIELDS | {"binary", "result"}), "unexpected probe fields")
    require(isinstance(row["nonce"], str) and re.fullmatch("[0-9a-f]{32}", row["nonce"]),
            "invalid challenge nonce")
    client, n = row["client"], row["length"]
    require((n is None or type(n) is int) and row["control"] is (n is None or n == 8), "wrong control scope")
    require(client in PLAN and n in PLAN[client], "out-of-plan client or token")
    require(type(row["port"]) is int and 0 < row["port"] < 65536 and
            type(row["exit"]) is int and type(row["killed"]) is bool and
            type(row["ns"]) is int and row["ns"] > 0, "invalid process receipt")
    require(not row["killed"] or row["ns"] >= POLICY["watchdog_ms"] * 1_000_000, "premature kill")
    events = row["events"]
    require(isinstance(events, list) and len(events) <= POLICY["max_packets"], "trace too long")
    previous = 0
    for event in events:
        require(set(event) == {"start", "end", "tx", "rx", "peer"}, "unexpected wire fields")
        require(type(event["peer"]) is int and 0 < event["peer"] < 65536 and
                event["peer"] != row["port"] and event["peer"] == events[0]["peer"], "wrong endpoint")
        require(type(event["start"]) is type(event["end"]) is int and
                previous < event["start"] < event["end"] < row["ns"], "invalid wire interval")
        previous = event["end"]
        require(isinstance(event["tx"], str) and len(event["tx"]) <= 4096, "oversized datagram")
        tx = bytes.fromhex(event["tx"])
        require(tx.hex() == event["tx"] == events[0]["tx"], "noncanonical or altered retry")
        body = challenge(row, tx, event["peer"])
        response = reflect(tx, body)
        require(event["rx"] == (response.hex() if response else None), "incorrect ACK")
    receipt = row["stdout"]
    require(type(receipt) is str and len(receipt) <= 256 and
            re.fullmatch("[0-9a-f]{64}", row["stderr_sha256"]), "bad diagnostic")
    clean = row["exit"] == 0 and not row["killed"] and row["stderr_sha256"] == sha256(b"").hexdigest()
    timely = row["ns"] <= POLICY["deadline_ms"] * 1_000_000
    if not events:
        if client == "go-coap" and n > 8 and clean and timely and receipt == "REJECT invalid token length\n":
            return dict(status="NOT IMPLEMENTED", reason="Native UDP endpoint rejected this token length locally")
        return dict(status="BLOCKED", reason="No request or typed local refusal observed")
    actual = decode(bytes.fromhex(events[0]["tx"]))
    if actual is None:
        return dict(status="FAIL", reason="Request outside the declared CON GET profile")
    if n is not None and actual != bytes(range(1, n + 1)):
        return dict(status="FAIL", reason="Endpoint changed the explicitly selected token")
    if not clean or not timely or receipt != f"RESULT 69 {body.hex()}\n":
        return dict(status="FAIL", reason="No timely exact application receipt after matching ACK")
    return dict(status="PASS", reason="Exact GET and echo" if n and n > 8 else "Ordinary control only")


def probe(command, client, n):
    with b.datagram_socket() as sock:
        port = sock.getsockname()[1]
        args = ["benchmark-get", f"{b.LOOPBACK}:{port}", "test"] if n is None else [str(port), str(n)]
        row = dict(client=client, length=n, control=n is None or n == 8, port=port,
                   nonce=secrets.token_hex(16), events=[], killed=False)
        start = clock()
        deadline = start + POLICY["watchdog_ms"] * 1_000_000
        with subprocess.Popen([*command, *args], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE) as proc:
            try:
                # Drain queued datagrams even after a fast native refusal or process exit.
                while True:
                    if clock() >= deadline:
                        row["killed"] = True
                        b.stop(proc)
                        break
                    exited = proc.poll() is not None
                    sock.settimeout(0.01)
                    try:
                        tx, addr = sock.recvfrom(2048)
                    except TimeoutError:
                        if exited:
                            break
                        continue
                    stamp = clock() - start
                    require(addr[0] == b.LOOPBACK and len(row["events"]) < POLICY["max_packets"],
                            "unexpected traffic")
                    rx = reflect(tx, challenge(row, tx, addr[1]))
                    if rx:
                        require(sock.sendto(rx, addr) == len(rx), "short write")
                    row["events"].append(dict(tx=tx.hex(), rx=rx.hex() if rx else None, peer=addr[1],
                                              start=stamp, end=clock() - start))
                out, err = proc.communicate(timeout=1)
            finally:
                b.stop(proc)
        # Retain raw packet bytes and bounded fixture output. Arbitrary stderr may contain local paths.
        row.update(ns=clock() - start, exit=proc.returncode, stderr_sha256=sha256(err).hexdigest(),
                   stdout=out.decode("ascii").replace("\r\n", "\n"))
        row["result"] = outcome(row)
        return row


def build_info(path, source):
    log = path.parent / "build.log"
    lines = log.read_text(encoding="utf-8-sig").splitlines()
    binary = b.digest(path)
    require(lines.count(f"Executable SHA256 {binary}") == 1 and lines.count(f"Source SHA256 {source}") == 1,
            "binary or source differs from build receipt")
    def field(prefix):
        values = [line.removeprefix(prefix) for line in lines if line.startswith(prefix)]
        require(len(values) == 1 and values[0].strip(), "missing or duplicate build field")
        return values[0]
    if path.stem == "rs-extended":
        units = dict(RUST)
        for line in lines:
            if not line.startswith("{"):
                continue
            item = json.loads(line)
            if item["reason"] != "compiler-artifact" or item["target"]["name"] not in RUST:
                continue
            suffix, features = units.pop(item["target"]["name"])
            require(item["package_id"].endswith(suffix) and item["features"] == features and
                    item["fresh"] is False and item["profile"]["opt_level"] == "3", "Rust build differs")
        require(not units, "missing Rust artifacts")
    else:
        require(GO_DEP in [line.strip() for line in lines] and
                not any(line.lstrip().startswith("=>") for line in lines), "unexpected Go dependency")
    return dict(binary=binary, build=b.digest(log), toolchain=field("toolchain "), flags=field("Flags: "))


def check_python():
    # Isolated mode excludes user paths. Verify the package the adapter will actually import.
    isolated = b.capture([sys.executable, "-I", "-B", "-c", "import aiocoap;print(aiocoap.__file__)"])
    expected = o.metadata.distribution("aiocoap").locate_file("aiocoap/__init__.py")
    require(Path(isolated).samefile(expected), "different isolated aiocoap distribution")


def identity(stage, diagnostic):
    info = o.identity()
    check_python()
    paths = sources()
    require(diagnostic or (not info["dirty"] and b.git(ROOT, "status", "--porcelain", "--", *paths) == ""),
            "dirty sources")
    ext = ".exe" if os.name == "nt" else ""
    commands = {"coap-rs": [stage / "rust" / ("rs-extended" + ext)],
                "go-coap": [stage / "go" / ("extended-client" + ext)],
                "aiocoap": [sys.executable, "-I", "-B", b.PEERS / "aiocoap_peer.py"]}
    programs = {
        "coap-rs": build_info(commands["coap-rs"][0], paths["cross-library/peers/coap-rs-peer/examples/rs-extended.rs"]),
        "go-coap": build_info(commands["go-coap"][0], paths["tools/benchmark/peers/go/cmd/extended-client/main.go"]),
    }
    programs["aiocoap"] = dict(binary=info["package_sha256"], flags=PYTHON_FLAGS,
                                interpreter=info["executable_sha256"], toolchain=info["python"])
    return commands, dict(suite=info["suite"], diagnostic=diagnostic, os=info["os"], target=info["target"],
                          policy=POLICY, sources=paths, versions=VERSIONS, programs=programs)


def verify(doc, suite, *, diagnostic=False):
    require(set(doc) == {"suite", "diagnostic", "os", "target", "policy", "sources", "versions",
                         "programs", "rows", "finished"}, "unexpected capture fields")
    require(doc["suite"] == suite and re.fullmatch("[a-f0-9]{40}", suite) and doc["diagnostic"] is diagnostic
            and doc["policy"] == POLICY and doc["sources"] == sources() and doc["versions"] == VERSIONS,
            "changed source, profile or release eligibility")
    programs = doc["programs"]
    require(set(programs) == set(PLAN) and programs["aiocoap"]["binary"] == o.PACKAGE_SHA256 and
            len({p["binary"] for p in programs.values()}) == len(PLAN), "unexpected peer set")
    require(programs["aiocoap"]["flags"] == PYTHON_FLAGS, "unexpected Python transport or flags")
    for name, p in programs.items():
        artifact = "interpreter" if name == "aiocoap" else "build"
        require(set(p) == {"binary", artifact, "toolchain", "flags"} and
                re.fullmatch("[a-f0-9]{64}", p["binary"]) and
                re.fullmatch("[a-f0-9]{64}", p[artifact]) and
                p["toolchain"].strip() and p["flags"].strip(), "invalid program identity")
    require(doc["target"].strip() and doc["os"].strip() and datetime.fromisoformat(doc["finished"]).tzinfo,
            "missing platform or date")
    require([(r["client"], r["length"]) for r in doc["rows"]] ==
            [(key, n) for key, lengths in PLAN.items() for n in lengths], "missing client trial")
    results = {}
    seen, nonces = set(), set()
    for row in doc["rows"]:
        require(set(row) == ROW_FIELDS | {"binary", "result"}, "missing or extra trial fields")
        require(row["nonce"] not in nonces, "reused challenge nonce")
        nonces.add(row["nonce"])
        name, n = row["client"], row["length"]
        require(row["binary"] == programs[name]["binary"] and row["result"] == outcome(row),
                "wrong binary or verdict")
        if row["events"]:
            key = (row["port"], row["events"][0]["peer"], row["events"][0]["tx"])
            require(key not in seen, "reused exchange")
            seen.add(key)
        results.setdefault(name, []).append(dict(length=n, control=row["control"], status=row["result"]["status"]))
    return results


def collect(stage, path, diagnostic=False):
    require(not path.exists(), "choose a fresh record")
    commands, fixed = identity(stage, diagnostic)
    rows = []
    for name, lengths in PLAN.items():
        for n in lengths:
            row = probe(commands[name], name, n)
            row["binary"] = fixed["programs"][name]["binary"]
            rows.append(row)
            print(name, n, row["result"], flush=True)
    require(identity(stage, diagnostic) == (commands, fixed), "inputs changed during capture")
    doc = dict(**fixed, rows=rows, finished=datetime.now(timezone.utc).isoformat())
    verify(doc, doc["suite"], diagnostic=diagnostic)
    with path.open("x", encoding="utf8", newline="\n") as out:
        json.dump(doc, out, indent=2, allow_nan=False)
        out.write("\n")
    print(o.digest(path))


def replay(path, suite, digest):
    raw = path.read_bytes().replace(b"\r\n", b"\n")
    require(sha256(raw).hexdigest() == digest, "substituted acquisition")
    return verify(json.loads(raw), suite)


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("record", type=Path)
    parser.add_argument("--capture", type=Path)
    parser.add_argument("--diagnostic", action="store_true")
    parser.add_argument("--suite")
    parser.add_argument("--sha256")
    args = parser.parse_args()
    if args.capture and not (args.suite or args.sha256):
        collect(args.capture, args.record, args.diagnostic)
    elif not args.capture and args.suite and args.sha256 and not args.diagnostic:
        print(replay(args.record, args.suite, args.sha256))
    else:
        parser.error("use --capture [--diagnostic] or replay with --suite and --sha256")
