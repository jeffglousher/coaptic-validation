"""Separate RFC 7959 §2.4 receiver experiment using the pinned December servers."""
import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import platform
import sys
import time

import benchmark as b
from audit_release import load_archive
from replay import require
import wire

POLICY = dict(
    id="P-BLOCK2-RECEIVER-M", rfc="7959#section-2.4", role="server",
    obligation="Ignore the M bit in a Block2 request on reception.",
    applicability="Selected unprotected UDP origin servers supporting 64-byte Block2 GET.",
    topology="IPv4 loopback. One server and socket per arm. Serial CON GET /large.",
    procedure="Control then M set only on block 1. 16 x 64 bytes. One attempt per block.",
    expected="Both arms return matching piggybacked 2.05 replies, correct offsets and exact body.",
    oracle="Check each ACK, token, MID, code, Block2 tuple, metadata and immutable body.",
    limits="Two-second fixture deadline. One pair per build. No loss, ranking or client grade.",
    timeout_ms=2000,
)


def request(n, probe):
    return wire.request("large", mid=(0x1240+n).to_bytes(2, "big"),
                        token=(0x3a80+n).to_bytes(2, "big"),
                        extra_options=wire.block2_option(n, probe and n == 1, 2, previous=11))


def check_reply(raw, n, seen):
    msg = wire.decode(raw)
    wire.check(msg.type == wire.ACK and msg.code == 69 and
               int.from_bytes(msg.mid, "big") == 0x1240+n and len(msg.token) == 2 and
               int.from_bytes(msg.token, "big") == 0x3a80+n, "response identity or code")
    wire.check(msg.block2_fields == (n, n < 15, 2), "response block fields")
    wire.check(msg.body == wire.LARGE_BODY[64*n:64*(n+1)], "response bytes")
    opts = dict(msg.options)
    wire.check(tuple(opts) in ((4, 12, 23), (4, 12, 23, 28)) and opts[12] == b"*"
               and (28 not in opts or opts[28] == b"\x04\x00"), "fixture metadata")
    b.check_metadata(msg, seen)


def grade(arm, probe):
    events = arm["events"]
    require(1 <= len(events) <= 16, "event count")
    seen = {}
    for n, event in enumerate(events):
        # Reconstruct with literal fields, independently of the sender.
        canonical = (b"\x42\x01" + (0x1240+n).to_bytes(2, "big")
                     + (0x3a80+n).to_bytes(2, "big") + b"\xb5large\xc1"
                     + bytes([0x1a if probe and n == 1 else n * 16 + 2]))
        require(event["tx"] == canonical.hex() and type(event["ns"]) is int and event["ns"] > 0,
                "wrong request schedule or interval")
        if event["rx"] is None:
            require(len(events) == n+1 and event["ns"] >= POLICY["timeout_ms"]*1_000_000,
                    "unconfirmed timeout")
            return "FAIL", f"timeout on block {n}"
        try:
            check_reply(bytes.fromhex(event["rx"]), n, seen)
        except wire.Mismatch as exc:
            require(len(events) == n+1, "extra work after mismatch")
            return "FAIL", f"block {n} failed {exc}"
        if event["ns"] > POLICY["timeout_ms"]*1_000_000:
            require(len(events) == n+1, "extra work after deadline")
            return "FAIL", f"late block {n}"
    require(len(events) == 16, "partial body")
    return "PASS", "1024 bytes verified"


def arm(command, probe):
    events, seen = [], {}
    obs = {}
    with b.server(command, obs) as port, b.datagram_socket() as sock:
        peer = (b.LOOPBACK, port)
        sock.settimeout(POLICY["timeout_ms"]/1000)
        for n in range(16):
            data = request(n, probe)
            start = time.monotonic_ns()
            sock.sendto(data, peer)
            try:
                raw, source = sock.recvfrom(65535)
            except TimeoutError:
                events.append(dict(tx=data.hex(), ns=time.monotonic_ns()-start, rx=None))
                break
            elapsed = time.monotonic_ns()-start
            require(source == peer, "unrelated sender")
            events.append(dict(tx=data.hex(), ns=elapsed, rx=raw.hex()))
            if elapsed > POLICY["timeout_ms"]*1_000_000:
                break
            try:
                check_reply(raw, n, seen)
            except wire.Mismatch:
                break
    require(not obs, "review server diagnostic locally")
    data = dict(probe=probe, events=events)
    data["status"], data["reason"] = grade(data, probe)
    return data


def inputs(base):
    trial = base["udp_features"]
    old = base["five_server"]["inputs"]
    hashes = dict(old["hashes"], candidate=trial["hashes"]["candidate"])
    peers = base["candidate_common"]["implementations"]
    return dict(hashes=hashes, baseline=old["core"], candidate=trial["versions"]["core"],
                versions={k: peers[k]["observed_version"] for k in old["hashes"]},
                adapter=peers["aiocoap"]["bundled_adapter_source_sha256"],
                sources={name: sha256((b.HERE/name).read_bytes().replace(b"\r\n", b"\n")).hexdigest()
                         for name in ("block2_receiver.py", "benchmark.py", "wire.py")})


def verify(record, base):
    expected = inputs(base)
    require(record["inputs"] == expected and record["policy"] == POLICY,
            "wrong binary set or policy")
    require([row["name"] for row in record["rows"]] == list(expected["hashes"]), "missing server")
    for row in record["rows"]:
        require(len(row["arms"]) == 2, "missing receiver arm")
        for i, data in enumerate(row["arms"]):
            require(data["probe"] is bool(i) and grade(data, bool(i)) == (data["status"], data["reason"]),
                    "wrong arm or result")
        require(row["status"] == verdict(row["arms"]), "wrong receiver grade")


def verdict(arms):
    if arms[0]["status"] != "PASS":
        return "BLOCKED"
    if len(arms[1]["events"]) < 2:
        return "PARTIAL"
    return arms[1]["status"]


def capture(rust, native, candidate, base):
    suite = b.git(b.SUITE, "rev-parse", "HEAD")
    require(suite and b.git(b.SUITE, "status", "--porcelain") == "", "use a clean suite")
    expected = inputs(base)
    commands = {"coaptic": [rust/"coaptic-udp.exe"], "libcoap": [native/"common-libcoap.exe"],
                "go-coap": [native/"common-coap.exe"], "coap-rs": [rust/"fixed-rs.exe"],
                "aiocoap": [Path(sys.executable), b.PEERS/"aiocoap_peer.py"],
                "candidate": [candidate/"coaptic-udp.exe"]}

    def check_files():
        require({k: b.digest(cmd[0]) for k, cmd in commands.items()} == expected["hashes"]
                and b.digest(commands["aiocoap"][1]) == expected["adapter"]
                and b.package_version("aiocoap") == "0.4.16", "retained executable mismatch")

    check_files()
    rows = []
    for name in expected["hashes"]:
        arms = [arm([str(p) for p in commands[name]], probe) for probe in (False, True)]
        rows.append(dict(name=name, arms=arms, status=verdict(arms)))
    check_files()
    require(b.git(b.SUITE, "status", "--porcelain") == "" and b.git(b.SUITE, "rev-parse", "HEAD") == suite,
            "suite changed during test")
    return dict(inputs=expected, policy=POLICY, suite=suite, os=platform.platform(), python=sys.version,
                finished=datetime.now(timezone.utc).isoformat(), rows=rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path)
    parser.add_argument("--capture", nargs=3, type=Path, metavar=("RUST", "NATIVE", "CANDIDATE"))
    args = parser.parse_args()
    base = load_archive()
    if args.capture:
        require(not args.path.exists(), "select a new output")
        data = capture(*args.capture, base)
        verify(data, base)
        with args.path.open("x", encoding="utf8", newline="\n") as output:
            json.dump(data, output, indent=2)
            output.write("\n")
    else:
        data = json.loads(args.path.read_bytes())
        verify(data, base)
    for row in data["rows"]:
        print(row["name"], row["status"], *(a["reason"] for a in row["arms"]))


if __name__ == "__main__":
    main()
