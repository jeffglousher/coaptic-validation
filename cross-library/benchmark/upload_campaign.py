"""Reproduce the Block1 matrix and independent Request-Tag isolation controls."""
from argparse import ArgumentParser
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import platform
import subprocess
import sys
import time

import benchmark as b
import upload_matrix as u
from replay import require
import wire

TAG = dict(case="P-REQUEST-TAG", role="server", rfc=["9175#section-3.3", "7959#section-2.5",
           "7959#section-2.9.2"], obligation="Never combine operations with distinct Request-Tag lists.",
           procedure="Send a 15-block prefix tagged A. Submit its missing final block under tag B. "
                     "Then finish A, then send a complete C on the same socket. Probe counts at each boundary.",
           expected="No effect from B. Require 4.08 for the incomplete operation, or record bounded "
                    "capacity refusal separately. A and fresh C each apply once. Counts 0,0,1,2.",
           limits="Repeat with fresh tokens and with one stable PUT token. Two seconds after sending B, including separate ACKs. Does not establish concurrent full transfers or tagged client reuse.",
           oracle="upload_campaign.tag_grade")
SOURCE = [
    "cross-library/benchmark/"+k for k in
    ("upload_matrix.py", "upload_campaign.py", "upload_trace.py", "wire.py", "benchmark.py")
] + [
    "cross-library/peers/"+k for k in
    ("upload-libcoap.c", "upload-c/CMakeLists.txt", "upload_aiocoap.py",
     "coaptic-udp/examples/coaptic-upload.rs", "coap-rs-peer/examples/rs-upload.rs",
     "coaptic-udp/Cargo.toml", "coap-rs-peer/Cargo.toml")
] + ["cross-library/Cargo.lock", "cross-library/Cargo.toml", "tools/interop/run.py",
     "tools/benchmark/peers/go/cmd/upload-coap/main.go", "tools/benchmark/peers/go/go.mod",
     "tools/benchmark/peers/go/go.sum", "tools/benchmark/peers/libcoap/CMakeLists.txt"]


def sources():
    return {name: sha256((b.SUITE.parent/name).read_bytes().replace(b"\r\n", b"\n")).hexdigest()
            for name in SOURCE}


def tag_plan(stable):
    """The same source port and resource are used for A, B and C."""
    def part(n, key, mid):
        options = [(11, b"sink"), (12, b"*"), (27, bytes([16*n + (10 if n < 15 else 2)])), (292, key)]
        token = b"\xca\x11" if stable else mid.to_bytes(2, "big")
        return u.coap_message(3, mid, token, options, u.BODY[64*n:64*n+64])
    yield "before", u.probe(0), 69, b"0"
    for n in range(15):
        yield "A", part(n, b"A", 10+n), 95, b""
    yield "B", part(15, b"B", 30), 136, None
    yield "after B", u.probe(1), 69, b"0"
    yield "A", part(15, b"A", 31), 68, b"stored"
    yield "after A", u.probe(2), 69, b"1"
    for n in range(16):
        yield "C", part(n, b"C", 40+n), 95 if n < 15 else 68, b"" if n < 15 else b"stored"
    yield "after C", u.probe(3), 69, b"2"


def tag_grade(events, stable):
    issues, counts, refusal, mismatches = [], [], None, []
    for i, (event, (name, tx, code, body)) in enumerate(zip(events, tag_plan(stable), strict=True)):
        require(event["tx"] == tx.hex() and type(event["ns"]) is int and event["ns"] > 0,
                "tag schedule")
        try:
            if "empty" in event:
                require(name == "B" and bytes.fromhex(event["empty"]) == b"\x60\x00" + tx[2:4], "bad ACK")
                wire.check(event["rx"] is not None, "no final response to separate ACK")
                wire.check(event["ns"] <= u.POLICY["deadline_ms"]*1_000_000, "late separate response")
                msg = wire.decode(bytes.fromhex(event["rx"]), block1_response=True)
                wire.check(msg.type in (wire.CON, wire.NON) and msg.token == tx[4:6], "separate response")
                if msg.type == wire.CON:
                    require(event["ack"] == (b"\x60\x00"+msg.mid).hex(), "missed separate ACK")
            else:
                msg = u.reply(event, tx)
            if name == "B":
                refusal = msg.code
                if refusal == 163:
                    continue
            if code == 69:
                counts.append(msg.body.hex())
            wire.check(msg.code == code, f"response {msg.code}, expected {code}")
            wire.check(body is None or msg.body == body, "unexpected response payload or effect")
            if code == 95:
                opt = dict(msg.options).get(27)
                if opt is None or wire.decode_block2(opt) != u.request(tx)[4:7]:
                    mismatches.append(i)
        except wire.Mismatch as exc:
            issues.append([i, name, str(exc)])
    # Keep atomic signaling failures in P-BLOCK1. Tag isolation tests operation identity.
    status = "FAIL" if issues else "PARTIAL" if refusal == 163 else "PASS"
    return dict(status=status, issues=issues, counts_hex=counts, wrong_tag_response=refusal,
                atomic_signal_mismatches=mismatches)


def tag_live(command, stable):
    with b.server(command, {}, mode="serve") as port, b.datagram_socket() as sock:
        sock.connect((b.LOOPBACK, port))
        sock.settimeout(u.POLICY["deadline_ms"]/1000)
        events = []
        for name, tx, _, _ in tag_plan(stable):
            start = time.perf_counter_ns()
            event = u.exchange(sock, tx)
            if name == "B" and event["rx"] == (b"\x60\x00"+tx[2:4]).hex():
                event.update(empty=event["rx"], rx=None)
                while (left := 2_000_000_000 - (time.perf_counter_ns()-start)) > 0:
                    sock.settimeout(left/1e9)
                    try:
                        data = sock.recv(65535)
                    except TimeoutError:
                        continue
                    event["rx"] = data.hex()
                    if len(data) >= 4 and data[0] >> 4 == 4:
                        ack = b"\x60\x00"+data[2:4]
                        sock.send(ack)
                        event["ack"] = ack.hex()
                    break
                event["ns"] = time.perf_counter_ns()-start
                sock.settimeout(u.POLICY["deadline_ms"]/1000)
            events.append(event)
    return dict(events=events, result=tag_grade(events, stable))


def rust_receipt(root):
    rows = [json.loads(line) for line in (root/"build.log").read_text(encoding="utf-8-sig").splitlines()
            if line.startswith("{")]
    require(rows[-1] == {"reason": "build-finished", "success": True}, "incomplete Cargo log")
    result = {}
    for row in rows:
        if row["reason"] != "compiler-artifact":
            continue
        name = row["target"]["name"]
        if name not in ("coap", "coaptic", "coaptic-upload", "rs-upload"):
            continue
        require(name not in result and row["fresh"] is False and row["profile"]["opt_level"] == "3",
                "cached or wrong Rust build")
        result[name] = dict(fresh=row["fresh"], features=row["features"], profile=row["profile"])
        if row["executable"]:
            binary = root/Path(row["executable"]).name
            require(b.digest(binary) == b.digest(Path(row["executable"])), "changed staged example")
            result[name]["sha256"] = b.digest(binary)
    require(len(result) == 4, "missing receipt")
    return result


def pair_hashes(row, hashes):
    return {k: hashes[k] for k in (row["client"], row["server"]) if k != u.ORIGIN}


def verify(data):
    hashes = data["hashes"]
    require(data["policy"] == u.POLICY and data["tags"] == TAG and data["source_files"] == sources()
            and data["versions"] == u.VERSIONS and set(hashes) == set(u.STACKS)
            and len(set(hashes.values())) == len(u.STACKS), "wrong peers or policy")
    require([(r["client"], r["server"]) for r in data["uploads"]] == list(u.plan()), "pair coverage")
    seen = set()
    for row in data["uploads"]:
        require(row["binaries"] == pair_hashes(row, hashes) and row["result"] == u.grade(row),
                "upload sources or outcome changed")
        signature = tuple(e["ns"] for e in row["blocks"])
        require(signature and signature not in seen, "empty or copied trace")
        seen.add(signature)
    require(set(data["isolation"]) == set(u.STACKS), "missing isolation checks")
    for name, trials in data["isolation"].items():
        require(set(trials) == {"stable", "rotating"}, "missing token variant")
        for mode, trial in trials.items():
            signature = tuple(e["ns"] for e in trial["events"])
            require(signature not in seen and trial["binary"] == hashes[name]
                    and trial["result"] == tag_grade(trial["events"], mode == "stable"), "isolation outcome")
            seen.add(signature)


def collect(rust, native):
    core = b.SUITE.parent/"coaptic-benchmark-source"
    commands = {"coaptic": [rust/"coaptic-upload.exe"], "coap-rs": [rust/"rs-upload.exe"],
                "go-coap": [native/"upload-coap.exe"], "libcoap": [native/"c/Release/upload-libcoap.exe"],
                "aiocoap": [Path(sys.executable), b.PEERS/"upload_aiocoap.py"]}
    def inputs():
        require(b.git(core, "status", "--porcelain") == "", "dirty library")
        suite = b.git(b.SUITE, "rev-parse", "HEAD")
        files = sources()
        for name in files:
            raw = subprocess.check_output(["git", "show", f"{suite}:{name}"], cwd=b.SUITE)
            require(sha256(raw.replace(b"\r\n", b"\n")).hexdigest() == files[name], "dirty test source")
        return dict(source_files=files, suite=suite, core=b.git(core, "rev-parse", "HEAD"),
                    hashes={k:b.digest(v[0]) for k,v in commands.items()},
                    versions={k:b.capture([*v, "version"]) for k,v in commands.items()})
    frozen = inputs()
    require(frozen["versions"] == u.VERSIONS, "unexpected build")
    data = dict(**frozen, policy=u.POLICY, tags=TAG, uploads=[], isolation={},
                python=sys.version, system=platform.platform(), machine=platform.machine(),
                rust=rust_receipt(rust), toolchains={
                    "rust":"1.99.0 MSVC --release --locked --offline, coaptic and coap codegen-units=8",
                    "go":"go1.26.9 windows/amd64 build -mod=readonly -trimpath",
                    "libcoap":"851533c3cf63d16984d370ce39d586ecb3694971, CMake 4.4.3, MSVC 19.44.35228 Release",
                    "coaptic":"Constrained server. Client TX 2 x 128 B, RX 2 x 1152 B, 4096 B body each way, "
                              "dedup 4, observe 2. std, oscore compiled. Unprotected operation."})
    for a,s in u.plan():
        row = u.live(a,s,commands)
        row["binaries"] = pair_hashes(row, data["hashes"])
        data["uploads"].append(row)
        print(a, s, row["result"]["status"], row["result"]["reason"], flush=True)
    for k in u.STACKS:
        data["isolation"][k] = {}
        for mode in ("rotating", "stable"):
            item = tag_live(commands[k], mode == "stable")
            item["binary"] = data["hashes"][k]
            data["isolation"][k][mode] = item
            print(k, mode, item["result"]["status"], flush=True)
    require(inputs() == frozen, "source or binary changed")
    data["finished"] = datetime.now(timezone.utc).isoformat()
    return data


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("record", type=Path)
    parser.add_argument("--capture", nargs=2, type=Path, metavar=("RUST", "NATIVE"))
    args = parser.parse_args()
    if args.capture:
        require(not args.record.exists(), "choose new output")
        data = collect(*args.capture)
        verify(data)
        with args.record.open("x", encoding="utf8", newline="\n") as output:
            json.dump(data, output, indent=2)
            output.write("\n")
    else:
        verify(json.loads(args.record.read_bytes()))
        print("Replayed 30 Block1 cases and ten Request-Tag isolation controls.")
