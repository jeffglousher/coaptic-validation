"""Bounded stock libcoap and aiocoap TD_COAP_OBS_02 supplement. See NON-OBSERVE.md."""
import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import platform
import re
import socket
import subprocess
import sys
from time import monotonic_ns

import observe_peer as peer
from replay import require
from run import coap_message, decoded_options, packet_token

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
WORKER = HERE.parent/"peers/observe-non"
REV = "851533c3cf63d16984d370ce39d586ecb3694971"
C, PY, REF = "libcoap", "aiocoap", "wire"
PLAN = [(REF, C), (C, REF), (REF, PY), (PY, REF), (C, PY), (PY, C)]
NS = 1_000_000_000
HOST = "127.0.0.1"
POLICY = dict(
    case="TD_COAP_OBS_02", catalog="tests/plugtest/td-coap4/block.yml", line=405,
    rfc=["7641#section-3.1", "7641#section-3.4", "7641#section-4.1", "7641#section-4.2",
         "7641#section-4.4", "7641#section-4.5", "7641#section-4.5.1", "7252#section-4.4", "7252#section-5.2.3",
         "7252#section-4.3", "7252#section-5.3.2", "7252#section-5.10.3"],
    profile="Unprotected IPv4 UDP loopback, one observer. Separate fresh processes, relay unchanged.",
    expected="NON GET /obs-non with empty Observe. Three NON 2.05 replies, text/plain, same token, "
             "distinct server MIDs, fresh 24-bit serials and exact application values 0, 1, 2.",
    obligation="Conditional Observe fixture. Two updates five seconds apart, allow 3–6 seconds per step. "
               "At most three seconds to register, then listen through 10.6 seconds from registration.",
    seed="Native tokens and MIDs. Wire client token 31af, MID 5500. Wire serials 16777215, 0, 1.",
    oracle="observe_non.judge compares packets, socket directions, elapsed times and native delivery receipts.",
    limits="Short NON profile only. No 24-hour liveness, cancellation, loss, timing rank or coap-rs closure. "
           "RFC 7641 permits occasional CON. This narrower scenario requires NON throughout. "
           "A wire fixture is not an independent endpoint. A pair failure does not assign fault.")
FILES = [Path(__file__), WORKER/"aiocoap_non.py", WORKER/"observe.c", WORKER/"CMakeLists.txt",
         ROOT/"tools/benchmark/peers/libcoap/CMakeLists.txt", ROOT/"tools/benchmark/peers/libcoap/win32_compat.h",
         ROOT/POLICY["catalog"], ROOT/"tools/interop/run.py", ROOT/"tools/interop/observe_counter.py",
         HERE/"observe_peer.py", HERE/"replay.py"]


def sources():
    return {p.resolve().relative_to(ROOT).as_posix(): peer.digest(p) for p in FILES}


def git(directory, *args):
    return subprocess.check_output(["git", *args], cwd=directory, timeout=20, text=True).strip()


def raw_digest(path):
    return sha256(path.read_bytes()).hexdigest()


def identities(stage, commands):
    stock = stage/"stock"
    require(git(stock, "rev-parse", "HEAD") == REV and not git(stock, "status", "--porcelain")
            and git(stock, "status", "--porcelain", "--ignored").splitlines() == ["!! tests/test_common.h"],
            "wrong stock checkout")
    require(not git(ROOT, "status", "--porcelain"), "clean validation checkout required")
    versions = {k: subprocess.check_output([*cmd, "version"], text=True, timeout=5).strip()
                for k, cmd in commands.items()}
    require(versions == {C: "libcoap 4.3.5", PY: "aiocoap 0.4.16 "+peer.PACKAGE_SHA256}, "unexpected peers")
    cache = (stage/"build/CMakeCache.txt").read_text(encoding="utf8").splitlines()
    require({"CMAKE_GENERATOR:INTERNAL=Visual Studio 17 2022", "ENABLE_DTLS:BOOL=OFF",
             "ENABLE_OSCORE:BOOL=OFF", "LIBCOAP_SOURCE:UNINITIALIZED="+stock.as_posix()} <= set(cache),
            "wrong build profile")
    log = (stage/"build.log").read_text(encoding="utf16")
    require(all(i in log for i in ("coap_resource.c", "observe.c", "Release\\coap-3.lib",
                                   "Release\\non-observe.exe")), "missing fresh compilation")
    return dict(suite=git(ROOT, "rev-parse", "HEAD"), sources=sources(), versions=versions, stock=REV,
                binaries={k: raw_digest(Path(cmd[0])) for k, cmd in commands.items()},
                archive=raw_digest(stage/"build/native/libcoap/Release/coap-3.lib"),
                build={k: raw_digest(stage/k) for k in ("build.log", "configure.log", "build/CMakeCache.txt")},
                python=sys.version, os=platform.platform(), machine=platform.machine())


def request(mid, token):
    return coap_message(1, mid, token, [(6, b""), (11, b"obs-non")], non=True)


def reply(mid, token, serial, value):
    encoded = serial.to_bytes((serial.bit_length()+7)//8, "big")
    return coap_message(69, mid, token, [(6, encoded), (12, b"")], str(value).encode(), non=True)


def judge(row):
    client, server = row["client"], row["server"]
    packets = row["packets"]
    require(type(row["end_ns"]) is int and 0 < row["end_ns"] <= 15*NS, "trial interval")
    require(set(row["processes"]) == {k for k in (client, server) if k != REF}, "missing process")
    for who, result in row["processes"].items():
        require(set(result) == {"exit", "lines", "stderr"} and type(result["exit"]) is int and result["exit"] in (0, 1)
                and result["stderr"] == "" and (who == client or result["lines"] == []), "inspect process")
    require(type(row["relay"]) is int and 0 < row["relay"] <= 65535 and all(all(type(x[k]) is int for k in ("ns", "src", "dst")) for x in packets)
            and all(a["ns"] <= b["ns"] for a,b in zip(packets, packets[1:]))
            and all(set(x) == {"ns", "src", "dst", "hex"} for x in packets), "capture shape")
    ports = (row["client_port"], row["server_port"])
    require(all(type(p) is int and 0 < p <= 65535 for p in ports)
            and len(set((*ports, row["relay"]))) == 3, "ambiguous loopback sockets")
    require(all(0 <= x["ns"] <= row["end_ns"] <= 15*NS for x in packets), "invalid capture times")
    if len(packets) != 4:
        return dict(status="FAIL", reason=f"Expected four datagrams, saw {len(packets)}")
    req, *responses = packets
    require(req["ns"] <= 3*NS, "late registration request")
    require((req["src"], req["dst"]) == ports and all((x["dst"], x["src"]) == ports for x in responses),
            "wrong endpoint direction")
    require(all(re.fullmatch("(?:[0-9a-f]{2}){4,1472}", x["hex"]) for x in packets),
            "invalid packet encoding")
    raw = bytes.fromhex(req["hex"])
    token = packet_token(raw)
    mid = int.from_bytes(raw[2:4], "big")
    if not 1 <= len(token) <= 8 or raw != request(mid, token):
        return dict(status="FAIL", reason="Registration outside NON fixture")
    if client == REF:
        require((mid, token) == (0x5500, b"\x31\xaf"), "changed reference request")
    require(responses[0]["ns"] - req["ns"] <= 3*NS and row["end_ns"] - req["ns"] >= 10_600_000_000,
            "registration or observation interval outside budget")
    serials, mids, receipts = [], set(), []
    for i, x in enumerate(responses):
        raw = bytes.fromhex(x["hex"])
        mid = int.from_bytes(raw[2:4], "big")
        if server == REF:
            require(raw == reply(0x6100+i, token, (i-1) % (1 << 24), i), "changed reference response")
        try:
            opts = decoded_options(raw).get(6, [])
        except (ValueError, AssertionError, IndexError):
            opts = []
        if len(opts) != 1 or len(opts[0]) > 3:
            return dict(status="FAIL", reason=f"Missing or malformed Observe at response {i}")
        serial = int.from_bytes(opts[0], "big")
        if mid in mids or raw != reply(mid, token, serial, i):
            return dict(status="FAIL", reason=f"Wrong NON response, MID, token, options or body at {i}")
        if i and not peer.counter.newer(serials[-1], serial):
            return dict(status="FAIL", reason=f"Stale Observe sequence at {i}")
        if i and not 3*NS <= x["ns"] - responses[i-1]["ns"] <= 6*NS:
            return dict(status="FAIL", reason=f"Fixture update interval outside bounds at {i}")
        serials.append(serial)
        mids.add(mid)
        receipts.append(f"RECEIVED 69 {mid} {token.hex()} {str(i).encode().hex()}")
    if client != REF and row["processes"][client]["lines"] != receipts:
        return dict(status="FAIL", reason="Native deliveries differ from the three wire values")
    if any(p["exit"] for p in row["processes"].values()):
        return dict(status="FAIL", reason="Unsuccessful native exit")
    return dict(status="PASS", reason="Three ordered NON representations verified", serials=serials,
                deliveries=3 if client != REF else None)


def encoded(record):
    return (json.dumps(record, indent=2, allow_nan=False)+"\n").encode()


def validate(record):
    ident = record["identity"]
    expected = sources()
    require(set(record) == {"policy", "identity", "started", "finished", "rows"}
            and set(ident) == {"suite", "sources", "versions", "stock", "binaries", "archive",
                              "build", "python", "os", "machine"}, "missing campaign provenance")
    require(all(ident[k] for k in ("python", "os", "machine")) and re.fullmatch("[a-f0-9]{40}", ident["suite"])
            and ident["versions"] == {C: "libcoap 4.3.5", PY: "aiocoap 0.4.16 "+peer.PACKAGE_SHA256}
            and set(ident["binaries"]) == {C, PY} and set(ident["build"]) ==
            {"configure.log", "build.log", "build/CMakeCache.txt"}, "wrong peer or build profile")
    hashes = [*ident["binaries"].values(), ident["archive"], *ident["build"].values()]
    require(len(set(hashes)) == len(hashes) and all(re.fullmatch("[a-f0-9]{64}", h) for h in hashes),
            "ambiguous or absent build artifacts")
    require(record["policy"] == POLICY and ident["sources"] == expected and ident["stock"] == REV,
            "different Observe profile or source")
    require([(r["client"], r["server"]) for r in record["rows"]] == PLAN, "wrong Observe direction roster")
    seen = set()
    for row in record["rows"]:
        trace = tuple(e["hex"] for e in row["packets"])
        require(trace and trace not in seen, "empty or copied Observe trace")
        seen.add(trace)
        require(encoded(row["result"]) == encoded(judge(row)), "incorrect Observe grade")
    start, end = (datetime.fromisoformat(record[k]) for k in ("started", "finished"))
    require(start.tzinfo == end.tzinfo == timezone.utc and
            sum(r["end_ns"] for r in record["rows"])/NS - 0.05 <= (end-start).total_seconds() <= 180,
            "impossible acquisition duration")


def retained(directory, digest):
    """Compare independent trial sidecars and the saved plan against the receipt."""
    raw = (directory/"record.json").read_bytes()
    require(sha256(raw).hexdigest() == digest, "wrong retained capture")
    data = json.loads(raw)
    validate(data)
    plan = {k: data[k] for k in ("policy", "identity", "started")}
    require(encoded(dict(plan, rows=[])) == encoded(json.loads((directory/"plan.json").read_bytes())),
            "different acquisition plan")
    for i, r in enumerate(data["rows"]):
        observed = json.loads((directory/f"trial-{i}.json").read_bytes())
        require(encoded(observed) == encoded({k: v for k, v in r.items() if k != "result"}),
                "different raw Observe trial")
    return data


def endpoint():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((HOST, 0))
    return sock


def launch(stack, cmd):
    proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True, encoding="utf8")
    def stop():
        if proc.poll() is None:
            proc.kill()
        if not proc.stdout.closed or not proc.stderr.closed:
            proc.communicate(timeout=3)
    stack.callback(stop)
    return proc


def live(client, server, commands):
    with ExitStack() as stack:
        relay = stack.enter_context(endpoint())
        port = relay.getsockname()[1]
        procs = {}
        if server != REF:
            proc = procs[server] = launch(stack, [*commands[server], "serve"])
            # Both server adapters have a sixteen-second watchdog, including setup.
            line = proc.stdout.readline().strip()
            require(re.fullmatch(r"READY [1-9]\d{0,4}", line), "server startup")
            dest = (HOST, int(line[6:]))
        else:
            responder = stack.enter_context(endpoint())
            dest = responder.getsockname()
        if client != REF:
            procs[client] = launch(stack, [*commands[client], "watch", str(port)])
        else:
            sender = stack.enter_context(endpoint())
            sender.sendto(request(0x5500, b"\x31\xaf"), (HOST, port))
        origin = monotonic_ns()
        relay.settimeout(3)
        req, src = relay.recvfrom(1473)
        start = monotonic_ns()
        require(src[0] == HOST and src != dest and len(req) <= 1472, "unknown registration")
        packets = [dict(ns=start-origin, src=src[1], dst=dest[1], hex=req.hex())]
        relay.sendto(req, dest)
        if server == REF:
            responder.settimeout(1)
            require(responder.recvfrom(1473) == (req, (HOST, port)), "reference registration delivery")
        issued = 0
        deadline = start + 10_750_000_000
        while (now := monotonic_ns()) < deadline:
            next_update = start + issued*5*NS if server == REF and issued < 3 else deadline
            if now >= next_update:
                raw = reply(0x6100+issued, packet_token(req), (issued-1) % (1 << 24), issued)
                responder.sendto(raw, (HOST, port))
                issued += 1
                continue
            relay.settimeout((next_update-now)/NS)
            try:
                data, source = relay.recvfrom(1473)
            except socket.timeout:
                continue
            require(source in (src, dest) and len(data) <= 1472 and len(packets) < 12, "unexpected traffic")
            target = src if source == dest else dest
            packets.append(dict(ns=monotonic_ns()-origin, src=source[1], dst=target[1], hex=data.hex()))
            relay.sendto(data, target)
            if client == REF and target == src:
                sender.settimeout(1)
                require(sender.recvfrom(1473) == (data, (HOST, port)), "wire client delivery")
        row = dict(client=client, server=server, client_port=src[1], server_port=dest[1], relay=port,
                   packets=packets, end_ns=monotonic_ns()-origin, processes={})
        for name, proc in procs.items():
            out, err = proc.communicate(timeout=7)
            row["processes"][name] = dict(exit=proc.returncode, lines=out.splitlines(), stderr=err.strip())
        # Exited processes have already been reaped. Release the sockets.
        return row


def capture(stage, path):
    commands = {C: [stage/"build/Release/non-observe.exe"],
                PY: [sys.executable, "-I", "-B", WORKER/"aiocoap_non.py"]}
    meta = identities(stage, commands)
    path.mkdir()
    record = dict(policy=POLICY, identity=meta, started=datetime.now(timezone.utc).isoformat(), rows=[])
    (path/"plan.json").write_text(json.dumps(record, indent=2), encoding="utf8")
    for i, (client, server) in enumerate(PLAN):
        row = live(client, server, commands)
        sidecar = path/f"trial-{i}.json"
        sidecar.write_text(json.dumps(row, indent=2), encoding="utf8")
        row["result"] = judge(row)
        print(client, server, row["result"], flush=True)
        record["rows"].append(row)
    require(meta == identities(stage, commands), "changed inputs")
    record["finished"] = datetime.now(timezone.utc).isoformat()
    validate(record)
    raw = encoded(record)
    (path/"record.json").write_bytes(raw)
    print("SHA256", sha256(raw).hexdigest())
    return record


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("path", type=Path)
    choice = p.add_mutually_exclusive_group(required=True)
    choice.add_argument("--capture", type=Path)
    choice.add_argument("--verify")
    args = p.parse_args()
    if args.capture:
        data = capture(args.capture.resolve(), args.path)
    else:
        data = retained(args.path, args.verify)
        print("Verified", len(data["rows"]), "Observe controls")
    sys.exit(any(r["result"]["status"] != "PASS" for r in data["rows"]))
