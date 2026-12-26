"""Acquire the five long-lived UDP client trials. Keep pilots and interrupted runs separate."""
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from datetime import datetime, timezone
import gzip
from hashlib import sha256
import json
from pathlib import Path
import os
import platform
import queue
import secrets
import select
import subprocess
import sys
import threading
from time import perf_counter_ns as clock, sleep

import observe_peer as observe
from replay import require
from stability import PEERS, PERIOD, b, psutil, sample, wire

NS = 1_000_000_000
COUNT = 60
POLICY = dict(
    id="R-CLIENT-1800", case="R-SOAK", role="client", obligation="Configured resource contract",
    rfc=["7252#section-4.2", "7252#section-4.4", "7252#section-5.8.1"],
    applicability="Windows IPv4 loopback. One native process, UDP socket and context per peer. "
                  "Unprotected CON GET /test, one outstanding. Independent reference per client.",
    epochs=COUNT, period_ns=PERIOD, stagger_ns=10_000_000, seed="Fresh 32-byte challenge seed committed before work and revealed after exit", payload_bytes=16,
    procedure="Start at offsets 0 to 40 ms in rotating order. Each epoch has 20 steady GETs at "
              "1 Hz, four serial burst reads at +20 s, discard one request at +21 s and answer "
              "the native retry, then verify recovery reads at +28 and +29 s.",
    oracle="Exact request and retry bytes, same socket, ACK 2.05 with fresh challenge per read, "
           "actual native receipt before next read, exit 0. New MID within exchange lifetime.",
    expected="1620 useful completions, all 60 retries after >=1.9 s and completed within 6 s, zero failures or extra packets, "
             "other services <=100 ms, dispatch slip <=1 s, absolute last ten vs first ten epochs "
             "steady p95 drift <=5 ms, sampled private increase over first end <=8 MiB.",
    min_retry_ns=1_900_000_000, service_ns=100_000_000, retry_ns=6*NS, slip_ns=NS, drift_ns=5_000_000,
    growth_bytes=8*1024*1024, lifetime_ns=247*NS,
    limits="Service includes adapter IPC, reference and host scheduling. Process counters sampled "
           "before, during loss and after each epoch. No memory or CPU ranking, capacity parity, "
           "protected, physical, long-term or blockwise client qualification.")
BINARIES = {"coaptic": "rust/coaptic-soak.exe", "coap-rs": "rust/rs-soak.exe",
            "go-coap": "go/soak-client.exe", "libcoap": "c/soak-libcoap.exe"}
ADAPTER = b.PEERS / "soak_aiocoap.py"
CORE = b.SUITE.parent / "coaptic-benchmark-source"


def sources(normalize=False):
    paths = [Path(__file__), ADAPTER, b.SUITE / "Cargo.lock",
             *(b.HERE / name for name in ["stability.py", "observe_peer.py", "replay.py", "wire.py",
                                          "benchmark.py"]),
             *(b.PEERS / name for name in ["coaptic-udp/examples/coaptic-soak.rs",
                 "coap-rs-peer/examples/rs-soak.rs","coaptic-udp/Cargo.toml","coap-rs-peer/Cargo.toml",
                 "soak-c/CMakeLists.txt", "soak-c/soak-libcoap.c"]),
             *(b.TOOLS / "go" / name for name in ["go.mod", "go.sum", "cmd/soak-client/main.go"])]
    return {p.relative_to(b.SUITE.parent).as_posix():
            (sha256(p.read_bytes().replace(b"\r\n", b"\n")).hexdigest() if normalize else b.digest(p))
            for p in paths}


def identity(stage, commands):
    info = observe.identity()
    isolated = b.capture([sys.executable, "-I", "-B", "-c",
                          "import aiocoap;print(aiocoap.__file__)"])
    expected = observe.metadata.distribution("aiocoap").locate_file("aiocoap/__init__.py")
    require(Path(isolated).samefile(expected), "Python distribution shadowed")
    info.update(sources=sources(True), raw_sources=sources(), cpu=platform.processor(),
                logical_processors=os.cpu_count(), core=b.git(CORE, "rev-parse", "HEAD"),
                core_dirty=b.git(CORE, "status", "--porcelain") != "", psutil=psutil.__version__,
                binaries={k: b.digest(Path(c[0])) for k, c in commands.items()},
                versions={k: b.capture([*c, "version"]) for k, c in commands.items()},
                logs={k: b.digest(stage/k/"build.log") for k in ("rust", "go", "c")})
    return info


def slots():
    for second in range(20):
        yield second, "steady"
    for _ in range(4):
        yield 20, "burst"
    yield 21, "drop"
    yield 28, "recovery"
    yield 29, "recovery"


def schedule(actor, epoch):
    return PERIOD*epoch + ((PEERS.index(actor)-epoch) % len(PEERS))*POLICY["stagger_ns"]


def challenge(actor, n, raw, seed):
    # Bind the reply to this adapter and request. The binary receives only the index over stdin.
    return sha256(seed + actor.encode() + n.to_bytes(4, "big") + raw).digest()[:16]


def wait_until(target):
    while (remaining := target - clock()) > 0:
        sleep(remaining/NS)


def drain(pipe, lines):
    while True:
        line = pipe.readline(2049)
        lines.put((clock(), line.rstrip(b"\r\n").decode("ascii", "replace")))
        if not line or len(line) > 2048:
            return


def start(stack, cmd):
    sock = stack.enter_context(b.datagram_socket())
    port = sock.getsockname()[1]
    proc = stack.enter_context(subprocess.Popen(
        [*cmd, "read", str(port)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, bufsize=0))
    stack.callback(b.stop, proc)
    stream = queue.Queue(maxsize=32)
    pump = threading.Thread(target=drain, args=(proc.stdout, stream), daemon=True)
    pump.start()
    _, line = stream.get(timeout=10)
    require(line == "READY", f"client startup {line[:180]}")
    return sock, proc, stream, psutil.Process(proc.pid), pump


def snap(process, origin):
    return {**sample(process), "at": clock()-origin}


def one(actor, handle, row, origin, n, phase, epoch, seed):
    sock, proc, stream, process, _ = handle
    require(not select.select([sock], [], [], 0)[0], "unexpected datagram before command")
    row["start"] = clock()-origin
    proc.stdin.write(f"GET {n}\n".encode())
    for attempt in range(2 if phase == "drop" else 1):
        raw, addr = observe.receive_for(sock, origin+row["start"]+9*NS-clock())
        now = clock()-origin
        require(addr and addr[0] == b.LOOPBACK, "missing loopback GET")
        row["rx"].append(dict(at=now, port=addr[1], hex=raw.hex()))
        if not attempt and phase == "drop":
            epoch["loss"] = snap(process, origin)
    msg = wire.decode(raw)
    body = challenge(actor, n, raw, seed)
    packet = wire.response(wire.ACK, 69, msg.mid, msg.token, body)
    row["reply"] = packet.hex()
    row["send"] = clock()-origin
    require(sock.sendto(packet, addr) == len(packet), "short send")
    when, result = stream.get(timeout=9)
    row.update(end=when-origin, result=result)
    require(when-origin >= row["send"], "receipt before response")
    require(result == f"RESULT {n} 69 {body.hex()}", "incorrect native response")
    require(proc.poll() is None, "unexpected exit")


def run(actor, handle, origin, path, pilot, seed):
    sock, proc, stream, process, pump = handle
    record = dict(pid=proc.pid, port=sock.getsockname()[1], epochs=[])
    try:
        n = 0
        for i in range(1 if pilot else COUNT):
            offset = schedule(actor, i)
            wait_until(origin+offset)
            epoch = dict(before=snap(process, origin), reads=[])
            for second, phase in slots():
                # Compress pilot only. The real run always uses absolute deadlines.
                if not pilot:
                    wait_until(origin+offset+second*NS)
                n += 1
                row = dict(n=n, phase=phase, rx=[])
                epoch["reads"].append(row)
                one(actor, handle, row, origin, n, phase, epoch, seed)
            epoch["after"] = snap(process, origin)
            packed = gzip.compress(json.dumps(epoch, separators=(",", ":")).encode(), mtime=0)
            record["epochs"].append(base64.b64encode(packed).decode("ascii"))
            with (path/(actor+".jsonl")).open("a", encoding="ascii") as out:
                out.write(json.dumps(record["epochs"][-1])+"\n")
            if (i+1) % 10 == 0:
                print(actor, i+1, n, flush=True)
        if not pilot:
            wait_until(origin+schedule(actor, 0)+COUNT*PERIOD)
        record["final"] = snap(process, origin)
        proc.stdin.write(b"STOP\n")
        record["exit"] = proc.wait(timeout=5)
        require(record["exit"] == 0, "unsuccessful shutdown")
        pump.join(2)
        require(not pump.is_alive() and stream.qsize() == 1 and stream.get()[1] == "",
                "unexpected trailing output")
        require(not select.select([sock], [], [], 0)[0], "trailing datagram")
        record["closed"] = clock()-origin
    except Exception as exc:
        record["interruption"] = dict(at=clock()-origin, error=repr(exc)[:300],
                                      last=locals().get("epoch"))
        b.stop(proc)
        print(actor, record["interruption"]["error"], flush=True)
    return record


def save(path, record):
    with path.open("x", encoding="utf8", newline="\n") as handle:
        json.dump(record, handle, indent=2)
        handle.write("\n")


def launch(stage, path, pilot):
    require(sys.platform == "win32", "Windows counters required")
    commands = {k: [str(stage/name)] for k, name in BINARIES.items()}
    commands["aiocoap"] = [sys.executable, "-I", "-B", str(ADAPTER)]
    info = identity(stage, commands)
    require(pilot or (info["suite"] and info["core"] and not info["dirty"] and
                      not info["core_dirty"]), "clean source required")
    path.mkdir(exist_ok=False)
    with ExitStack() as stack:
        handles = {k: start(stack, commands[k]) for k in PEERS}
        seed = secrets.token_bytes(32)
        plan = dict(policy=POLICY, commitment=sha256(seed).hexdigest(), pilot=pilot, source=info,
                    started=datetime.now(timezone.utc).isoformat(), origin=clock()+NS)
        save(path/"plan.json", plan)
        print("Plan", b.digest(path/"plan.json"), info["versions"], flush=True)
        with ThreadPoolExecutor(max_workers=len(PEERS)) as pool:
            pending = {k: pool.submit(run, k, handles[k], plan["origin"], path, pilot, seed) for k in PEERS}
            records = {k: f.result() for k, f in pending.items()}
    finished = datetime.now(timezone.utc).isoformat()
    # Ignore unrelated edits during acquisition but verify every used driver, binary and dependency.
    after = identity(stage, commands)
    for field in ("dirty", "suite"):
        after[field] = info[field]
    save(path/"clients.json", dict(plan=plan, seed=seed.hex(), clients=records,
                                   finished=finished, stable=after == info))
    require(after == info and all("interruption" not in r for r in records.values()), "incomplete capture")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--pilot", action="store_true")
    args = parser.parse_args()
    launch(args.stage.resolve(), args.output, args.pilot)
