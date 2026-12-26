"""Short loopback stability screen. Never ranks process memory or awards qualification."""
import argparse
from contextlib import ExitStack
from hashlib import sha256
import importlib.metadata
import json
from pathlib import Path
import sys
import time

import psutil
import benchmark as b
import wire

PEERS = ("coaptic", "coap-rs", "go-coap", "libcoap", "aiocoap")
PERIOD = 30_000_000_000
EPOCHS = 10
POLICY = dict(id="R-REUSE-300", epochs=EPOCHS, period_ns=PERIOD, seed=0,
              block_bytes=64, body_bytes=1024, security="unprotected", concurrency=1,
              link="Windows IPv4 loopback", service_limit_ns=100_000_000,
              private_growth_limit=8 * 1024 * 1024, p95_drift_limit_ns=5_000_000,
              obligation="diagnostic only, RFC 7252 5.8.1 and RFC 7959 2.4",
              rule="All reads verified, service <=100 ms, peak sampled private increase <=8 MiB over first after, last two steady p95 <= first two +5 ms. Require >=6 s idle before each recovery and <=1 s dispatch slip. Process failure invalidates screen.",
              scope="co-resident servers, one serial reference client, no CPU or memory ranking")


def plan():
    # One new socket per epoch. Request groups are serial, with NSTART=1.
    for second in range(20):
        yield second, "steady", False
    for _ in range(4):
        yield 20, "burst", True
    yield 28, "recovery", True
    yield 29, "recovery", False


def sample(proc):
    memory = proc.memory_info()
    cpu = proc.cpu_times()
    return dict(private=memory.private, rss=memory.rss, peak_wset=memory.peak_wset,
                cpu_seconds=cpu.user + cpu.system)


def read(conn, peer, mid, large, observation):
    metadata = {}
    for n in range(16 if large else 1):
        tag = (mid + n).to_bytes(2, "big")
        path = "large" if large else "test"
        options = wire.block2_option(n, False, 2, previous=11) if large else b""
        request = wire.request(path, mid=tag, token=tag, extra_options=options)
        _, message = b.server_exchange(conn, peer, observation, dict(code=69, path=path), request)
        if large:
            b.check_metadata(message, metadata)
            wire.check(wire.block2(message) == (n, n < 15, 2), "wrong block descriptor")
        expected = wire.LARGE_BODY[64*n:64*(n+1)] if large else b"qualification"
        wire.check(message.body == expected, "incorrect representation")


def pause(deadline):
    remaining = deadline - time.monotonic_ns()
    if remaining > 0:
        time.sleep(remaining / 1e9)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path)
    parser.add_argument("binaries", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    if sys.platform != "win32" or importlib.metadata.version("aiocoap") != "0.4.16":
        raise ValueError("requires Windows and the recorded aiocoap")
    original = b.load(args.capture)
    commands, hashes = {}, {}
    for key in PEERS:
        impl = original["implementations"][key]
        if key == "aiocoap":
            script = Path(__file__).resolve().parents[1] / "peers/aiocoap_peer.py"
            if b.digest(script) != impl["bundled_adapter_source_sha256"]:
                raise ValueError("changed Python adapter")
            commands[key] = [sys.executable, str(script)]
        else:
            name = {"coaptic": "coaptic-udp", "coap-rs": "coap-rs-peer",
                    "go-coap": "common-coap", "libcoap": "common-libcoap"}[key]
            commands[key] = [str((args.binaries / (name + ".exe")).resolve())]
        hashes[key] = b.digest(Path(commands[key][0]))
        if hashes[key] != impl["executable_sha256"]:
            raise ValueError("binary mismatch: " + key)
    out = args.output
    out.mkdir(parents=True, exist_ok=False)
    record = dict(policy=POLICY, hashes=hashes, source=b.git(b.SUITE, "rev-parse", "HEAD"),
                  script_sha256=sha256(Path(__file__).read_bytes()).hexdigest(),
                  psutil=psutil.__version__, observations={key: [] for key in PEERS})
    (out / "plan.json").write_text(json.dumps(record))
    with ExitStack() as stack:
        active = {}
        for key in PEERS:
            port, pid = stack.enter_context(b.server(commands[key], {}, include_pid=True))
            active[key] = (b.LOOPBACK, port), psutil.Process(pid)
        record["versions"] = {k: original["implementations"][k]["observed_version"] for k in PEERS}
        record["build"] = dict(suite=original["suite_checkout"], core=original["coaptic_checkout"],
                               rust=original["bundled_build"]["artifacts"],
                               python_adapter=original["implementations"]["aiocoap"]["bundled_adapter_source_sha256"])
        start = time.monotonic_ns()
        for epoch in range(EPOCHS):
            base = start + epoch * PERIOD
            pause(base)
            with ExitStack() as sockets:
                conns = {key: sockets.enter_context(b.datagram_socket()) for key in PEERS}
                for key, (_, proc) in active.items():
                    record["observations"][key].append(dict(before=sample(proc), reads=[]))
                for slot, (second, stage, large) in enumerate(plan()):
                    deadline = base + second * 1_000_000_000
                    pause(deadline)
                    offset = (epoch + slot) % len(PEERS)
                    for key in PEERS[offset:] + PEERS[:offset]:
                        row = dict(stage=stage, blockwise=large, datagrams=[])
                        t = time.monotonic_ns()
                        row["start_ns"] = t - start
                        try:
                            read(conns[key], active[key][0], 1 + 512*epoch + 16*slot, large, row)
                        except (OSError, wire.Mismatch) as exc:
                            row["error"] = str(exc)
                        row["elapsed_ns"] = time.monotonic_ns() - t
                        record["observations"][key][-1]["reads"].append(row)
                for key, (_, proc) in active.items():
                    record["observations"][key][-1]["after"] = sample(proc)
            (out / "progress.json").write_text(json.dumps(record, separators=(",", ":")))
            print("epoch", epoch + 1, flush=True)
        pause(start + EPOCHS * PERIOD)
        record["duration_ns"] = time.monotonic_ns() - start
        for _, proc in active.values():
            if not proc.is_running():
                raise RuntimeError("server exited")
    (out / "results.json").write_text(json.dumps(record, separators=(",", ":")))


if __name__ == "__main__":
    main()
