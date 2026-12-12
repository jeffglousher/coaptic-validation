"""Predeclared 30-minute UDP server reuse trial with explicit Block2 abandonment."""
import argparse
from contextlib import ExitStack
import gzip
from hashlib import sha256
import importlib.metadata
import json
from pathlib import Path
import sys
import time

from stability import PEERS, PERIOD, b, pause, plan, psutil, read, sample, wire

COUNT = 60
POLICY = dict(id="R-SERVER-1800", periods=COUNT, period_ns=PERIOD,
              profile="Windows IPv4 loopback, UDP CON, one outstanding read, unprotected",
              blocks=16, block_bytes=64, body_bytes=1024,
              schedule="20 steady reads/singletons 1 Hz, four back-to-back downloads at +20 s, "
                       "abandon a new download after block zero at +21 s, close client socket, "
                       "download at +28 s then control at +29 s on replacement socket. "
                       "Rotate first server by epoch plus slot modulo five.",
              expected="All useful reads and abandoned first blocks verified, no server exits, "
                       "last 10 epochs steady p95 within 5 ms of first 10. At least 6 s quiet "
                       "before recovery. Private growth above first end sample <=8 MiB at every sample. "
                       "Service <=100 ms, dispatch slip <=1 s. No compensation across servers.",
              service_ns=100_000_000, slip_ns=1_000_000_000, gap_ns=6_000_000_000,
              drift_ns=5_000_000, growth_bytes=8388608,
              limitations="No impairment injection, client library grading, Observe cancellation, "
                          "capacity parity, OSCORE, CPU ranking or long-term qualification.")


def slots():
    for second, phase, large in plan():
        if second == 28:
            yield 21, "abandon", True
        yield second, phase, large


def launch(capture, binaries, output):
    common = b.load(capture)
    if sys.platform != "win32" or importlib.metadata.version("aiocoap") != "0.4.16":
        raise ValueError("Windows and recorded Python adapter required")
    adapters = common["implementations"]
    commands = {}
    for key, name in zip(PEERS, ("coaptic-udp", "coap-rs-peer", "common-coap", "common-libcoap", None)):
        if name:
            commands[key] = [str((binaries / (name + ".exe")).resolve())]
        else:
            script = Path(__file__).resolve().parents[1] / "peers/aiocoap_peer.py"
            if b.digest(script) != adapters[key]["bundled_adapter_source_sha256"]:
                raise ValueError("changed adapter")
            commands[key] = [sys.executable, str(script)]

    def hashes():
        return {k: b.digest(Path(cmd[0])) for k, cmd in commands.items()}

    expected = {k: adapters[k]["executable_sha256"] for k in PEERS}
    if hashes() != expected:
        raise ValueError("peer changed")
    output.mkdir(exist_ok=False)
    receipt = dict(adapter=b.digest(script), source=b.git(b.SUITE, "rev-parse", "HEAD"), policy=POLICY,
                   script=sha256(Path(__file__).read_bytes()).hexdigest(), psutil=psutil.__version__,
                   hashes=expected, suite=common["suite_checkout"], core=common["coaptic_checkout"])
    (output / "plan.json").write_text(json.dumps(receipt, indent=2))
    with ExitStack() as stack:
        active = {}
        for key in PEERS:
            port, pid = stack.enter_context(b.server(commands[key], {}, include_pid=True))
            active[key] = (b.LOOPBACK, port), psutil.Process(pid)
        def snapshot(k):
            try:
                return sample(active[k][1])
            except psutil.Error as exc:
                (output / "failure.json").write_text(json.dumps(dict(
                    peer=k, error=type(exc).__name__, elapsed_ns=time.monotonic_ns()-start,
                    alive={key: proc.is_running() for key, (_, proc) in active.items()})))
                raise

        start = time.monotonic_ns()
        for epoch in range(COUNT):
            base = start + epoch * PERIOD
            pause(base)
            rows = {k: dict(before=snapshot(k), reads=[]) for k in active}
            with ExitStack() as sockets:
                conns = {k: sockets.enter_context(b.datagram_socket()) for k in PEERS}
                for slot, (second, phase, large) in enumerate(slots()):
                    offset = (epoch + slot) % len(PEERS)
                    if second == 28:
                        conns = {k: sockets.enter_context(b.datagram_socket()) for k in PEERS}
                    pause(base + second * 1_000_000_000)
                    for k in PEERS[offset:] + PEERS[:offset]:
                        row = dict(stage=phase, datagrams=[], blockwise=large)
                        mid = 1 + 512 * epoch + 16 * slot
                        t = time.monotonic_ns()
                        row["start_ns"] = t - start
                        try:
                            if phase == "abandon":
                                tag = mid.to_bytes(2, "big")
                                req = wire.request("large", mid=tag, token=tag,
                                                   extra_options=wire.block2_option(0, False, 2, previous=11))
                                _, msg = b.server_exchange(conns[k], active[k][0], row,
                                                          dict(code=69, path="large"), req)
                                wire.check(msg.body == wire.LARGE_BODY[:64] and wire.block2(msg) == (0, True, 2),
                                           "wrong abandoned block")
                            else:
                                read(conns[k], active[k][0], mid, large, row)
                        except (OSError, wire.Mismatch) as exc:
                            row["error"] = str(exc)
                        row["elapsed_ns"] = time.monotonic_ns() - t
                        rows[k]["reads"].append(row)
                        if phase == "abandon":
                            conns[k].close()
                for k in active:
                    rows[k]["after"] = snapshot(k)
            with gzip.open(output / f"{epoch:02}.json.gz", "xt", encoding="utf8") as fp:
                json.dump(rows, fp, separators=(",", ":"))
            print(epoch + 1, sum("error" in r for s in rows.values() for r in s["reads"]), flush=True)
        pause(start + PERIOD * COUNT)
        finish = dict(adapter=b.digest(script), duration_ns=time.monotonic_ns() - start, hashes=hashes(),
                      alive={k: p.is_running() for k, (_,p) in active.items()})
    (output / "finish.json").write_text(json.dumps(finish))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path)
    parser.add_argument("binaries", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    launch(args.capture, args.binaries, args.output)
