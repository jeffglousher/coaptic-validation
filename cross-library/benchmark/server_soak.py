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

from replay import replay_udp, require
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


def owner(pid, port):
    # A Windows venv can start a launcher which never opens the socket.
    launcher = psutil.Process(pid)
    workers = [p for p in (launcher, *launcher.children(recursive=True))
               if any(c.laddr.port == port and c.laddr.ip == b.LOOPBACK
                      for c in p.net_connections(kind="udp4"))]
    require(len(workers) == 1, "ambiguous or missing UDP worker")
    return workers[0]


def sources():
    here = Path(__file__).resolve().parent
    return {name: b.digest(here / name) for name in
            ("server_soak.py", "stability.py", "benchmark.py", "wire.py")}


def preflight(common):
    """Replay the two required server checks on every image, retaining all client outcomes."""
    require(common["profile"] == "udp-ipv4-loopback", "wrong common profile")
    require(common["suite_checkout"]["dirty"] is False and
            common["coaptic_checkout"]["dirty"] is False, "unverified source")
    cases = {"P-GET": dict(kind="get", path="test", code=69, body="qualification"),
             "P-BLOCK2": dict(kind="block2", path="large", code=69, representation="offset-pattern-1024")}
    hashes, versions = {}, {}
    for key in PEERS:
        peer = common["implementations"][key]
        require(peer["adapter"] == "READY" and peer["id"] == key
                and peer["observed_version"] == peer["expected_version"], "invalid preflight peer")
        hashes[key] = peer["executable_sha256"]
        versions[key] = peer["observed_version"]
        for name, fields in cases.items():
            matches = [c for c in common["cases"] if c["id"] == name]
            require(len(matches) == 1 and fields.items() <= matches[0].items(), "wrong server case")
            rows = [row for row in common["results"] if row["case"] == name
                    and row["role"] == "server" and row["implementation"] == key]
            require(len(rows) == 1 and rows[0]["status"] == "PASS", "missing server check")
            replay_udp("server", matches[0], rows[0]["observed"])
    return dict(hashes=hashes, versions=versions,
                suite=common["suite_checkout"], core=common["coaptic_checkout"],
                adapter=common["implementations"]["aiocoap"]["bundled_adapter_source_sha256"])


def launch(capture, binaries, output, *, rehearse=False):
    data = capture.read_bytes()
    capture_hash = sha256(data).hexdigest()
    verified = preflight(json.loads(data))
    runner = b.git(b.SUITE, "rev-parse", "HEAD")
    require(runner and b.git(b.SUITE, "status", "--porcelain") == "", "unclean runner")
    inputs = sources()
    if sys.platform != "win32" or importlib.metadata.version("aiocoap") != "0.4.16":
        raise ValueError("Windows and recorded Python adapter required")
    script = Path(__file__).resolve().parents[1] / "peers/aiocoap_peer.py"
    commands = {}
    for key, name in zip(PEERS, ("coaptic-udp", "coap-rs-peer", "common-coap", "common-libcoap", None)):
        if name:
            commands[key] = [str((binaries / (name + ".exe")).resolve())]
        else:
            if b.digest(script) != verified["adapter"]:
                raise ValueError("changed adapter")
            commands[key] = [sys.executable, str(script)]

    def hashes():
        return {k: b.digest(Path(cmd[0])) for k, cmd in commands.items()}

    expected = verified["hashes"]
    if hashes() != expected or len(set(expected.values())) != len(PEERS):
        raise ValueError("peer changed")
    periods = 1 if rehearse else COUNT
    output.mkdir(exist_ok=False)
    receipt = dict(verified, source=runner, policy=POLICY, capture=capture_hash, drivers=inputs, scheduled=periods,
                   script=inputs["server_soak.py"], psutil=psutil.__version__)
    (output / "plan.json").write_text(json.dumps(receipt, indent=2))
    diagnostics = {k: {} for k in PEERS}
    try:
        finish = acquire(output, commands, diagnostics, script, hashes, periods)
    finally:
        (output / "diagnostics.json").write_text(json.dumps(diagnostics), encoding="utf8")
    require(b.digest(capture) == capture_hash and sources() == inputs
            and b.digest(script) == receipt["adapter"] and hashes() == expected,
            "inputs changed during acquisition")
    if rehearse:
        require(all(finish["alive"].values()), "server exited during rehearsal")
        return
    # An absent finish is always a partial run.
    (output / "finish.json").write_text(json.dumps(finish), encoding="utf8")


def acquire(output, commands, diagnostics, script, hashes, periods):
    with ExitStack() as stack:
        active = {}
        workers = {}
        for key in PEERS:
            port, pid = stack.enter_context(b.server(commands[key], diagnostics[key], include_pid=True))
            proc = owner(pid, port)
            workers[key] = dict(port=port, pid=proc.pid, launcher=pid,
                                created=proc.create_time(), image=b.digest(Path(proc.exe())))
            active[key] = (b.LOOPBACK, port), proc

        (output / "workers.json").write_text(json.dumps(workers), encoding="utf8")

        def snapshot(k):
            try:
                _, process = active[k]
                require(process.is_running() and process.create_time() == workers[k]["created"],
                        "server process changed")
                return sample(process)
            except psutil.Error as exc:
                (output / "failure.json").write_text(json.dumps(dict(
                    peer=k, error=type(exc).__name__, elapsed_ns=time.monotonic_ns()-start,
                    alive={key: proc.is_running() for key, (_, proc) in active.items()})))
                raise

        start = time.monotonic_ns()
        for epoch in range(periods):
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
                for k, (peer, proc) in active.items():
                    require(owner(workers[k]["launcher"], peer[1]) == proc, "UDP owner changed")
                    rows[k]["owner"] = dict(pid=proc.pid, port=peer[1], created=proc.create_time())
            with gzip.open(output / f"{epoch:02}.json.gz", "xt", encoding="utf8") as fp:
                json.dump(rows, fp, separators=(",", ":"))
            print(epoch + 1, sum("error" in r for s in rows.values() for r in s["reads"]), flush=True)
        pause(start + PERIOD * periods)
        finish = dict(adapter=b.digest(script), duration_ns=time.monotonic_ns() - start, hashes=hashes(),
                      alive={k: p.is_running() for k, (_, p) in active.items()})
    return finish


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path)
    parser.add_argument("binaries", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--rehearse", action="store_true", help="one period, no verdict")
    args = parser.parse_args()
    from soak_audit import fingerprint
    launch(args.capture, args.binaries, args.output, rehearse=args.rehearse)
    print("Capture SHA-256", fingerprint(args.output))
