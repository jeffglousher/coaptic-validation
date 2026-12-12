"""Windows loopback duplicate-response control with one active socket."""
import argparse
import base64
import gzip
from hashlib import sha256
import json
from pathlib import Path
import platform
import re
import select
import struct
import subprocess
import sys
from time import perf_counter_ns as clock, sleep

import psutil

import benchmark as b
import five
from replay import require
import wire

COUNT = 32768
WARM = 128
TIMEOUT = 200_000_000
CORE = "da69b4973f02807067f0b7eb7ea4aca2ad68c89e"
ARMS = ["baseline", "control", "candidate", "coap-rs"]
POLICY = dict(id="R-DUPLICATE-CPU", section="RFC 7252 §§4.1, 4.5",
              procedure="Windows IPv4 UDP loopback. One socket, unprotected CON GET /test, "
              "immediate duplicate. Closed loop. One logical completion per two verified replies. "
              "New server per window. 250 ms idle. Four balanced orders. Fixed seed zero.",
              expected="Exact source and both complete ACKs within 200 ms. Retain every window. "
              "CPU remains unresolved for an arm if any measured window has fewer than 20 ticks.",
              limits="The driver checks responses and includes its own overhead. No inference about "
              "handler calls, open-loop deadlines, saturation point, security or fastest peer. "
              "The Rust peer has the same reply bytes and different storage and runtime services.",
              count=COUNT, warmup=WARM, timeout_ns=TIMEOUT, oracle="check_udp_replay.py",
              timing="Little-endian u32 nanoseconds: gap, initial, inter-send gap after ACK, duplicate. "
              "Wire digest covers request and reply bytes in order including warm-up.")


def plan():
    for turn in range(4):
        for slot in (0, 1, 3, 2):
            yield [turn, ARMS[(slot+turn) % 4]]


def capture(exe, cycles, row):
    diagnostic = {}
    with b.server([str(exe)], diagnostic, include_pid=True) as (port, pid), b.datagram_socket() as sock:
        peer = (b.LOOPBACK, port)
        processes = [psutil.Process(i) for i in (pid, None)]

        def snapshot():
            result = {}
            for role, proc in zip(("server", "driver"), processes):
                t = proc.cpu_times()
                result[role] = [t.user+t.system, cycles(proc.pid)]
            return result

        row.update(server=port, client=sock.getsockname()[1], idle_start=snapshot())
        start = clock()
        sleep(0.25)
        row.update(idle_ns=clock()-start, idle_end=snapshot())
        samples = bytearray()
        transcript = sha256()
        sock.settimeout(TIMEOUT/1e9)

        def exchange(request, expected):
            sent = clock()
            require(sock.sendto(request, peer) == len(request), "short send")
            reply, address = sock.recvfrom(1473)
            require(address == peer and reply == expected, "wrong endpoint or ACK bytes")
            transcript.update(request)
            transcript.update(reply)
            return sent, clock()

        try:
            for index in range(1, WARM+COUNT+1):
                if index == WARM+1:
                    row.update(before=snapshot())
                    last = base = clock()
                tag = index.to_bytes(2, "big")
                request = wire.request("test", mid=tag, token=tag)
                expected = b"\x62\x45"+tag+tag+b"\xffqualification"
                a, b1 = exchange(request, expected)
                c, end = exchange(request, expected)
                require(end-a <= TIMEOUT, "late pair")
                if index > WARM:
                    samples.extend(struct.pack("<4I", a-last, b1-a, c-b1, end-c))
                    last = end
                row["completed_including_warmup"] = index
            row.update(elapsed_ns=clock()-base, after=snapshot(), transcript=transcript.hexdigest())
            require(not select.select([sock], [], [], 0)[0] and processes[0].is_running(), "extra packet or exit")
        finally:
            # Preserve every complete pair even when a later response or check fails.
            row.update(samples=base64.b64encode(gzip.compress(samples, mtime=0)).decode(),
                       transcript=transcript.hexdigest())
    require(not diagnostic, "server diagnostic")
    row.update(status="complete")


def graph(events):
    """Compare target, features and profile of every unit, ignoring local paths."""
    units = sorted([(e["package_id"].split("#")[-1], e["target"]["name"], e["target"]["kind"],
                     e["features"], e["profile"])
                    for e in events if e["reason"] == "compiler-artifact"], key=str)
    return dict(count=len(units), sha256=sha256(json.dumps(units, sort_keys=True).encode()).hexdigest())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("retained", "output"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--lane")
    args = parser.parse_args()
    suite, core = b.SUITE, b.SUITE.parent/"coaptic-benchmark-source"
    out = args.output.resolve()
    out.mkdir(exist_ok=False)
    versions = {key: b.git(p, "rev-parse", "HEAD") for key, p in (("suite", suite), ("core", core))}
    require(versions["core"] == CORE and versions["suite"] and
            all(b.git(p, "status", "--porcelain") == "" for p in (suite, core)), "dirty or wrong source")
    info = dict(versions=versions, plan=list(plan()), policy=POLICY, python=sys.version,
                cpu=platform.processor(), cpus=psutil.cpu_count(), system=platform.platform(),
                rust=b.capture(["rustc", "-vV"], cwd=suite), cargo=b.capture(["cargo", "-V"], cwd=suite),
                psutil=psutil.__version__, sources=five.sources(), lock=b.digest(suite/"Cargo.lock"),
                collector=sha256(Path(__file__).read_bytes().replace(b"\r\n", b"\n")).hexdigest())
    (out/"plan.json").write_text(json.dumps(info))
    candidate = out/"coaptic-udp.exe"
    cmd = ["cargo", "build", "--release", "--locked", "--message-format=json-render-diagnostics",
           "-p", "coaptic-udp", "-p", "coap-rs-peer"]
    if args.lane:
        cmd = ["agent-resources", "run", "--id", args.lane, "--directory", str(suite), "--", *cmd]
    log = out/"build.log"
    with log.open("xb") as f:
        subprocess.run(cmd, cwd=suite, check=True, stdout=f, timeout=240)
    events = [json.loads(line) for line in log.read_text(encoding="utf-8-sig").splitlines() if line.startswith("{")]
    retained_log = (args.retained/"build.log").read_text(encoding="utf-8-sig")
    control = graph([json.loads(x) for x in retained_log.splitlines() if x.startswith("{")])
    info["graph"] = graph(events)
    require(info["graph"] == control == dict(count=107, sha256=
            "b089e2fbe0e6838c6ff5781283e7b26172b14bbe214c427a6abbad31a6a1de62"),
            "changed dependency features or profiles")
    exe, = [e["executable"] for e in events if e["reason"] == "compiler-artifact"
            and e["target"]["name"] == "coaptic-udp"]
    candidate.write_bytes(Path(exe).read_bytes())
    info["build"] = five.artifact_receipt(log, ("coaptic-udp", "coaptic"), candidate)
    retained = args.retained
    binaries = dict(baseline=retained/"coaptic-udp.exe", control=retained/"coaptic-udp.exe",
                    candidate=candidate, **{"coap-rs": retained/"fixed-rs.exe"})
    hashes = {k: b.digest(p) for k, p in binaries.items()}
    old = b.load(Path(__file__).parent/"evidence/windows-20261211/results.json")["five_server"]["inputs"]
    require(hashes["baseline"] == old["hashes"]["coaptic"] and hashes["coap-rs"] == old["hashes"]["coap-rs"]
            and len(set(hashes.values())) == 3 and info["lock"] == old["lock"], "changed controls")
    require(info["rust"].startswith("rustc 1.99.0 ") and info["cargo"].startswith("cargo 1.99.0 "),
            "match original compiler")
    marker = b"b940084d7eb6a299eb4bfeb8e34901bc051e7ac4"
    for path in set(binaries.values()):
        raw = path.read_bytes().replace(b"\\", b"/")
        require(set(re.findall(rb"rustc/([0-9a-f]{40})/library/", raw)) == {marker},
                "compiler marker mismatch")
    info.update(hashes=hashes, rows=[])
    cycles = five.windows_cycle_reader()
    for i, spec in enumerate(info["plan"]):
        arm = spec[1]
        row = dict(spec=spec, sha256=hashes[arm], status="incomplete")
        try:
            require(b.digest(binaries[arm]) == hashes[arm], "changed executable")
            capture(binaries[arm], cycles, row)
        except (ValueError, OSError, psutil.Error, b.Blocked, struct.error) as exc:
            row.update(error=type(exc).__name__, completed=row.get("completed_including_warmup", 0),
                       reason=str(exc) if type(exc) is ValueError and str(exc) in {
                           "short send", "late pair", "wrong endpoint or ACK bytes", "extra packet or exit",
                           "changed executable", "server diagnostic"} else "collection error")
        info["rows"].append(row)
        (out/f"{i:02}.json").write_text(json.dumps(row))
        print(i, arm, row["status"], flush=True)
    require(all(b.git(p, "status", "--porcelain") == "" and b.git(p, "rev-parse", "HEAD") == versions[k]
                for k, p in (("suite", suite), ("core", core))), "changed source")
    (out/"capture.json").write_text(json.dumps(info))
    require(all(x["status"] == "complete" for x in info["rows"]), "incomplete run")


if __name__ == "__main__":
    main()
