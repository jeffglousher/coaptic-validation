"""Collect the preregistered native server CPU-resolution control on Windows."""
import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
from hashlib import sha256
import os
from pathlib import Path
import platform
import select
import sys
import subprocess
from time import perf_counter_ns as clock, sleep
import zlib

import psutil

import benchmark
import five
import fresh_sources as src
import pace_protocol as rules
import pace_phase
from replay import require
import wire


def inputs(stage):
    commands, env, proof = rules.identity(stage)
    # Only the child Python server imports the isolated aiocoap wheel.
    for key in ("PYTHONPATH", "PYTHONNOUSERSITE", "PYTHONDONTWRITEBYTECODE", "PYTHONUTF8"):
        os.environ[key] = env[key]
    files = [Path(__file__), *(Path(m.__file__) for m in
             (rules, pace_phase, benchmark, five, wire, sys.modules["native_diagnostic"]))]
    return commands, dict(proof=proof, observer=src.run(src.SUITE, "git", "rev-parse", "HEAD"),
                          receipt=rules.pins.RECEIPT, sources={p.name: rules.pins.code_hash(p) for p in files},
                          python=sys.version, launcher=src.digest(Path(sys.executable)), psutil=psutil.__version__,
                          logical_cpus=psutil.cpu_count(), system=platform.platform(), cpu=platform.processor())


def snapshot(processes, cycles, origin, row):
    stamp = dict(at=clock()-origin)
    for key, process in processes.items():
        cpu = process.cpu_times()
        memory = process.memory_info()
        stamp[key] = dict(user=round(cpu.user*rules.SECOND), kernel=round(cpu.system*rules.SECOND),
                          cycles=cycles(process.pid), private=memory.private, rss=memory.rss,
                          peak=memory.peak_wset)
    if any(stamp[k]["private"] > rules.POLICY["max_private"] for k in processes):
        row["limit_sample"] = stamp
        raise ValueError("process memory guard")
    stamp["end"] = clock()-origin
    return stamp


def exchange(slot, first, base, sockets, peer, trace, state, packet=rules.packet):
    state["first"] = first
    deadline = clock()+rules.GUARD
    waiting = {}
    lane, attempt = None, None
    try:
        for offset, sock in enumerate(sockets):
            lane = first+offset
            sent = packet(slot, lane)
            stamp = clock()-base
            attempt = (lane, stamp, sent)
            require(sock.sendto(sent, peer) == len(sent), "short UDP send")
            waiting[sock] = attempt
            attempt = None
        while waiting:
            lane = None
            ready = select.select(list(waiting), [], [], max(0, deadline-clock())/rules.SECOND)[0]
            require(ready, "group timeout")
            for sock in ready:
                lane, stamp, sent = waiting[sock]
                data, addr = sock.recvfrom(2048)
                received = clock()-base
                try:
                    require(addr == peer and 8 <= len(data) <= 32, "wrong source or size")
                    require(data[:2] == b"\x64\x45" and data[2:8] == sent[2:8], "wrong response header")
                    message = wire.decode(data)
                    require(message.body == b"qualification" and message.options in ([], [(12, b"")], [(12, b"*")]),
                            "wrong GET response")
                except (ValueError, wire.Mismatch):
                    state["mismatch"] = [lane, stamp, received, sent.hex(), data.hex(), addr == peer]
                    raise
                verified = clock()-base
                trace.extend(rules.HEADER.pack(stamp, received, verified, lane, addr[1], len(data)))
                trace.extend(data)
                del waiting[sock]
                state["useful" if first >= rules.WARM else "primed"] += 1
        require(clock() < deadline, "group overrun")
    except Exception:
        state.update(last_ns=clock()-base, last_sequence=lane,
                     waiting=[[i, stamp, pkt.hex()] for i, stamp, pkt in waiting.values()])
        if attempt:
            state["failed_send"] = [attempt[0], attempt[1], attempt[2].hex()]
        raise


def measure(command, spec, row, trace, cycles, shifted=False):
    width = spec["width"]
    request = pace_phase.packet if shifted else rules.packet
    start = clock()
    with benchmark.server(command, row, include_pid=True) as (port, pid), ExitStack() as stack:
        row.update(ready_ns=clock()-start, server_pid=pid, driver_pid=os.getpid(), server_port=port)
        server = psutil.Process(pid)
        require(Path(server.exe()).samefile(command[0]), "different server executable")
        processes = dict(server=server, driver=psutil.Process())
        peer = (benchmark.LOOPBACK, port)
        sockets = [stack.enter_context(benchmark.datagram_socket()) for _ in range(width)]
        row["phase"] = "idle"
        row.update(ports=[s.getsockname()[1] for s in sockets], idle_start=snapshot(processes, cycles, start, row))
        sleep(rules.IDLE/rules.SECOND)
        row["idle_end"] = snapshot(processes, cycles, start, row)
        row["phase"] = "warm"
        warm = clock()
        for i in range(0, rules.WARM, width):
            exchange(spec["index"], i, warm, sockets, peer, trace, row, request)
        row["warm_ns"] = clock()-warm
        row["phase"] = "measurement"
        row["first"] = rules.WARM
        row["before"] = snapshot(processes, cycles, start, row)
        base = clock()
        row.update(offset_ns=base-start, samples=[])
        for i in range(0, rules.COUNT, width):
            row["first"] = rules.WARM+i
            target = pace_phase.target(i, width) if shifted else rules.target(i)
            delay = base+target-clock()
            if delay > 0:
                sleep(delay/rules.SECOND)
            require(clock()-base < rules.POLICY["window_limit_ns"], "window time guard")
            if i and i % rules.RATE == 0:
                row["samples"].append(snapshot(processes, cycles, start, row))
                if clock()-base >= rules.POLICY["window_limit_ns"]:
                    row["guard_after_probe"] = True
                    raise ValueError("window time guard")
            exchange(spec["index"], rules.WARM+i, base, sockets, peer, trace, row, request)
        remaining = base+rules.target(rules.COUNT)-clock()
        if remaining > 0:
            sleep(remaining/rules.SECOND)
        row["elapsed_ns"] = clock()-base
        row["after"] = snapshot(processes, cycles, start, row)
        require(row["elapsed_ns"] <= rules.POLICY["window_limit_ns"], "window time guard")
        trailing = select.select(sockets, [], [], 0)[0]
        if trailing:
            row["trailing"] = []
            for sock in trailing:
                packet, addr = sock.recvfrom(2048)
                row["trailing"].append([sockets.index(sock), packet.hex(), addr == peer])
            raise ValueError("trailing traffic")
        require(server.is_running(), "server stopped")
        row["phase"] = "cleanup"
    row.update(status="complete", phase="finished")


def collect(stage, out, shifted=False):
    require(sys.platform == "win32", "Windows collector only")
    src.clean(src.SUITE, src.run(src.SUITE, "git", "rev-parse", "HEAD"))
    commands, before = inputs(stage)
    cycles = five.windows_cycle_reader()
    out.mkdir()
    plan = dict(policy=pace_phase.POLICY if shifted else rules.POLICY, schedule=rules.schedule(), inputs=before)
    src.save(out/"plan.json", plan)
    manifest = []
    for spec in plan["schedule"]:
        actor, slot = spec["actor"], spec["index"]
        row = dict(spec=spec, status="incomplete", useful=0, primed=0, phase="setup", image=before["proof"]["images"][actor],
                   started=datetime.now(timezone.utc).isoformat())
        trace = bytearray()
        opened = clock()
        try:
            measure(commands[actor], spec, row, trace, cycles, shifted)
        except (ValueError, wire.Mismatch, OSError, benchmark.Blocked, psutil.Error, subprocess.TimeoutExpired) as exc:
            row.update(status="incomplete", error=type(exc).__name__,
                       reason=str(exc) if type(exc) is ValueError else "needs review")
        row["process_ns"] = clock()-opened
        if "server_stderr" in row:
            row["diagnostic"] = sha256(row.pop("server_stderr").encode()).hexdigest()
            row["status"] = "incomplete"
        require(len(trace) < 1024**2, "trace budget")
        name = f"{slot:03}"
        with (out/(name+".zlib")).open("xb") as stream:
            stream.write(zlib.compress(trace, 1))
        row.update(trace=src.digest(out/(name+".zlib")), size=len(trace), finished=datetime.now(timezone.utc).isoformat())
        src.save(out/(name+".json"), row)
        manifest.append(src.digest(out/(name+".json")))
        print(name, actor, spec["width"], spec["arm"], row["status"], row["useful"], row.get("reason",""), flush=True)
        if row["status"] == "incomplete" and ("server_pid" in row and psutil.pid_exists(row["server_pid"])
                                               or row.get("error") == "TimeoutExpired"):
            raise RuntimeError("check server custody before continuing")
    require(inputs(stage)[1] == before, "changed source, observer or images")
    receipt = out/"finish.json"
    src.save(receipt, dict(plan=src.digest(out/"plan.json"), windows=manifest, inputs=before,
                           finished=datetime.now(timezone.utc).isoformat()))
    print("Retain separately", src.digest(receipt), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--shifted", action="store_true", help="gradually shift the phase within each 1,024 groups")
    parser.add_argument("--preflight", action="store_true")
    args = parser.parse_args()
    if args.preflight:
        _, config = inputs(args.stage.resolve())
        print(config["proof"]["versions"], config["logical_cpus"], len(rules.schedule()))
        check = snapshot(dict(driver=psutil.Process()), five.windows_cycle_reader(), clock(), {})
        print(sorted(check["driver"]))
    else:
        collect(args.stage.resolve(), args.output.resolve(), args.shifted)
