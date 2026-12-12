"""External, paced five-stack UDP server comparison. Raw receipts, no composite score."""
import argparse
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
import platform
import select
import sys
import time

import psutil
import benchmark as b
from discovery import check_discovery
from replay import require
from soak_audit import metadata
import wire

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools/benchmark"))
from native_diagnostic import windows_cycle_reader

PEERS = ("coaptic", "libcoap", "go-coap", "coap-rs", "aiocoap")
# Case, independent client sockets, groups per second. One second per profile.
CASES = {
    "control": ("P-GET", 1, 200),
    "nested": ("P-PATH", 1, 200),
    "missing": ("P-MISSING", 1, 200),
    "directory": ("P-DISCOVERY", 1, 100),
    "duplicate": ("R-DUPLICATE", 1, 100),
    "burst": ("P-GET", 4, 50),
    "download": ("P-BLOCK2", 1, 40),
    "parallel": ("P-BLOCK2", 2, 20),
}
PATH = {"P-GET": "test", "P-PATH": "nested/test", "P-MISSING": "missing",
        "P-DISCOVERY": ".well-known/core", "P-BLOCK2": "large", "R-DUPLICATE": "test"}
POLICY = dict(id="WIN-UDP-FIVE", cases={k: list(v) for k, v in CASES.items()}, rounds=5,
              transport="Windows IPv4 UDP loopback, unprotected CON, one outstanding per socket",
              seed=0, warmup_groups=5, idle_ns=250_000_000, timeout_ns=200_000_000,
              procedure="Fresh server per window. Idle then warm up. Send each group on distinct sockets "
              "before collecting replies. Block2 advances in lockstep at 64 B. Replay identical CON "
              "once for duplicate. Equal nominal rates for the same profile. Rotate slot and workload.",
              expected="200 ms group timeout. Exact piggybacked replies. Complete before next group. "
              "Report every miss. Only complete windows enter distributions.",
              limits="Cost of adapter and stack together. One-second offered load, not saturation. "
              "CPU time quantized. Process memory includes runtime. Distinct metadata, storage and "
              "service guarantees prevent ranking. Receiver clock includes Python verification and "
              "barriers for other sockets. No setup, client library or security qualification.",
              oracle="audit_five.verify")


def plan():
    for turn in range(len(PEERS)):
        keys = list(CASES)
        for j, name in enumerate(keys[turn:] + keys[:turn]):
            for slot in range(len(PEERS)):
                yield [turn, name, PEERS[(slot + turn + list(CASES).index(name)) % len(PEERS)]]


def sources():
    here = Path(__file__).resolve().parent
    files = ("five.py", "wire.py", "discovery.py", "benchmark.py", "soak_audit.py",
             "../../tools/benchmark/native_diagnostic.py", "../peers/aiocoap_peer.py")
    return {k: hashlib.sha256((here/k).read_bytes().replace(b"\r\n", b"\n")).hexdigest() for k in files}


def artifact_receipt(log, targets, staged):
    """Bind both compilation units and the executable copied for this run."""
    binary, library = targets
    result = {}
    finished = False
    for line in log.read_text(encoding="utf-8-sig").splitlines():
        if not line.startswith("{"):
            continue
        item = json.loads(line)
        require(not finished, "extra event after Cargo finished")
        if item.get("reason") == "build-finished":
            require(item["success"] is True, "failed build")
            finished = True
            continue
        if item.get("reason") != "compiler-artifact" or item["target"]["name"] not in targets:
            continue
        name = item["target"]["name"]
        profile = item["profile"]
        require(name not in result and item["fresh"] is False and profile["opt_level"] == "3"
                and profile["test"] is False and profile["debug_assertions"] is False,
                "ambiguous or non-release rebuild")
        manifest = Path(item["manifest_path"]).resolve(strict=True)
        package = item["package_id"]
        expected = "main.rs" if name == binary else "lib.rs"
        require(Path(item["target"]["src_path"]).resolve(strict=True) == manifest.parent/"src"/expected
                and item["features"] == (["oscore", "std"] if name == "coaptic" else [])
                and item["filenames"], "wrong target source or feature set")
        if name == "coap":
            require(package == "registry+https://github.com/rust-lang/crates.io-index#coap@0.29.0"
                    and manifest.parent.name == "coap-0.29.0", "unexpected coap-rs dependency")
        else:
            root = b.SUITE.parent/"coaptic-benchmark-source" if name == library else b.PEERS/name
            fragment = "#coaptic@0.0.10" if name == "coaptic" else "#0.1.0"
            require(manifest == (root/"Cargo.toml").resolve(strict=True)
                    and package in {"path+" + p.as_uri() + fragment for p in (root.absolute(), root.resolve())},
                    "wrong source tree")
        receipt = {k: item[k] for k in ("profile", "features", "fresh")}
        receipt["manifest_sha256"] = b.digest(manifest)
        receipt["package"] = package.split("#")[-1]
        if name == binary:
            require(item["target"]["kind"] == ["bin"] and item["executable"]
                    and item["executable"] in item["filenames"], "missing executable")
            exe = Path(item["executable"])
            require(exe.name == binary+".exe" and b.digest(exe) == b.digest(staged),
                    "staged binary differs from Cargo output")
            receipt["sha256"] = b.digest(staged)
        else:
            require("lib" in item["target"]["kind"] and item["executable"] is None, "expected library")
        result[name] = receipt
    require(finished and set(result) == set(targets), "missing release rebuild")
    return result


def inputs(record, rust, native):
    common = record["candidate_common"]
    commands = dict(zip(PEERS, ([str(rust/"coaptic-udp.exe")], [str(native/"common-libcoap.exe")],
        [str(native/"common-coap.exe")], [str(rust/"fixed-rs.exe")], [sys.executable, str(b.PEERS/"aiocoap_peer.py")])))
    hashes = {k: b.digest(Path(v[0])) for k, v in commands.items()}
    require(b.package_version("aiocoap") == "0.4.16" and
            b.digest(b.PEERS/"aiocoap_peer.py") == common["implementations"]["aiocoap"]["bundled_adapter_source_sha256"],
            "wrong Python adapter")
    for k in ("libcoap", "go-coap", "aiocoap"):
        require(hashes[k] == common["implementations"][k]["executable_sha256"], "changed retained peer")
    require(b.git(b.SUITE, "status", "--porcelain") == "", "dirty suite")
    core = b.SUITE.parent/"coaptic-benchmark-source"
    require(b.git(core, "status", "--porcelain") == "", "dirty core")
    return commands, dict(hashes=hashes, suite=b.git(b.SUITE, "rev-parse", "HEAD"),
        core=b.git(core, "rev-parse", "HEAD"), sources=sources(), os=platform.platform(),
        python=sys.version, psutil=psutil.__version__, cpus=psutil.cpu_count(), processor=platform.processor(),
        versions={k: common["implementations"][k]["observed_version"] for k in PEERS},
        rust=dict(coaptic=artifact_receipt(rust/"build.log", ("coaptic-udp", "coaptic"), rust/"coaptic-udp.exe"),
                  peer=artifact_receipt(rust/"rs.log", ("coap-rs-peer", "coap"), rust/"fixed-rs.exe")),
        lock=b.digest(b.SUITE/"Cargo.lock"))


def count(case):
    return 16 if case == "P-BLOCK2" else 2 if case == "R-DUPLICATE" else 1


def packet(case, group, lane, block):
    index = 1 + group*64 + lane*16 + (0 if case == "R-DUPLICATE" else block)
    tag = index.to_bytes(2, "big")
    opt = wire.block2_option(block, False, 2, previous=11) if case == "P-BLOCK2" else b""
    return wire.request(PATH[case], mid=tag, token=tag, extra_options=opt)


def check(case, sent, raw, block, prior):
    msg = wire.decode(raw)
    require(raw[:1] == b"\x62" and raw[2:6] == sent[2:6], "unmatched ACK")
    require(msg.code == (132 if case == "P-MISSING" else 69), "wrong response")
    require(all(n in (4, 12, 23, 28) for n, _ in msg.options), "unexpected option")
    if case == "P-BLOCK2":
        metadata(msg, True)
        require(wire.block2(msg) == (block, block < 15, 2) and
                msg.body == wire.LARGE_BODY[64*block:64*(block+1)], "wrong block")
        signature = [(n, v) for n, v in msg.options if n != 23]
        require(prior is None or signature == prior, "changed representation")
        return signature
    if case == "P-DISCOVERY":
        check_discovery(msg)
    elif case == "P-MISSING":
        info = wire.block2(msg, required=False)
        require(info is None or (info[:2] == (0, False) and len(msg.body) <= 16 << info[2]),
                "fragmented 4.04")
    else:
        metadata(msg, False)
        require(msg.body == (b"nested" if case == "P-PATH" else b"qualification"), "wrong payload")
        require(msg.block2_fields is None, "unexpected block")
    if case == "R-DUPLICATE" and block:
        require(raw == prior, "changed duplicate")
    return raw


def exercise(sockets, peer, case, group, base, trace):
    start = time.perf_counter_ns()
    deadline = start + POLICY["timeout_ns"]
    prior = [None]*len(sockets)
    for block in range(count(case)):
        waiting = {}
        for lane, sock in enumerate(sockets):
            pkt = packet(case, group, lane, block)
            stamp = time.perf_counter_ns() - base
            require(sock.sendto(pkt, peer) == len(pkt), "short send")
            waiting[sock] = lane, pkt, stamp
        while waiting:
            remaining = max(0, deadline - time.perf_counter_ns())
            ready = select.select(list(waiting), [], [], remaining / 1e9)[0]
            require(ready, "timeout")
            for sock in ready:
                lane, pkt, sent = waiting.pop(sock)
                raw, addr = sock.recvfrom(1473)
                require(addr == peer and len(raw) <= 1472, "wrong endpoint or size")
                prior[lane] = check(case, pkt, raw, block, prior[lane])
                trace.append([lane, sent, time.perf_counter_ns()-base, raw.hex()])
    require(time.perf_counter_ns() <= deadline, "group overrun")


def capture(spec, command, cycles, row):
    _, name, _ = spec
    case, width, rate = CASES[name]
    with b.server(command, {}, include_pid=True) as (port, pid), ExitStack() as stack:
        peer = (b.LOOPBACK, port)
        sockets = [stack.enter_context(b.datagram_socket()) for _ in range(width)]
        procs = {"server": psutil.Process(pid), "driver": psutil.Process()}

        def snapshot():
            result = {}
            for role, proc in procs.items():
                cpu, memory = proc.cpu_times(), proc.memory_info()
                result[role] = [cpu.user+cpu.system, cycles(proc.pid), memory.private, memory.peak_wset]
            return result

        row.update(server_port=port, ports=[s.getsockname()[1] for s in sockets],
                   idle_start=snapshot(), warm=[], groups=[])
        clock = time.perf_counter_ns
        start = clock()
        time.sleep(POLICY["idle_ns"]/1e9)
        row.update(idle_ns=clock()-start, idle_end=snapshot())
        for i in range(POLICY["warmup_groups"]):
            row["warm"].append([])
            exercise(sockets, peer, case, i, start, row["warm"][-1])
        row["before"] = snapshot()
        base = clock()
        for i in range(rate):
            target = base + i * (1_000_000_000 // rate)
            if (wait := target-clock()) > 0:
                time.sleep(wait/1e9)
            row["groups"].append([])
            exercise(sockets, peer, case, i+POLICY["warmup_groups"], base, row["groups"][-1])
        if (wait := base+1_000_000_000-clock()) > 0:
            time.sleep(wait/1e9)
        row["elapsed_ns"] = clock()-base
        row["after"] = snapshot()
        require(not select.select(sockets, [], [], 0)[0], "trailing traffic")
        require(procs["server"].is_running(), "server died")
        row["status"] = "complete"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("record", "rust", "native", "out"):
        parser.add_argument(key, type=Path)
    args = parser.parse_args()
    record = b.load(args.record)
    cmds, receipt = inputs(record, args.rust, args.native)
    args.out.mkdir(exist_ok=False)
    (args.out/"plan.json").write_text(json.dumps(dict(policy=POLICY, inputs=receipt, plan=list(plan()))))
    cycles = windows_cycle_reader()
    for index, spec in enumerate(plan()):
        row = dict(spec=spec, status="incomplete", binary=receipt["hashes"][spec[2]])
        try:
            capture(spec, cmds[spec[2]], cycles, row)
        except (ValueError, wire.Mismatch, OSError, b.Blocked, psutil.Error) as exc:
            row["error"] = type(exc).__name__
            print(index, spec, row["error"], str(exc)[:90], flush=True)
        (args.out/f"{index:03}.json").write_text(json.dumps(row, separators=(",", ":")))
        if index % 20 == 19:
            print(index+1, "windows", flush=True)
    require(inputs(record, args.rust, args.native)[1] == receipt, "inputs changed")
    (args.out/"finish.json").write_text(json.dumps(receipt))


if __name__ == "__main__":
    main()
