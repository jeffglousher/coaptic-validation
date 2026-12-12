"""Rebuild two Coaptic revisions and rotate fresh Windows processes. No sockets."""
import argparse
import hashlib
import io
import itertools
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import threading
import zipfile

import psutil

from replay import require

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]/"tools/benchmark"))
from native_diagnostic import windows_cycle_reader

REVS = {"base": "72ef786a9b5ef310c33806b33c8f20236cb66834",
        "candidate": "da69b4973f02807067f0b7eb7ea4aca2ad68c89e"}
PROFILES = [(4, 4), (32, 32), (256, 1), (256, 256)]
COUNT = 1048576
PROBE = HERE/"replay_scale.rs"
CARGO = ["cargo", "rustc", "--locked", "--release", "--lib", "--message-format=json-render-diagnostics"]
RUSTC = ["rustc", "--edition=2024", "-Copt-level=3"]
POLICY = dict(id="HOST-REPLAY-SCALE", requirement="RFC 7252 §4.5, §4.1",
              obligation="Diagnostic duplicate replay with one handler effect per peer",
              transport="In-memory DatagramIo, unprotected POST /value, fixed logical clock 1 ms",
              profiles=[list(p) for p in PROFILES], operations=COUNT, warmup=2048, seed=0,
              expected="Every duplicate has the exact peer, token, MID and peer-specific ACK. "
              "256 inline bytes, one effect per peer. No timing qualification.",
              limits="One optimized build per revision. Sequential warm hits including the oracle. "
              "Inline App includes Io. No stack high-water, heap, network, saturation or expiry inference.",
              method="All six orders of baseline, same EXE control, candidate. Median and range of paired "
              "ratios. Max absolute control delta is a noise diagnostic. No selection by timing.",
              cargo=CARGO+["--", "-Copt-level=3"], rustc=RUSTC, oracle="replay_scale.rs + check_scale.py")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def plan():
    for turn, order in enumerate(itertools.permutations(["base", "control", "candidate"])):
        i = turn % len(PROFILES)
        for capacity, live in PROFILES[i:]+PROFILES[:i]:
            for name in order:
                yield [turn, capacity, live, name]


def output(*args, cwd=HERE):
    return subprocess.check_output(args, cwd=cwd, timeout=180).decode("utf8").strip()


def build(root, scratch, lane, name):
    source = scratch/name
    archive = subprocess.check_output(["git", "archive", "--format=zip", REVS[name], "src", "Cargo.lock",
                                       "Cargo.toml", "crates/coaptic-io", "examples", "tests", "README.md"], cwd=root)
    with zipfile.ZipFile(io.BytesIO(archive)) as z:
        z.extractall(source)
    manifest = source/"Cargo.toml"
    command = [*CARGO, "--manifest-path", str(manifest), "--", "-Copt-level=3"]
    if lane:
        command = ["agent-resources", "run", "--id", lane, "--directory", str(root), "--", *command]
    log = output(*command, cwd=root)
    (scratch/(name+".log")).write_text(log, encoding="utf8")
    events = [json.loads(line) for line in log.splitlines() if line.startswith("{")]
    require(events[-1] == dict(reason="build-finished", success=True), "Cargo did not finish")
    artifact, = [e for e in events if e["reason"] == "compiler-artifact" and e["target"]["name"] == "coaptic"]
    require(artifact["fresh"] is False and artifact["profile"]["opt_level"] == "3"
            and artifact["profile"]["test"] is False and artifact["features"] == ["default", "oscore"]
            and Path(artifact["manifest_path"]).samefile(manifest), "not a source-matched rebuild")
    lib, = [Path(f) for f in artifact["filenames"] if f.endswith(".rlib")]
    before = digest(lib)
    target = scratch/(name+".exe")
    output(*RUSTC, "--extern", f"coaptic={lib}", "-L", f"dependency={lib.parent/'deps'}",
           str(PROBE), "-o", str(target), cwd=root)
    require(digest(lib) == before, "shared library changed during link")
    return dict(revision=REVS[name], archive=hashlib.sha256(archive).hexdigest(), lock=digest(source/"Cargo.lock"),
                rlib=before, executable=digest(target), profile=artifact["profile"], features=artifact["features"],
                fresh=artifact["fresh"])


def trial(spec, path, sha, cycles):
    _, n, live, _ = spec
    require(digest(path) == sha, "executable changed")
    with subprocess.Popen([str(path), str(n), str(live), str(COUNT)], text=True,
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as child:
        timer = threading.Timer(30, child.kill)
        timer.start()
        try:
            process = psutil.Process(child.pid)

            def snapshot():
                cpu = process.cpu_times()
                return [cpu.user+cpu.system, cycles(child.pid)]

            def advance():
                child.stdin.write("go\n")
                child.stdin.flush()

            ready, app, row = child.stdout.readline().split()
            require(ready == "ready", "bad warmup")
            before = snapshot()
            advance()
            status, wall, verified, effects = child.stdout.readline().split()
            after = snapshot()
            advance()
            require(status == "done" and child.wait(timeout=5) == 0 and not child.stdout.read()
                    and int(verified) == COUNT and int(effects) == live, "bad replay")
            return dict(spec=spec, sha256=sha, app=int(app), row=int(row), wall_ns=int(wall),
                        verified=int(verified), effects=int(effects), before=before, after=after)
        finally:
            timer.cancel()
            if child.poll() is None:
                child.kill()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("core", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("--lane")
    args = parser.parse_args()
    root, out = args.core.resolve(), args.out.resolve()
    require(sys.platform == "win32" and not output("git", "status", "--porcelain"), "clean Windows run only")
    require(not any(k.startswith("CARGO_PROFILE_RELEASE_") or k in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS")
                    for k in os.environ), "external build flags")
    out.mkdir(exist_ok=False)
    result = dict(policy=POLICY, suite=output("git", "rev-parse", "HEAD"), plan=list(plan()),
                  fixture=digest(PROBE), collector=digest(Path(__file__)), rust=output("rustc", "-vV", cwd=root),
                  cargo=output("cargo", "-V", cwd=root), host=platform.platform(), cpu=platform.processor(),
                  cpus=psutil.cpu_count(), python=sys.version, psutil=psutil.__version__)
    (out/"plan.json").write_text(json.dumps(result))
    result["builds"] = {name: build(root, out, args.lane, name) for name in REVS}
    cycles = windows_cycle_reader()
    result["rows"] = []
    for index, spec in enumerate(result["plan"]):
        name = "base" if spec[3] == "control" else spec[3]
        row = trial(spec, out/(name+".exe"), result["builds"][name]["executable"], cycles)
        (out/f"{index:02}.json").write_text(json.dumps(row))
        result["rows"].append(row)
        if index % 12 == 11:
            print(index+1, "windows", flush=True)
    require(result["fixture"] == digest(PROBE) and result["collector"] == digest(Path(__file__))
            and result["suite"] == output("git", "rev-parse", "HEAD") and not output("git", "status", "--porcelain"),
            "source changed during capture")
    (out/"capture.json").write_text(json.dumps(result))


if __name__ == "__main__":
    main()
