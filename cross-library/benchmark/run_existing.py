"""Run the existing host test families against an exclusively prepared checkout.

Raw logs remain local. Import only after the end-of-run source check.
"""
import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import time
import tomllib

SUITE = Path(__file__).resolve().parents[2]
HARNESS = "crates/coaptic-plugtest"
# Locked, serial test execution. Do not turn a missing backend into a passing skip.
JOBS = {
    "engine": ("coaptic", "--test plugtest --test block_sweep"),
    "app": (".", "-p coaptic-plugtest --features dtls,oscore"),
    "admission": (".", "-p coaptic-plugtest --features edhoc --test cloud_admission_progress"),
    "peers": (".", "-p peer-coaptic -p peer-coap-rs"),
    "final-flight": (".", "--manifest-path vendor/webrtc-dtls/Cargo.toml --lib final_flight"),
    "record-policy": (".", "--manifest-path vendor/webrtc-dtls/Cargo.toml --lib record_policy"),
    "durable": ("tools/durable-host", ""),
    **{a: ("coaptic/tools/coaptic-"+a, "") for a in ("async-host", "tokio", "embassy", "receipts")},
    "example-service": ("coaptic", "--example fixed_service"),
    "example-pair": ("coaptic", "--example oscore_pair --features std"),
    "example-alloc": ("coaptic", "--example oscore_pair --features std,alloc"),
    "core-all": ("coaptic", "--workspace --all-features"),
    "core-minimal": ("coaptic", "--no-default-features"),
    **{"core-"+f: ("coaptic", "--no-default-features --features "+f)
       for f in ("oscore", "alloc", "alloc,oscore", "std")},
    "fixed": ("coaptic", "--features std --test std_fixed_storage"),
}
PYTHON = ("interop", "benchmark", "esphome", "qualification", "security-profile")
SETTINGS = {"CARGO_INCREMENTAL": "0", "CARGO_PROFILE_TEST_DEBUG": "0",
            "CARGO_PROFILE_DEV_DEBUG": "0", "CARGO_TERM_COLOR": "never",
            "PYTHONUTF8": "1", "PYTHONDONTWRITEBYTECODE": "1", "PYTHONNOUSERSITE": "1"}


def plan(suite, *, preparation=True):
    def tests(names):
        for name in names:
            folder, args = JOBS[name]
            yield name, folder, ["cargo", "test", "--locked", "--no-fail-fast", *args.split(),
                                 "--", "--test-threads=1", "--show-output"]
    first = ("engine", "app", "admission", "peers")
    yield from tests(first)
    for suffix in ("", "-oscore"):
        name = "dogfood" + suffix
        yield name, ".", ["cargo", "run", "--locked", "-p", "coaptic-plugtest",
                          *(["--features", "oscore"] if suffix else []), "--bin", "dogfood",
                          "--", *(["--oscore"] if suffix else []), "--iterations", "2",
                          "--compare", f"{HARNESS}/baselines/{name}.json", "--json", name+".json"]
    yield "idle", "coaptic", ["cargo", "test", "--locked", "--release", "--test", "idle_poll_bench",
                              "--", "--ignored", "--show-output"]
    yield from tests(name for name in JOBS if name not in first)
    if preparation:
        yield "python-preparation", "tools", ["python", "-B", "-m", "unittest", "-v",
                "test_macro_lock_selection", "test_prepare", "test_verify_prepared_capture"]
    for folder in PYTHON:
        root = suite / "tools" / folder
        modules = sorted({p.stem for pattern in ("test_*.py", "*_tests.py") for p in root.glob(pattern)})
        if not modules:
            raise ValueError("Missing test modules for "+folder)
        yield "python-"+folder, "tools/"+folder, ["python", "-B", "-m", "unittest", "-v", *modules]


def durable_lock(data, root):
    """Port the four process-peer pins, preserving durable's dependency edges."""
    if sha256(data).hexdigest() != "5ae448908a2dabe8b208c85aeabd583b35248135e181f359fe66907fa5759ac8":
        raise ValueError("unexpected durable lock")
    marker = b"[[package]]\n"
    packages = {tomllib.loads(v.decode())["name"]: v for v in root.split(marker)[1:]}
    parts = data.split(marker)
    result = [parts[0]]
    for block in parts[1:]:
        name = tomllib.loads(block.decode())["name"]
        if name == "sec1":
            result.append(packages["rustversion"])
        if name == "blake3":
            block = packages[name].split(b"dependencies = ")[0]+b"dependencies = "+block.split(b"dependencies = ")[1]
        elif name in ("constant_time_eq", "uuid"):
            block = packages[name]
        result.append(block)
    return marker.join(result)


def stage_durable(suite, output, core, revision):
    """Prepare the host receipt fixture in its own immutable-source export."""
    sys.path.insert(0, str(suite/"tools/interop"))
    import prepare_current as peer
    dest = output/"durable-input"
    suite_archive = peer.export(suite, revision, dest, ("tools/durable-host", "tools/esphome/rust",
                                                        "crates/qualification-no-std"))
    lib_archive = peer.export(suite/"coaptic", core, dest/"coaptic",
                              peer.CORE_INPUTS + ("examples", "tests", "tools/coaptic-async-host", "tools/coaptic-receipts"))
    lock = dest/"tools/durable-host/Cargo.lock"
    pinned = durable_lock(lock.with_name("Cargo.syn3.lock").read_bytes(), (suite/"Cargo.lock").read_bytes())
    digest = sha256(pinned).hexdigest()
    if digest != "3427f40960b43bc9ac65a9bc1df33cc6bc2da2001c800b444732898a47cf0f80":
        raise ValueError("incorrect durable lock delta")
    manifest = lock.with_name("Cargo.toml")
    before = manifest.read_bytes()
    pin = b'blake3 = "=1.8.7"'
    if before.count(pin) != 1:
        raise ValueError("unexpected durable manifest")
    manifest.write_bytes(before.replace(pin, b'blake3 = "=1.8.9"'))
    lock.write_bytes(pinned)
    return dict(lock=digest, manifest=sha256(manifest.read_bytes()).hexdigest(),
                suite=suite_archive, core=lib_archive)


def check(suite, report, core, revision):
    output = subprocess.check_output([sys.executable, "-B", "tools/verify_prepared_capture.py",
                                      "--expected-core", core, "--expected-suite", revision,
                                      "--prepared-report", report], cwd=suite)
    return json.loads(output)


def save(path, value):
    path.write_text(json.dumps(value, indent=2, allow_nan=False)+"\n", encoding="utf8", newline="\n")


def run(suite, report, output, esphome_python):
    info = json.loads(report.read_bytes())
    core, revision = info["source"], info["suite_source"]
    identity = check(suite, report, core, revision)
    output.mkdir(parents=True, exist_ok=False)
    receipt = dict(schema=2, source=identity, settings=SETTINGS, jobs={},
                   collector=sha256(Path(__file__).read_bytes().replace(b"\r\n", b"\n")).hexdigest(),
                   started=datetime.now(timezone.utc).isoformat(), python=platform.python_version(),
                   os=platform.platform(), target=platform.machine())
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("COAPTIC_", "RUST_TEST_")) and k != "PYTHONPATH"}
    env.update(SETTINGS)
    receipt["packages"] = json.loads(subprocess.check_output([sys.executable, "-m", "pip", "list",
                                                               "--disable-pip-version-check", "--format=json"]))
    try:
        receipt["esphome"] = subprocess.check_output([esphome_python, "-B", "-c",
            "import platform,importlib.metadata as m;print(platform.python_version(),m.version('esphome'))"],
            text=True).strip()
    except (OSError, subprocess.CalledProcessError):
        receipt["esphome"] = None
    for key in ("CARGO_BUILD_TARGET", "CARGO_ENCODED_RUSTFLAGS", "RUSTFLAGS", "RUSTUP_TOOLCHAIN"):
        if env.get(key):
            raise ValueError("unrecorded toolchain override: "+key)
    receipt["core_lock"] = sha256((suite/"coaptic/Cargo.lock").read_bytes()).hexdigest()
    for tool in ("cargo", "rustc"):
        receipt[tool] = subprocess.check_output([tool, "-vV"], cwd=suite, text=True).strip()
    for name, folder, command in plan(suite):
        print("Running", name, flush=True)
        args = command.copy()
        local = env.copy()
        if name.startswith("python-"):
            args[0] = str(esphome_python) if name == "python-esphome" else sys.executable
        if name.startswith("dogfood"):
            args[-1] = str(output / args[-1])
        if name == "app":
            local.update(COAPTIC_OBSERVE_CAPTURE_DIR=str(output/"captures"),
                         COAPTIC_PREPARED_CAPTURE_REPORT=str(report),
                         COAPTIC_PREPARED_CAPTURE_CORE=core, COAPTIC_PREPARED_CAPTURE_SUITE=revision)
        if name == "admission":
            local["COAPTIC_CLOUD_PROGRESS_REPORT"] = str(output/"admission.json")
        cwd = suite/folder
        path = output / (name+".log")
        start = time.monotonic_ns()
        entry = dict(cwd=folder, command=command)
        with path.open("xb") as f:
            try:
                if name == "python-esphome" and not receipt["esphome"]:
                    raise FileNotFoundError("ESPHome test interpreter")
                if name == "durable":
                    receipt["durable"] = stage_durable(suite, output, core, revision)
                    cwd = output/"durable-input"/folder
                    for tool in ("cargo", "rustc"):
                        if subprocess.check_output([tool, "-vV"], cwd=cwd, text=True).strip() != receipt[tool]:
                            raise ValueError("durable toolchain mismatch")
            except (OSError, ValueError, subprocess.CalledProcessError) as exc:
                entry.update(exit=2, blocked=name+" preparation failed ("+type(exc).__name__+")")
                print(str(exc), file=sys.stderr)
            else:
                proc = subprocess.run(args, cwd=cwd, stdout=f, stderr=subprocess.STDOUT, env=local)
                entry["exit"] = proc.returncode
        entry.update(elapsed_ns=time.monotonic_ns()-start, log_sha256=sha256(path.read_bytes()).hexdigest())
        if name.startswith("dogfood") and entry["exit"] == 0:
            entry["output_sha256"] = sha256((output/(name+".json")).read_bytes()).hexdigest()
        receipt["jobs"][name] = entry
        save(output/"progress.json", receipt)
        print(name, entry["exit"], flush=True)
    if check(suite, report, core, revision) != identity:
        raise ValueError("prepared source changed")
    receipt["finished"] = datetime.now(timezone.utc).isoformat()
    save(output/"receipt.json", receipt)
    return int(any(v["exit"] for v in receipt["jobs"].values()))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--suite", type=Path, default=SUITE)
    cli.add_argument("prepared_report", type=Path)
    cli.add_argument("output", type=Path)
    cli.add_argument("--esphome-python", type=Path, default=Path(sys.executable))
    args = cli.parse_args()
    sys.exit(run(args.suite.resolve(), args.prepared_report.resolve(), args.output.resolve(), args.esphome_python.absolute()))
