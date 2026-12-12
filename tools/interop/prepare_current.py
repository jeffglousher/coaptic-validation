"""Archive clean process-peer sources and stage the reviewed lock without Cargo.

Run from the validation root with Python 3.11+:
    python -B tools/interop/prepare_current.py --core coaptic --output cross-library/target/current-peers

Use --expected-suite and --expected-core to require specific full commit IDs.
Build in the fresh directory with --locked. A prepared.json receipt identifies
the inputs only. A failed preparation must never be used as a build receipt.
"""
import argparse
from hashlib import sha256
import io
import json
import os
from pathlib import Path, PureWindowsPath
import subprocess
import tarfile
import tomllib

SUITE = Path(__file__).resolve().parents[2]
SOURCE = "3e0bd37598b03552a867bbd1d36c92dd882e0788f2aa8a4b47b5522ba819da9c"
SELECTED = "fd1fd2e52adbb36a9423fa40a0dea4c4cecbd71c43bd1e415933a1988dcc854b"
ESP_SOURCE = "b1f1574484e978f20ad78f037c2546922e3bbaebc3fe395c6bcabac501cd4c4a"
ESP_SELECTED = "59ef3ec58e734a4f8a33f073bdabbe16897da6d6b25e8c662a2faccc7c388e98"
SUITE_INPUTS = ("Cargo.toml", "Cargo.syn3.lock", "crates", "vendor/webrtc-dtls", "tools/interop")
CORE_INPUTS = ("Cargo.toml", "crates", "src")
OPTIONAL = ("build.rs", "examples", "tests", "benches")
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"


def selected_lock(source, *, esphome=False):
    """Reproduce the reviewed four-package delta on the exact Syn 3 input."""
    if sha256(source).hexdigest() != (ESP_SOURCE if esphome else SOURCE):
        raise ValueError("unexpected ESPHome lock digest" if esphome else "unexpected Cargo.syn3.lock digest")
    blocks = source.decode("utf-8").split("[[package]]\n")
    updates = {
        "blake3": ("1.8.9", "68fe79e887dd9b3d00ffb29973ff39df3d99b81e6fefbde49636989bd56264d6"),
        "constant_time_eq": ("0.6.2", "144e7f1de087984240b7816d47f698b414979faa6f40839c5b86d6bd47db57b7"),
        "uuid": ("1.29.3", "3c14b15dffa2f4bd712103e857140aa04a4f2ff6e955c77d7eb8e53ee02a3b64"),
    }
    result = [blocks[0]]
    for block in blocks[1:]:
        name = tomllib.loads(block)["name"]
        if name == ("sec1" if esphome else "scopeguard"):
            result.append(
                'name = "rustversion"\nversion = "1.0.23"\n'
                f'source = "{REGISTRY}"\n'
                'checksum = "cf54715a573b99ac80df0bc206da022bcd442c974952c7b9720069370852e21f"\n\n'
            )
        if name in updates:
            version, checksum = updates[name]
            block = (f'name = "{name}"\nversion = "{version}"\nsource = "{REGISTRY}"\n'
                     f'checksum = "{checksum}"\n' + block.split("\n", 4)[4])
            if name == "constant_time_eq":
                block = block.rstrip("\n") + '\ndependencies = [\n "rustversion",\n]\n\n'
        result.append(block)
    data = "[[package]]\n".join(result).encode()
    if sha256(data).hexdigest() != (ESP_SELECTED if esphome else SELECTED):
        raise ValueError("unexpected selected lock digest")
    return data


def git(root, *args):
    return subprocess.check_output(["git", "--no-optional-locks", "-C", str(root), *args])


def head(root, expected):
    if git(root, "rev-parse", "--show-prefix").strip():
        raise ValueError(f"expected repository root: {root}")
    commit = git(root, "rev-parse", "--verify", "HEAD").decode().strip()
    if expected is not None and expected != commit:
        raise ValueError(f"unexpected commit at {root}")
    if git(root, "status", "--porcelain", "--untracked-files=normal"):
        raise ValueError(f"dirty source: {root}")
    return commit


def reserved(part):
    if hasattr(os.path, "isreserved"):
        return os.path.isreserved(part)
    return PureWindowsPath(part).is_reserved()


def unpack(data, dest, inputs):
    """Copy regular files only. Never follow archive links or restore metadata."""
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
        for item in archive:
            if item.isdir():
                continue
            parts = item.name.split("/")
            if (not item.isfile() or "\\" in item.name or ":" in item.name
                    or any(part in ("", ".", "..") or part.endswith((" ", "."))
                           or part.casefold() == ".git" or reserved(part) for part in parts)
                    or not any(item.name == path or item.name.startswith(path + "/") for path in inputs)):
                raise ValueError(f"unexpected archive entry: {item.name}")
            path = dest.joinpath(*parts)
            path.parent.mkdir(parents=True, exist_ok=True)
            with archive.extractfile(item) as src, path.open("xb") as out:
                out.write(src.read())
    if not all((dest / name).exists() for name in inputs):
        raise ValueError("archive omitted required input")


def export(root, commit, dest, inputs):
    data = git(root, "archive", "--format=tar", commit, "--", *inputs)
    unpack(data, dest, inputs)
    return dict(commit=commit, inputs=list(inputs), archive_sha256=sha256(data).hexdigest())


def prepare(suite, core, output, expected_suite=None, expected_core=None, esphome=False):
    suite, core = suite.resolve(), core.resolve()
    output = output.parent.resolve() / output.name
    suite_sha, core_sha = head(suite, expected_suite), head(core, expected_core)
    for root in (suite, core):
        if output.is_relative_to(root):
            if any(part.casefold() == ".git" for part in output.relative_to(root).parts):
                raise ValueError("output must not be in Git metadata")
            git(root, "check-ignore", "--", output.relative_to(root).as_posix() + "/")
    optional = git(core, "ls-tree", "--name-only", core_sha, "--", *OPTIONAL).decode().splitlines()
    output.mkdir(parents=True, exist_ok=False)
    inputs = ("tools/esphome/rust", "crates/qualification-no-std") if esphome else SUITE_INPUTS
    suite_info = export(suite, suite_sha, output, inputs)
    if esphome:
        optional += ["tools/coaptic-receipts", "tools/coaptic-async-host"]
    core_info = export(core, core_sha, output / "coaptic", CORE_INPUTS + tuple(optional))
    deps = tomllib.loads((output / "coaptic/Cargo.toml").read_text(encoding="utf-8"))["dependencies"]
    macros = tomllib.loads((output / "coaptic/crates/coaptic-io/Cargo.toml").read_text(encoding="utf-8"))
    if (deps["blake3"]["version"], deps["uuid"]["version"], macros["dependencies"]["syn"]["version"]) != (
            "=1.8.9", "=1.29.3", "3"):
        raise ValueError("unsupported core dependency pins")
    if esphome:
        manifest = output / "tools/esphome/rust/Cargo.toml"
        before = manifest.read_bytes()
        pin = b'blake3 = { version = "=1.8.7"'
        expected = tomllib.loads(before.decode("utf-8"))
        dependency = expected.get("dependencies", {}).get("blake3")
        if before.count(pin) != 1 or dependency != {
                "version": "=1.8.7", "default-features": False, "optional": True}:
            raise ValueError("unexpected ESPHome manifest pin")
        dependency["version"] = "=1.8.9"
        selected = before.replace(pin, pin.replace(b"1.8.7", b"1.8.9"))
        if tomllib.loads(selected.decode("utf-8")) != expected:
            raise ValueError("unexpected ESPHome manifest delta")
        manifest.write_bytes(selected)
        lock = manifest.with_name("Cargo.lock")
        lock.write_bytes(selected_lock(lock.read_bytes(), esphome=True))
    else:
        lock = output / "Cargo.lock"
        selected = selected_lock((output / "Cargo.syn3.lock").read_bytes())
        with lock.open("xb") as stream:
            stream.write(selected)
    if sha256(lock.read_bytes()).hexdigest() != (ESP_SELECTED if esphome else SELECTED):
        raise ValueError("staged Cargo.lock digest differs")
    head(suite, suite_sha)
    head(core, core_sha)
    receipt = dict(schema="coaptic-process-peer-inputs/1", suite=suite_info, core=core_info,
                   source_lock_sha256=SOURCE, selected_lock_sha256=SELECTED)
    if esphome:
        receipt.update(schema="coaptic-esphome-inputs/1", source_lock_sha256=ESP_SOURCE,
                       selected_lock_sha256=ESP_SELECTED, source_manifest_sha256=sha256(before).hexdigest(),
                       selected_manifest_sha256=sha256(manifest.read_bytes()).hexdigest())
    with (output / "prepared.json").open("x", encoding="utf-8") as stream:
        json.dump(receipt, stream, indent=2)
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--esphome", action="store_true", help="stage the network archive instead of process peers")
    parser.add_argument("--suite", type=Path, default=SUITE)
    parser.add_argument("--core", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--expected-suite")
    parser.add_argument("--expected-core")
    print(json.dumps(prepare(**vars(parser.parse_args()))))


if __name__ == "__main__":
    main()
