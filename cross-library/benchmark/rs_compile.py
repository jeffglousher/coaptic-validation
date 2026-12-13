"""Build and copy the Windows coap-rs EDHOC peer while the caller holds the Cargo lane."""
import argparse
import json
import os
from pathlib import Path
import subprocess

from provider_handshake import digest, source_hash, require
from benchmark import PEERS

DIRECTORY = PEERS/"rs-edhoc"
SOURCES = ["Cargo.toml", "Cargo.lock", "rs-edhoc.rs"]
EXPECTED = "rustc 1.99.0 (b940084d7 2026-09-28)"
TARGET = "x86_64-pc-windows-msvc"
FLAGS = ["+1.99.0", "build", "--locked", "--offline", "--message-format=json-render-diagnostics", "-j", "2"]


def inputs():
    return {n:source_hash(DIRECTORY/n) for n in SOURCES}


def build(dest):
    compiler = subprocess.check_output(["rustc","+1.99.0","-vV"],text=True).splitlines()
    require(compiler[0] == EXPECTED and "host: "+TARGET in compiler, "different Rust toolchain")
    target = Path(os.environ["CARGO_TARGET_DIR"]).resolve(strict=True)
    blocked = ["RUSTFLAGS","RUSTC_WRAPPER","CARGO_ENCODED_RUSTFLAGS","CARGO_BUILD_TARGET","RUSTC",
               "RUSTC_WORKSPACE_WRAPPER","CARGO_BUILD_RUSTFLAGS","CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS"]
    require(not any(os.environ.get(name) for name in blocked), "non-default build flags")
    env = dict(os.environ, CARGO_INCREMENTAL="0", CARGO_PROFILE_DEV_DEBUG="0", CARGO_TERM_COLOR="never")
    output = dest/"rs-edhoc-locked.exe"
    receipt = dest/"rs-build.json"
    require(not output.exists() and not receipt.exists(), "existing peer")
    captured = inputs()
    events = subprocess.check_output(["cargo",*FLAGS,"--target-dir",str(target)],env=env,
                                     cwd=DIRECTORY,timeout=480).splitlines()
    artifacts = [json.loads(row) for row in events if b'"compiler-artifact"' in row]
    peer, = [entry for entry in artifacts if entry["target"]["name"] == "rs-edhoc"]
    exe = Path(peer["executable"]).resolve(strict=True)
    require(not peer["fresh"] and exe == (target/"debug/rs-edhoc.exe").resolve()
            and Path(peer["target"]["src_path"]).resolve() == (DIRECTORY/"rs-edhoc.rs").resolve()
            and captured == inputs(), "need a new build of the pinned peer")
    raw = exe.read_bytes()
    require(0 < len(raw) < 6*1024*1024, "image size")
    graph = sorted([a["package_id"].split("#")[-1], a["target"]["name"], a["features"]]
                   for a in artifacts if a is not peer)
    require(["coap@0.29.0","coap",["edhoc","router"]] in graph, "coap build features")
    doc = dict(compiler=compiler[0], target=TARGET, profile=peer["profile"], flags=FLAGS,
               incremental=False, sources=captured, fresh=peer["fresh"], image=digest(raw), graph=graph)
    with output.open("xb") as f:
        f.write(raw)
    record = (json.dumps(doc,sort_keys=True,separators=(",",":"))+"\n").encode("ascii")
    with receipt.open("xb") as f:
        f.write(record)
    print(digest(raw), digest(record), len(graph))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("private_stage",type=Path)
    build(parser.parse_args().private_stage.resolve(strict=True))
