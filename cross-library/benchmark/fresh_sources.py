"""Prepare a new host-only common campaign. Never replace prior run artifacts."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess

from replay import require

HERE = Path(__file__).resolve().parent
SUITE = HERE.parents[1]
CANDIDATE = "80d08de0f3d9f64d9e2566e06165135d431de912"
LIBCOAP = "851533c3cf63d16984d370ce39d586ecb3694971"
AIOCOAP = "c251e4127f2c5abe7cffb7c0791039968fb4d804"
AIOSHA = "bf920ac18e26fc0a4353feb695839db0fea2574f6434fc497916668fccc205bc"
TARGET = "x86_64-pc-windows-msvc"
GO = "github.com/plgd-dev/go-coap/v3"
POLICY = dict(scope="Host IPv4 loopback only. Five endpoint adapters. No performance or product grade.",
              trials=370, attempts=1, seconds=600, max_result_bytes=4*1024*1024,
              rules="Run every original case once, all directed pairs, retain refusals and failures. "
              "Only the exposed roles and options count. No retry or substitution after a failure. "
              "Replay the client receipt controls and the complete schedule independently.")
SUITE_PATHS = ("/.gitignore", "/.gitattributes", "/rust-toolchain.toml", "/cross-library/Cargo.*",
               "/cross-library/peers/", "/cross-library/benchmark/*.py", "/cross-library/benchmark/*.json",
               "/tools/benchmark/peers/go/", "/tools/benchmark/peers/libcoap/", "/tools/interop/*.py")
CORE_PATHS = ("/.gitattributes", "/Cargo.*", "/build.rs", "/src/", "/crates/coaptic-io/", "/examples/")


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def read(path):
    return json.loads(path.read_bytes())


def save(path, data):
    with path.open("x", encoding="utf-8", newline="\n") as stream:
        stream.write(json.dumps(data, indent=2, sort_keys=True, allow_nan=False) + "\n")


def run(cwd, *cmd, env=None, timeout=300):
    return subprocess.run(list(map(str, cmd)), cwd=cwd, env=env, check=True,
                          stdout=subprocess.PIPE, timeout=timeout).stdout.decode("utf-8").strip()


def clean(path, revision):
    require(run(path, "git", "rev-parse", "HEAD") == revision and
            not run(path, "git", "status", "--porcelain", "--untracked-files=all"),
            f"wrong revision or dirty checkout at {path}")


def clone(source, dest, revision, paths=()):
    # Local mirrors supply Git objects only. No worktree or generated output is copied.
    run(dest.parent, "git", "clone", "--quiet", "--no-checkout", "--no-tags",
        *(["--shared"] if paths else []), "--", source, dest)
    if paths:
        run(dest, "git", "sparse-checkout", "set", "--no-cone", *paths)
    run(dest, "git", "checkout", "--quiet", "--detach", revision)
    clean(dest, revision)


def check_sources(stage, rev):
    clean(stage/"suite", rev)
    clean(stage/"suite/coaptic-benchmark-source", CANDIDATE)
    clean(stage/"libcoap", LIBCOAP)
    clean(stage/"aiocoap", AIOCOAP)


def prepare(stage, core, stock):
    rev = run(SUITE, "git", "rev-parse", "HEAD")
    clean(SUITE, rev)
    stage.mkdir()
    suite = stage/"suite"
    clone(SUITE, suite, rev, SUITE_PATHS)
    clone(core, suite/"coaptic-benchmark-source", CANDIDATE, CORE_PATHS)
    clone(stock, stage/"libcoap", LIBCOAP)
    run(stage, "git", "clone", "--quiet", "--depth", "1", "--branch", "0.4.16",
        "https://github.com/chrysn/aiocoap.git", "aiocoap")
    check_sources(stage, rev)
    save(stage/"plan.json", dict(suite=rev, core=CANDIDATE, libcoap=LIBCOAP, aiocoap=AIOCOAP,
                                 policy=POLICY, driver=digest(Path(__file__))))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", type=Path)
    parser.add_argument("candidate_mirror", type=Path)
    parser.add_argument("libcoap_mirror", type=Path)
    args = parser.parse_args()
    prepare(args.stage.resolve(), args.candidate_mirror.resolve(), args.libcoap_mirror.resolve())
