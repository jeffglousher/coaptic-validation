"""Assemble a local Supervisor app from committed Coaptic and validation sources."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent
SUITE = HERE.parents[2]
APP = "coaptic_benchmark"
BENCH = "tools/benchmark/"
FIXTURE = ["vendor/webrtc-dtls", "tools/interop/coap_dtls.rs", "tools/interop/dtls_listener.rs",
           *(BENCH + name for name in ("native", "peers/libcoap", "protected", "native_profiles.py",
                                       "native_diagnostic.py", "udp_readiness.py", "compare_ack.py", "campaign.py"))]
CORE = ["Cargo.toml", "src", "crates/coaptic-io", "tools/coaptic-tokio", "examples",
        "README.md", "LICENSE-MIT", "LICENSE-APACHE"]


def git(repo, *args):
    return subprocess.check_output(["git", "-C", repo, *args])


def archive(repo, paths, name, out):
    revision = git(repo, "rev-parse", "HEAD").decode().strip()
    blob = git(repo, "archive", "--format=tar.gz", revision, "--", *paths)
    (out / (name + ".tar.gz")).write_bytes(blob)
    return {"revision": revision, "archive_sha256": hashlib.sha256(blob).hexdigest()}


def prepare(core, destination):
    if destination.exists():
        raise ValueError("choose a new destination directory")
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=destination.parent) as temp:
        out = Path(temp) / APP
        out.mkdir()
        sources = {"suite": archive(SUITE, FIXTURE, "fixture", out),
                   "core": archive(core, CORE, "core", out),
                   "libcoap": {"revision": "851533c3cf63d16984d370ce39d586ecb3694971"}}
        revision = sources["suite"]["revision"]
        prefix = HERE.relative_to(SUITE).as_posix() + "/" + APP + "/"
        for entry in git(SUITE, "ls-tree", "--name-only", revision + ":" + prefix.rstrip("/")).decode().splitlines():
            (out / entry).write_bytes(git(SUITE, "show", revision + ":" + prefix + entry))
        (out / "sources.json").write_text(json.dumps(sources, indent=2) + "\n", encoding="utf-8")
        out.rename(destination)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    prepare(args.core.resolve(), args.output.resolve())
