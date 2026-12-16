"""Build and identify the clean common peers in a leased Windows host lane."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import sys
import tarfile
import tomllib

import fresh_provenance as provenance
import fresh_sources as src
from fresh_sources import check_sources, digest, read, run, save
from replay import require


def source_hashes(raw):
    lf = raw.replace(b"\r\n", b"\n")
    return {sha256(data).hexdigest() for data in (lf, lf.replace(b"\n", b"\r\n"))}


def plan(stage):
    p = read(stage/"plan.json")
    # The dated writer seals its exact checkout bytes. Recognize just Git's two newline forms.
    require(p == dict(suite=p["suite"], core=src.CANDIDATE, libcoap=src.LIBCOAP, aiocoap=src.AIOCOAP,
                      policy=src.POLICY, driver=p["driver"])
            and p["driver"] in source_hashes(Path(src.__file__).read_bytes()), "different source plan")
    check_sources(stage, p["suite"])
    return p


def registry(crate, lock, name, version):
    # Verify the actual registry tree, not only Cargo's cached package ID.
    directory = Path(crate["manifest_path"]).parent
    registry = directory.parents[1]
    file = registry.parent/"cache"/directory.parent.name/(directory.name+".crate")
    matches = [p for p in lock["package"] if p["name"] == name and p["version"] == version]
    require(len(matches) == 1 and matches[0]["checksum"] == digest(file)
            and directory.name == f"{name}-{version}", "wrong registry archive")
    with tarfile.open(file) as archive:
        names = set()
        for member in archive:
            if member.isfile():
                rel = Path(member.name).relative_to(directory.name)
                names.add(rel)
                require(archive.extractfile(member).read() == (directory/rel).read_bytes(),
                        f"changed registry input {rel}")
        require({p.relative_to(directory) for p in directory.rglob("*") if p.is_file()} - names
                <= {Path(".cargo-ok"), Path("Cargo.lock")}, "unexpected registry source")
    return matches[0]["checksum"]


def cargo_records(text, workspace, lane):
    rows = [json.loads(line) for line in text.splitlines()]
    artifacts = [row for row in rows if row["reason"] == "compiler-artifact"]
    require(rows[-1].get("success") is True, "incomplete Cargo build")
    lock = tomllib.loads((workspace/"Cargo.lock").read_text(encoding="utf-8"))
    stock = {"coap": ("coap", "0.29.0"), "coap_lite": ("coap-lite", "0.13.3")}
    sources = {"coaptic": workspace.parent/"coaptic-benchmark-source",
               **{k: workspace/"peers"/k for k in ("coaptic-udp", "coap-rs-peer")}}
    result = {}
    for name in (*sources, *stock):
        matches = [a for a in artifacts if a["target"]["name"] == name]
        require(len(matches) == 1, f"expected one Cargo artifact for {name}")
        row, = matches
        result[name] = dict(package=row["package_id"], features=row["features"], fresh=row["fresh"])
        if name in stock:
            result[name]["archive_sha256"] = registry(row, lock, *stock[name])
        else:
            require(Path(row["manifest_path"]).samefile(sources[name]/"Cargo.toml") and
                    row["fresh"] is False, f"unverified source rebuild for {name}")
        outputs = [Path(f) for f in row["filenames"] if f.endswith((".rlib", ".exe"))]
        require(len(outputs) == 1 and outputs[0].resolve().is_relative_to(lane/src.TARGET/"release"),
                "unexpected Cargo output")
        result[name]["sha256"] = digest(outputs[0])
        if name in ("coaptic-udp", "coap-rs-peer"):
            require(Path(row["executable"]).samefile(lane/src.TARGET/"release"/(name+".exe")),
                    "unexpected executable")
    return result


def rust(stage, lane):
    workspace = stage/"suite/cross-library"
    env = dict(os.environ, CARGO_INCREMENTAL="0", CARGO_BUILD_JOBS="2")
    require(not any(env.get(k) for k in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "RUSTC_WRAPPER")),
            "unexpected compiler override")
    cmd = ["cargo", "build", "--locked", "--offline", "--release", "--target", src.TARGET,
           "--message-format=json-render-diagnostics", "-p", "coaptic-udp", "-p", "coap-rs-peer"]
    rustc = run(workspace, "rustc", "-vV")
    require("host: "+src.TARGET in rustc, "Windows MSVC host required")
    output = run(workspace, *cmd, env=env, timeout=600)
    (stage/"cargo.jsonl").write_text(output+"\n", encoding="utf-8")
    records = cargo_records(output, workspace, lane)
    for name in ("coaptic-udp", "coap-rs-peer"):
        image = name+".exe"
        shutil.copyfile(lane/src.TARGET/"release"/image, stage/"bin"/image)
        require(records[name]["sha256"] == digest(stage/"bin"/image), "binary copy mismatch")
    return dict(command=cmd, rustc=rustc, cargo=run(workspace, "cargo", "-V"),
                log=digest(stage/"cargo.jsonl"), records=records)


def verify_go(details, sums):
    dep = ["dep", src.GO, "v3.6.0", "h1:GczDqDxS2ZKBfaXD4LkCOuJ8WH+1HLJd3igqgtPNeQI="]
    lines = [s.split() for s in details.splitlines()]
    require([s for s in lines if s[:2] == dep[:2]] == [dep] and not any("=>" in s for s in lines)
            and " ".join(dep[1:]) in sums.splitlines(), "wrong or substituted Go module")


def golang(stage, lane, go):
    workspace = stage/"suite/tools/benchmark/peers/go"
    env = dict(os.environ, GOROOT=str(go.parent.parent), GOCACHE=str(lane/"go-build"),
               GOMODCACHE=str(lane/"go-mod"), GOENV="off", GOWORK="off", GOPROXY="off",
               GOFLAGS="", GOTOOLCHAIN="local", GOMAXPROCS="2", CGO_ENABLED="0")
    verified = run(workspace, go, "mod", "verify", env=env)
    require(verified == "all modules verified", "Go module cache mismatch")
    image = stage/"bin/common-coap.exe"
    cmd = ["build", "-mod=readonly", "-trimpath", "-o", str(image), "./cmd/common-coap"]
    run(workspace, go, *cmd, env=env)
    details = run(workspace, go, "version", "-m", image, env=env)
    verify_go(details, (workspace/"go.sum").read_text(encoding="utf-8"))
    return dict(command=cmd, version=run(workspace, go, "version", env=env), modules=details,
                verified=verified, sha256=digest(image))


def leased(stage, go):
    lane = Path(os.environ["CARGO_TARGET_DIR"]).resolve()
    p = plan(stage)
    (stage/"bin").mkdir()
    for key, build in (("rust", lambda: rust(stage, lane)), ("go", lambda: golang(stage, lane, go))):
        record = build()
        check_sources(stage, p["suite"])
        record["builder"] = provenance.code_hash(Path(__file__))
        save(stage/(key+".json"), record)
        print(key, "verified", flush=True)


def package_hash(root):
    hashes = {p.relative_to(root).as_posix(): sha256(p.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
              for p in sorted(root.rglob("*.py"))}
    return sha256(json.dumps(hashes, sort_keys=True).encode()).hexdigest()


def python_peer(stage):
    checkout = stage/"aiocoap"
    require(package_hash(checkout/"aiocoap") == src.AIOSHA, "unexpected aiocoap checkout files")
    wheel = stage/"wheel"
    wheel.mkdir()
    pip = [sys.executable, "-I", "-B", "-m", "pip", "--disable-pip-version-check", "--no-cache-dir"]
    env = dict(os.environ, SOURCE_DATE_EPOCH="1735689600")
    constraint = wheel/"build.txt"
    constraint.write_text("setuptools==84.2.1\n", encoding="ascii")
    build = ["wheel", "--no-deps", "--build-constraint", str(constraint),
             "--wheel-dir", str(wheel), str(checkout)]
    output = run(stage, *pip, *build, env=env)
    (image,) = wheel.glob("aiocoap-0.4.16-*.whl")
    require(digest(image) == provenance.WHEEL, "wheel bytes changed")
    site = stage/"site"
    site.mkdir()
    run(stage, *pip, "install", "--no-compile", "--no-deps", "--no-index", "--target", site, image)
    require(package_hash(site/"aiocoap") == src.AIOSHA, "installed aiocoap differs from stock")
    return dict(version="0.4.16", sha256=digest(image), package=src.AIOSHA, build=output,
                python=sys.version, pip=run(stage, *pip, "--version"))


def c_peer(stage, cmake):
    build = stage/"cbuild"
    build.mkdir()
    project = stage/"suite/tools/benchmark/peers/libcoap"
    configure = ["-S", str(project), "-B", str(build), "-G", "Visual Studio 17 2022", "-A", "x64",
                 "-DBENCH_COMMON_PEER=ON", "-DLIBCOAP_SOURCE="+str(stage/"libcoap")]
    output = run(stage, cmake, *configure)
    command = ["--build", str(build), "--config", "Release", "--target", "common-libcoap", "--parallel", "2"]
    log = run(stage, cmake, *command)
    (stage/"cmake.log").write_text(output+"\n"+log+"\n", encoding="utf-8")
    cache = (build/"CMakeCache.txt").read_text(encoding="utf-8").splitlines()
    require(all(any(line.startswith(opt+":") and line.endswith("=OFF") for line in cache)
                for opt in ("ENABLE_DTLS", "ENABLE_OSCORE", "BUILD_SHARED_LIBS")), "different C features")
    image = stage/"bin/common-libcoap.exe"
    require(not image.exists(), "C image already present")
    shutil.copyfile(build/"Release"/image.name, image)
    require(run(stage, image, "version") == "libcoap 4.3.5", "unexpected libcoap version")
    return dict(sha256=digest(image), log=digest(stage/"cmake.log"),
                library=digest(build/"libcoap/Release/coap-3.lib"), configure=configure,
                command=command, cmake=run(stage, cmake, "--version"))


def other(stage, cmake):
    p = plan(stage)
    for key, build in (("aiocoap", lambda: python_peer(stage)), ("libcoap", lambda: c_peer(stage, cmake))):
        record = build()
        check_sources(stage, p["suite"])
        record["builder"] = provenance.code_hash(Path(__file__))
        save(stage/(key+".json"), record)
        print(key, "verified", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("leased", "other"))
    parser.add_argument("stage", type=Path)
    parser.add_argument("tool", type=Path, help="go.exe for leased builds, cmake.exe otherwise")
    args = parser.parse_args()
    (leased if args.mode == "leased" else other)(args.stage.resolve(), args.tool.resolve())
