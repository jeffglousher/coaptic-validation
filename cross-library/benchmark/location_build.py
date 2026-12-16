"""Build five POST adapters for the verified RFC 7252 Location correction."""
import argparse
import json
import os
from pathlib import Path
import shutil
import tomllib

import fresh_build
import fresh_campaign
import fresh_provenance as pins
import fresh_sources as src
from fresh_sources import digest, read, run, save
from replay import require

RUST = {"coaptic": "coaptic-location", "coap-rs": "rs-location"}
NAMES = dict(RUST, **{"go-coap": "go-location", "libcoap": "location-libcoap"})
FEATURES = {k: pins.FEATURES[k] for k in ("coap", "coap_lite", "coaptic")} | {v: [] for v in RUST.values()}
CMD = pins.RUST_CMD + ["--example", "coaptic-location", "--example", "rs-location"]


def check(folder, rev):
    src.clean(folder/"suite", rev)
    src.clean(folder/"suite/coaptic-benchmark-source", src.CANDIDATE)
    src.clean(folder/"stock", src.LIBCOAP)


def prepare(stage, folder):
    rev = run(src.SUITE, "git", "rev-parse", "HEAD")
    src.clean(src.SUITE, rev)
    fresh_campaign.verify(stage, pins.RECEIPT)
    folder.mkdir()
    src.clone(src.SUITE, folder/"suite", rev, src.SUITE_PATHS)
    src.clone(stage/"suite/coaptic-benchmark-source", folder/"suite/coaptic-benchmark-source",
              src.CANDIDATE, src.CORE_PATHS)
    src.clone(stage/"libcoap", folder/"stock", src.LIBCOAP)
    check(folder, rev)
    save(folder/"source.json", dict(suite=rev, core=src.CANDIDATE, libcoap=src.LIBCOAP, aiocoap=src.AIOCOAP,
                                    common=pins.RECEIPT, builder=pins.code_hash(Path(__file__))))


def compiled(folder, lane):
    workspace = folder/"suite/cross-library"
    env = dict(os.environ, CARGO_BUILD_JOBS="2", CARGO_INCREMENTAL="0")
    require(not any(env.get(k) for k in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "RUSTC_WRAPPER")),
            "unexpected compiler override")
    output = run(workspace, *CMD, env=env, timeout=480)
    (folder/"cargo.jsonl").write_text(output+"\n", encoding="utf8")
    lock = tomllib.loads((workspace/"Cargo.lock").read_text(encoding="utf8"))
    logs = [json.loads(line) for line in output.splitlines()]
    require(logs[-1] == dict(reason="build-finished", success=True), "unfinished native build")
    records = {}
    for name, features in FEATURES.items():
        row, = [r for r in logs if r["reason"] == "compiler-artifact" and r["target"]["name"] == name]
        require(row["features"] == features and row["profile"] == pins.PROFILE, "unexpected Rust features")
        if name in ("coap", "coap_lite"):
            crate = ("coap", "0.29.0") if name == "coap" else ("coap-lite", "0.13.3")
            fresh_build.registry(row, lock, *crate)
        elif name == "coaptic":
            require(not row["fresh"] and Path(row["manifest_path"]).samefile(
                    folder/"suite/coaptic-benchmark-source/Cargo.toml"), "stale candidate")
        else:
            package = "coaptic-udp" if name == "coaptic-location" else "coap-rs-peer"
            require(not row["fresh"] and Path(row["target"]["src_path"]).samefile(
                    workspace/"peers"/package/"examples"/(name+".rs")), "stale example")
            image = lane/src.TARGET/"release/examples"/(name+".exe")
            require(Path(row["executable"]).samefile(image), "wrong profile output")
            shutil.copyfile(image, folder/"bin"/image.name)
            require(digest(image) == digest(folder/"bin"/image.name), "changed image")
        records[name] = dict(package=row["package_id"], features=row["features"], fresh=row["fresh"])
    return dict(command=CMD, records=records, log=digest(folder/"cargo.jsonl"), rustc=run(workspace, "rustc", "-vV"))


def go_build(folder, lane, go, revision):
    root = folder/"suite/tools/benchmark/peers/go"
    env = dict(os.environ, GOROOT=str(go.parent.parent), GOCACHE=str(lane/"go-build"),
               GOMODCACHE=str(lane/"go-mod"), GOENV="off", GOWORK="off", GOPROXY="off",
               GOFLAGS="", GOTOOLCHAIN="local", GOMAXPROCS="2", CGO_ENABLED="0")
    require(run(root, go, "mod", "verify", env=env) == "all modules verified", "module verification")
    image = folder/"bin/go-location.exe"
    cmd = ["build", "-mod=readonly", "-trimpath", "-o", str(image), "./cmd/location"]
    run(root, go, *cmd, env=env)
    details = run(root, go, "version", "-m", image, env=env)
    fresh_build.verify_go(details, (root/"go.sum").read_text(encoding="utf8"))
    settings = [r.strip().split() for r in details.splitlines()]
    require(["build", "vcs.revision="+revision] in settings and ["build", "vcs.modified=false"] in settings
            and ["path", "coaptic-benchmark-peer/cmd/location"] in settings
            and "go1.26.9" in settings[0], "unexpected Go inputs")
    return dict(command=cmd, modules=details, sha256=digest(image))


def build(stage, folder, go, cmake):
    source = read(folder/"source.json")
    check(folder, source["suite"])
    require(source["builder"] == pins.code_hash(Path(__file__)), "different adapter builder")
    lane = Path(os.environ["CARGO_TARGET_DIR"]).resolve()
    (folder/"bin").mkdir()
    rust = compiled(folder, lane)
    golang = go_build(folder, lane, go, source["suite"])
    project = folder/"suite/cross-library/peers/location"
    dest = folder/"build"
    configure = ["-S", str(project), "-B", str(dest), "-G", "Visual Studio 17 2022", "-A", "x64",
                 "-DLIBCOAP_SOURCE="+str(folder/"stock")]
    config = run(folder, cmake, *configure)
    cmd = ["--build", str(dest), "--config", "Release", "--parallel", "2", "--target", "location-libcoap"]
    output = run(folder, cmake, *cmd)
    (folder/"cmake.log").write_text(config+"\n"+output+"\n", encoding="utf8")
    shutil.copyfile(dest/"Release/location-libcoap.exe", folder/"bin/location-libcoap.exe")
    check(folder, source["suite"])
    c = dict(configure=configure, build=cmd, log=digest(folder/"cmake.log"),
             library=digest(dest/"native/libcoap/Release/coap-3.lib"))
    meta = dict(source=source, rust=rust, go=golang, c=c, images=images(folder))
    require(rust["rustc"] == read(stage/"rust.json")["rustc"], "Rust toolchain changed")
    save(folder/"build.json", meta)
    print("Retain separately", digest(folder/"build.json"))


def images(folder):
    result = {k: digest(folder/"bin"/(v+".exe")) for k, v in NAMES.items()}
    result["aiocoap"] = digest(folder/"suite/cross-library/peers/location/client.py")
    require(len(set(result.values())) == 5, "shared adapter")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", type=Path)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--leased", nargs=2, type=Path, metavar=("GO", "CMAKE"))
    args = parser.parse_args()
    inputs = (args.stage.resolve(), args.folder.resolve())
    if args.leased:
        build(*inputs, *[p.resolve() for p in args.leased])
    else:
        prepare(*inputs)
