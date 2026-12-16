"""Check the common build transcripts without reading a mutable shared Cargo target."""
from hashlib import sha256
from pathlib import Path
import re
import tomllib
from zipfile import ZipFile

import fresh_sources as src
from replay import require

RECEIPT = "9a3c8e74f2a2a64535bf4f64bcd79bd59c0010b6e68ab273347d8889a2781371"
SOURCE = "afbfb11f37e96f25e1073922bf5852e54d80cebd"
LAUNCH = "452fc42aa9eee2818eb0e23d19f9c51556e81027"
ORIGINAL = "d239ba32619a705224e75558fc40906a2c09b70951bc1bb64af12e9a6c15adc3"
BUILDER = "694b3efd8708e0817a5e070cc244f54ede8f434125bc2e3ad65403ac00ab16ef"
WHEEL = "de823d8e96ff4fa98a98859dac9c5654e6fd79cc152ae811a0411317f5bf81be"
FEATURES = {"coap": [], "coap_lite": ["default", "lru_time_cache", "std"],
            "coaptic": ["oscore", "std"], "coaptic-udp": [], "coap-rs-peer": []}
PROFILE = dict(opt_level="3", debuginfo=0, debug_assertions=False, overflow_checks=False, test=False)
RUST_CMD = ["cargo", "build", "--locked", "--offline", "--release", "--target", src.TARGET,
            "--message-format=json-render-diagnostics", "-p", "coaptic-udp", "-p", "coap-rs-peer"]


def code_hash(path):
    return sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def go_settings(stage, go, revision):
    lines = [s.split() for s in go["modules"].splitlines() if s.strip()]
    settings = [s[1].split("=", 1) for s in lines if s[0] == "build" and len(s) == 2 and "=" in s[1]]
    values = dict(settings)
    expected = {"vcs": "git", "vcs.revision": revision, "vcs.modified": "false", "-trimpath": "true",
                "GOARCH": "amd64", "GOOS": "windows", "CGO_ENABLED": "0"}
    require(len(settings) == len(values) and values.items() >= expected.items() and
            ["path", "coaptic-benchmark-peer/cmd/common-coap"] in lines and
            go["verified"] == "all modules verified" and go["version"] == "go version go1.26.9 windows/amd64"
            and lines[0][-1] == "go1.26.9" and go["command"] ==
            ["build", "-mod=readonly", "-trimpath", "-o", str(stage/"bin/common-coap.exe"), "./cmd/common-coap"],
            "wrong Go toolchain, source or configuration")


def rust_settings(stage, rust, lines):
    require(rust["command"] == RUST_CMD and rust["cargo"].startswith("cargo 1.99.1 ") and
            ("host: "+src.TARGET) in rust["rustc"].splitlines() and "release: 1.99.1" in rust["rustc"].splitlines()
            and "commit-hash: 58cf8f9c35b355199727627d07ae34a4e2846d67" in rust["rustc"].splitlines()
            and rust["records"].keys() == FEATURES.keys() and lines[-1] == {"reason": "build-finished", "success": True},
            "wrong Rust inputs or incomplete Cargo log")
    workspace = stage/"suite/cross-library"
    lock = tomllib.loads((workspace/"Cargo.lock").read_text(encoding="utf8"))
    for name, features in FEATURES.items():
        rows = [row for row in lines if row["reason"] == "compiler-artifact" and row["target"]["name"] == name]
        require(len(rows) == 1, "missing or duplicate Cargo component")
        row, record = rows[0], rust["records"][name]
        require(row["profile"] == PROFILE and row["features"] == record["features"] == features
                and row["package_id"] == record["package"] and row["fresh"] is record["fresh"]
                and type(row["fresh"]) is bool and re.fullmatch("[0-9a-f]{64}", record["sha256"]),
                f"changed Cargo artifact for {name}")
        if name in {"coap", "coap_lite"}:
            crate, version = ("coap", "0.29.0") if name == "coap" else ("coap-lite", "0.13.3")
            package, = [p for p in lock["package"] if p["name"] == crate and p["version"] == version]
            require(record["archive_sha256"] == package["checksum"] and
                    record["package"] == package["source"]+"#"+crate+"@"+version, "different registry package")
        else:
            path = workspace.parent/"coaptic-benchmark-source" if name == "coaptic" else workspace/"peers"/name
            require(not row["fresh"] and Path(row["manifest_path"]).samefile(path/"Cargo.toml")
                    and Path(row["target"]["src_path"]).samefile(path/"src"/("lib.rs" if name == "coaptic" else "main.rs")),
                    "unverified local source")
            if name != "coaptic":
                require(Path(row["executable"]).parts[-3:] == (src.TARGET, "release", name+".exe")
                        and row["executable"] in row["filenames"], "wrong Cargo profile directory")


def other_settings(stage, c, aio, wheel):
    with ZipFile(wheel) as z:
        generator = z.read("aiocoap-0.4.16.dist-info/WHEEL").decode().splitlines()
    require(aio["version"] == "0.4.16" and aio["sha256"] == WHEEL and
            "Generator: setuptools (84.2.1)" in generator and aio["pip"].startswith("pip 26.0.1 ")
            and aio["python"].startswith("3.14.4 ") and "sha256="+WHEEL in aio["build"],
            "unexpected Python wheel, interpreter or builder")
    out = stage/"cbuild"
    log = (stage/"cmake.log").read_text(encoding="utf-8")
    require(c["command"] == ["--build", str(out), "--config", "Release", "--target", "common-libcoap", "--parallel", "2"]
            and c["configure"] == ["-S", str(stage/"suite/tools/benchmark/peers/libcoap"), "-B", str(out),
                                   "-G", "Visual Studio 17 2022", "-A", "x64", "-DBENCH_COMMON_PEER=ON",
                                   "-DLIBCOAP_SOURCE="+str(stage/"libcoap")]
            and c["cmake"].startswith("cmake version 4.4.3\n")
            and "C compiler identification is MSVC 19.44.35228.0" in log
            and all(str(out/path) in log for path in ("libcoap/Release/coap-3.lib", "Release/common-libcoap.exe")),
            "wrong native C build")
    cache = (out/"CMakeCache.txt").read_text(encoding="utf-8").splitlines()
    for option in ("ENABLE_DTLS", "ENABLE_OSCORE", "BUILD_SHARED_LIBS"):
        require([s.split("=", 1)[1] for s in cache if s.startswith(option+":")] == ["OFF"],
                "wrong libcoap features")
