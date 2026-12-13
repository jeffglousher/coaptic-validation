"""Build the three native unicast query adapters. No network or firmware."""

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

import benchmark as b
import bootstrap_limit as c
from replay import require

GO_MODULE = b.SUITE.parent/"tools/benchmark/peers/go"
C_DIR = b.PEERS/"discovery-c"
RUST = b.PEERS/"coap-rs-peer/examples/rs-discovery.rs"
GO = b.PEERS/"discovery-go/main.go"
SOURCES = (Path(__file__), RUST, RUST.parents[1]/"Cargo.toml", b.SUITE/"Cargo.lock",
           b.SUITE/"Cargo.toml", GO, GO_MODULE/"go.mod", GO_MODULE/"go.sum",
           C_DIR/"CMakeLists.txt", C_DIR/"discovery-libcoap.c")
IMAGES = {"libcoap":"msvc/Release/discovery-libcoap.exe",
          "go-coap":"discovery-coap.exe", "coap-rs":"rs-discovery.exe"}
CARGO = ["cargo","build","--locked","--offline","--message-format=json-render-diagnostics",
         "-p","coap-rs-peer","--example","rs-discovery"]
GO_FLAGS = ["build","-mod=readonly","-trimpath","-buildvcs=false"]
GO_COAP = "github.com/plgd-dev/go-coap/v3"
GO_SUM = "h1:GczDqDxS2ZKBfaXD4LkCOuJ8WH+1HLJd3igqgtPNeQI="


def sources():
    return {path.relative_to(b.SUITE.parent).as_posix():c.digest(path,True) for path in SOURCES}


def rust_unit(stage):
    units = []
    for line in (stage/"cargo.log").read_text(encoding="utf8").splitlines():
        if line.startswith("{"):
            event = json.loads(line)
            if event.get("reason") == "compiler-artifact" and event["target"]["name"] == "rs-discovery":
                units.append(event)
    require(len(units)==1, "missing query example")
    unit = units[0]
    require(unit["fresh"] is False and unit["features"]==[] and unit["profile"]["opt_level"]=="0"
            and Path(unit["target"]["src_path"]).samefile(RUST), "stale Rust fixture")
    return Path(unit["executable"])


def images(stage):
    return {k:b.digest(stage/v) for k,v in IMAGES.items()}


def prepare(stage, archive, cmake, go):
    require(sys.platform=="win32" and not stage.is_relative_to(b.SUITE.parent), "private Windows stage")
    require(b.git(b.SUITE,"status","--porcelain")=="", "dirty validation checkout")
    revision = b.git(b.SUITE,"rev-parse","HEAD")
    before = sources()
    stock = c.verify(archive)
    require(c.run(archive,cmake,"--version").splitlines()[0]=="cmake version "+c.CMAKE,"CMake version")
    require(b.capture([go,"version"], GO_MODULE)=="go version go1.26.9 windows/amd64","Go version")
    compiler = b.capture(["rustc","--version"])
    require(compiler.startswith("rustc 1.99.1 "),"Rust version")
    stage.mkdir()
    build = stage/"msvc"
    with (stage/"cmake.log").open("x",encoding="utf8") as log:
        c.run(stage, cmake,"-S",C_DIR,"-B",build,"-G",c.GENERATOR,"-A","x64",
              "-DLIBCOAP_STAGE="+archive.as_posix(),log=log)
        c.run(stage, cmake,"--build",build,"--config","Release","--target","discovery-libcoap",
              "--parallel","2",log=log)
    text = (stage/"cmake.log").read_text(encoding="utf8")
    require(c.COMPILER in text and "discovery-libcoap.c" in text, "wrong C adapter")
    gopath = stage/IMAGES["go-coap"]
    with (stage/"go.log").open("xb") as stream:
        subprocess.run([go,*GO_FLAGS,"-o",gopath,GO],cwd=GO_MODULE,check=True,
                       stdout=stream,stderr=subprocess.STDOUT,timeout=180)
        subprocess.run([go,"version","-m",gopath],cwd=GO_MODULE,check=True,stdout=stream,timeout=15)
    lines = (stage/"go.log").read_text(encoding="utf8").splitlines()
    require(any(line.split()==["dep",GO_COAP,"v3.6.0",GO_SUM] for line in lines)
            and b.capture([gopath,"version"])=="3.6.0","wrong Go dependency")
    wrapper = shutil.which("agent-resources")
    cmd = ([wrapper,"run","--id","coaptic-core-reusable","--directory",str(b.SUITE),"--"]
           if wrapper else [])+CARGO
    with (stage/"cargo.log").open("xb") as stream:
        subprocess.run(cmd,cwd=b.SUITE,stdout=stream,check=True,timeout=240)
    with (stage/IMAGES["coap-rs"]).open("xb") as stream:
        stream.write(rust_unit(stage).read_bytes())
    require(stock==c.verify(archive) and sources()==before and b.git(b.SUITE,"status","--porcelain")==""
            and revision==b.git(b.SUITE,"rev-parse","HEAD"), "inputs changed")
    manifest = dict(suite=revision, target="x86_64-pc-windows-msvc", sources=before, images=images(stage),
                    stock=stock, cmake=c.CMAKE, compiler=c.COMPILER, c_profile="Release x64",
                    go="go1.26.9 windows/amd64", module=GO_COAP, version="v3.6.0", checksum=GO_SUM,
                    go_flags=GO_FLAGS, cgo=os.environ["CGO_ENABLED"], go_compiler=b.digest(go),
                    cargo=CARGO, rustc=compiler, rust_profile="dev, opt 0, no coap default features",
                    logs={name:b.digest(stage/name) for name in ("cargo.log","cmake.log","go.log")})
    with (stage/"prepared.json").open("x",encoding="utf8",newline="\n") as stream:
        json.dump(manifest,stream,indent=2,sort_keys=True)
        stream.write("\n")
    print(b.digest(stage/"prepared.json"), manifest["images"])


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("stage","archive","cmake","go"):
        parser.add_argument(name,type=Path)
    args=parser.parse_args()
    os.environ.update(GOWORK="off", GOFLAGS="", GOTOOLCHAIN="local", GOPROXY="off",
                      GOSUMDB="off", CGO_ENABLED="1", GOMAXPROCS="2",
                      CARGO_BUILD_JOBS="2", CARGO_INCREMENTAL="0")
    prepare(*(p.resolve(strict=False) for p in (args.stage,args.archive,args.cmake,args.go)))
