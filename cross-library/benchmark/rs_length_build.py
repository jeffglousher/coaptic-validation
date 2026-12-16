"""Build the extended coap-rs client from an isolated, locked suite checkout."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tomllib

import roles_build as build
from fresh_sources import clean, clone, digest, read, run, save
from replay import require

src = build.src
pins = build.pins
NAME = "rs-lengths"
PACKAGE = "coap-rs-peer"
MANIFEST = "peers/"+PACKAGE+"/Cargo.toml"
EXAMPLE = "peers/"+PACKAGE+"/examples/"+NAME+".rs"
# Selecting only the Rust peer drops Windows features unified in the original
# build. Include its original workspace partner and require the same rlibs.
COMMAND = [*pins.RUST_CMD,"--example","coaptic-extended","--example",NAME]
DEPS = {"coap":("coap","0.29.0"), "coap_lite":("coap-lite","0.13.3")}
LIMIT = 30*1024**2


def sources(stage, suite, revision):
    clean(suite,revision)
    clean(suite/"coaptic-benchmark-source",src.CANDIDATE)
    prior = stage/"suite/cross-library"
    root = suite/"cross-library"
    files = ["Cargo.lock","Cargo.toml",MANIFEST]
    require(all(digest(root/f)==digest(prior/f) for f in files),"changed workspace or dependencies")
    return {f:pins.code_hash(root/f) for f in [*files,EXAMPLE]}


def inspect(rows, root, previous, lane=None):
    require(rows[-1]==dict(reason="build-finished",success=True),"no completed build")
    lock = tomllib.loads((root/"Cargo.lock").read_text(encoding="utf8"))
    records = {}
    for name,(crate,version) in DEPS.items():
        [r] = [r for r in rows if r.get("reason")=="compiler-artifact" and r["target"]["name"]==name]
        old = previous[name]
        require(r["features"]==pins.FEATURES[name]==old["features"] and r["profile"]==pins.PROFILE
                and r["package_id"]==old["package"] and r["target"]["kind"]==["lib"],"wrong dependency")
        [lib] = [Path(f) for f in r["filenames"] if f.endswith(".rlib")]
        if lane:
            build.native.registry(r,lock,crate,version)
            require(lib.resolve().is_relative_to(lane) and digest(lib)==old["sha256"],"unmatched stock library")
        records[name] = dict(old, fresh=r["fresh"])
    [row] = [r for r in rows if r.get("reason")=="compiler-artifact" and r["target"]["name"]==NAME]
    require(row["target"]["kind"]==["example"] and row["profile"]==pins.PROFILE
            and row["features"]==[] and row["fresh"] is False
            and Path(row["target"]["src_path"]).samefile(root/EXAMPLE)
            and Path(row["manifest_path"]).samefile(root/MANIFEST),"wrong or reused example")
    exe = Path(row["executable"])
    if lane:
        require(exe.samefile(lane/"examples"/(NAME+".exe")),"unexpected executable")
    return records,exe


def validate(stage, out, rev, lane=None):
    root = out/"suite/cross-library"
    files = sources(stage,out/"suite",rev)
    previous = read(stage/"rust.json")
    log = out/"cargo.jsonl"
    rows = [json.loads(line) for line in log.read_bytes().splitlines()]
    records,exe = inspect(rows,root,previous["records"],lane)
    dest = out/(NAME+".exe")
    if lane:
        require(not dest.exists(),"existing private binary")
        shutil.copyfile(exe,dest)
        require(digest(dest)==digest(exe),"bad copy")
    return dict(schema="token-client-build/1",revision=rev,files=files,driver=pins.code_hash(Path(__file__)),
                command=COMMAND,records=records,rustc=previous["rustc"],cargo=previous["cargo"],
                log=digest(log),diagnostics=digest(out/"cargo.stderr"),image=digest(dest))


def verify(stage, out, receipt):
    require(digest(out/"build.json")==receipt,"untrusted extended client")
    data = read(out/"build.json")
    require(data==validate(stage,out,data["revision"]),"client build evidence")
    return data


def leased(stage, out):
    lane = Path(os.environ["CARGO_TARGET_DIR"]).resolve(strict=True)
    rev = run(src.SUITE,"git","rev-parse","HEAD")
    clean(src.SUITE,rev)
    build.source(stage)
    require(not out.exists() and not any(out.is_relative_to(p) for p in (stage,lane,src.SUITE)),
            "new private sibling required")
    out.mkdir()
    suite = out/"suite"
    clone(src.SUITE,suite,rev,src.SUITE_PATHS[:5])
    clone(stage/"suite/coaptic-benchmark-source",suite/"coaptic-benchmark-source",src.CANDIDATE,src.CORE_PATHS)
    sources(stage,suite,rev)
    root = suite/"cross-library"
    previous = read(stage/"rust.json")
    env = dict(os.environ,CARGO_BUILD_JOBS="2",CARGO_INCREMENTAL="0")
    require(not any(env.get(k) for k in ("RUSTFLAGS","CARGO_ENCODED_RUSTFLAGS","RUSTC_WRAPPER","RUSTC_WORKSPACE_WRAPPER"))
            and run(root,"rustc","-vV")==previous["rustc"] and run(root,"cargo","-V")==previous["cargo"],
            "different Rust settings")
    with (out/"cargo.jsonl").open("xb") as stream,(out/"cargo.stderr").open("xb") as err:
        subprocess.run(COMMAND,cwd=root,check=True,env=env,stdout=stream,stderr=err,timeout=300)
    record = validate(stage,out,rev,lane/src.TARGET/"release")
    save(out/"build.json",record)
    receipt = digest(out/"build.json")
    verify(stage,out,receipt)
    require(sum(p.stat().st_size for p in out.rglob("*") if p.is_file())<=LIMIT,"build budget")
    print(receipt,record["image"])


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage",type=Path)
    parser.add_argument("out",type=Path)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--leased",action="store_true")
    group.add_argument("--verify")
    args = parser.parse_args()
    if args.leased:
        leased(args.stage.resolve(),args.out.resolve())
    else:
        build.source(args.stage.resolve())
        print(verify(args.stage.resolve(),args.out.resolve(),args.verify)["image"])
