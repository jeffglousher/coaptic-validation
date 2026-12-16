"""Build and retain the role fixtures together from the clean host checkout."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tomllib

import fresh_build as native
import fresh_campaign as common
import fresh_provenance as pins
import fresh_sources as src
from fresh_sources import digest, read, run, save
from replay import require

HERE = Path(__file__).parent
MODES = ("upload","limit","observe","soak","extended","discovery","watch")
RUST = {prefix+"-"+mode: package for mode in MODES
        for prefix,package in (("coaptic","coaptic-udp"),("rs","coap-rs-peer"))}
RUST.update({"tagged-upload":"coaptic-udp", "rs-tagged":"coap-rs-peer"})
GO = ("upload-coap","tagged-client","limit-client","observe-coap","observe-server","soak-client","extended-client")
C = ("upload-libcoap","tag-libcoap","limit-libcoap","soak-libcoap","extended-libcoap",
     "observe-libcoap","discovery-libcoap","non-observe")
PYTHON = ("upload_aiocoap.py","aiocoap_limit.py","observe_aiocoap.py","soak_aiocoap.py","tag_aiocoap.py",
          "aiocoap_peer.py","observe-non/aiocoap_non.py")
HEADERS = ("coap_config.h","include/coap3/coap_defines.h")
TOOLS = (Path(__file__), HERE/"roles-c/CMakeLists.txt")
BUDGET = 80*1024**2


def header_proof(stage):
    root = stage/"cbuild/libcoap"
    require(digest(root/"Release/coap-3.lib") == read(stage/"libcoap.json")["library"], "wrong stock archive")
    return {key:digest(root/key) for key in HEADERS}


def source(stage):
    verified = common.verify(stage,pins.RECEIPT)
    headers=header_proof(stage)
    # Original Windows configuration, independently recorded before reuse.
    require([headers[h] for h in HEADERS] == [
        "39623cf31b48d6050bd28d4e7ea1ac7c69c78d03ee21f59c31f616abdfba7939",
        "f68cdc1548cb0d0f6e61321394c4c66d877e1da3094bfaeffdf98f1061cc0f4b"],
        "unreviewed libcoap configuration")
    suite = stage/"suite"
    src.clean(suite,pins.SOURCE)
    src.clean(suite/"coaptic-benchmark-source",src.CANDIDATE)
    src.clean(stage/"libcoap",src.LIBCOAP)
    return dict(source=pins.SOURCE, core=src.CANDIDATE, proof=verified["proof"], receipt=pins.RECEIPT,
                headers=headers, tools={p.name:pins.code_hash(p) for p in TOOLS},
                python={k:digest(suite/"cross-library/peers"/k) for k in PYTHON})


def copy_exe(path, out):
    dest = out/"bin"/path.name
    require(not dest.exists(), "existing executable")
    shutil.copyfile(path,dest)
    require(digest(path)==digest(dest),"copy mismatch")
    return digest(dest)


def cargo_rows(text, workspace, root, previous, out):
    rows = [json.loads(line) for line in text.splitlines()]
    require(rows[-1] == dict(reason="build-finished",success=True), "incomplete Cargo build")
    lock = tomllib.loads((workspace/"Cargo.lock").read_text(encoding="utf-8"))
    expected = {name:pins.FEATURES[name] for name in ("coap","coap_lite","coaptic")}
    expected.update({k:[] for k in RUST})
    result = {}
    for name, features in expected.items():
        [row] = [r for r in rows if r["reason"]=="compiler-artifact" and r["target"]["name"]==name]
        require(row["features"]==features and row["profile"]==pins.PROFILE, "wrong Rust profile for "+name)
        if name in RUST:
            crate = workspace/"peers"/RUST[name]
            exe = root/"examples"/(name+".exe")
            require(row["target"]["kind"]==["example"] and not row["fresh"]
                    and Path(row["target"]["src_path"]).samefile(crate/"examples"/(name+".rs"))
                    and Path(row["manifest_path"]).samefile(crate/"Cargo.toml")
                    and Path(row["executable"]).samefile(exe), "unverified example "+name)
            value = copy_exe(exe,out)
        else:
            [lib] = [Path(f) for f in row["filenames"] if f.endswith(".rlib")]
            require(lib.resolve().is_relative_to(root), "unexpected crate output")
            value = digest(lib)
            if name == "coaptic":
                require(Path(row["manifest_path"]).samefile(workspace.parent/"coaptic-benchmark-source/Cargo.toml"),
                        "wrong candidate source")
            else:
                dep = ("coap","0.29.0") if name=="coap" else ("coap-lite","0.13.3")
                native.registry(row,lock,*dep)
            require(row["package_id"]==previous[name]["package"] and
                    (not row["fresh"] or value==previous[name]["sha256"]), "unmatched library "+name)
        result[name] = dict(sha256=value,package=row["package_id"],fresh=row["fresh"],features=features)
    return result


def cargo(stage, lane, out):
    root = stage/"suite/cross-library"
    old = read(stage/"rust.json")
    env = dict(os.environ,CARGO_BUILD_JOBS="2",CARGO_INCREMENTAL="0")
    require(not any(env.get(k) for k in ("RUSTFLAGS","CARGO_ENCODED_RUSTFLAGS","RUSTC_WRAPPER","RUSTC_WORKSPACE_WRAPPER"))
            and run(root,"rustc","-vV")==old["rustc"] and run(root,"cargo","-V")==old["cargo"],
            "different Rust tools or settings")
    cmd = [*pins.RUST_CMD, *(item for target in RUST for item in ("--example",target))]
    log = out/"cargo.jsonl"
    with log.open("xb") as stream,(out/"cargo.stderr").open("xb") as err:
        subprocess.run(cmd,cwd=root,check=True,env=env,stdout=stream,stderr=err,timeout=700)
    rows = cargo_rows(log.read_text(encoding="utf-8"),root,lane/src.TARGET/"release",old["records"],out)
    return dict(records=rows,command=cmd,log=digest(log),diagnostics=digest(out/"cargo.stderr"),
                rustc=old["rustc"],cargo=old["cargo"])

def go_roles(stage, lane, out, go):
    root = stage/"suite/tools/benchmark/peers/go"
    env = dict(os.environ, GOROOT=str(go.parent.parent), GOCACHE=str(lane/"go-build"),
               GOMODCACHE=str(lane/"go-mod"), GOENV="off", GOWORK="off", GOPROXY="off",
               GOFLAGS="", GOTOOLCHAIN="local", GOMAXPROCS="2", CGO_ENABLED="0")
    require(run(root,go,"version",env=env)==read(stage/"go.json")["version"]
            and run(root,go,"mod","verify",env=env)=="all modules verified", "different Go toolchain or checksums")
    sums = (root/"go.sum").read_text(encoding="utf8")
    result = {}
    for name in (*GO,"discovery-coap"):
        image = out/"bin"/(name+".exe")
        target = ("./cmd/"+name if name in GO else str(stage/"suite/cross-library/peers/discovery-go/main.go"))
        cmd = ["build","-mod=readonly","-trimpath","-o",str(image),target]
        run(root,go,*cmd,env=env)
        details = run(root,go,"version","-m",image,env=env)
        native.verify_go(details,sums)
        settings = [s.split() for s in details.splitlines()]
        if name in GO:
            require(["build","vcs.revision="+pins.SOURCE] in settings
                    and ["build","vcs.modified=false"] in settings
                    and ["path","coaptic-benchmark-peer/cmd/"+name] in settings, "unexpected Go revision or target")
        else:
            # A single source argument does not emit repository identity.
            # Keep its source digest separately from module metadata.
            require(["path","command-line-arguments"] in settings and
                    run(root,"git","hash-object",target)==run(root,"git","rev-parse",
                        pins.SOURCE+":cross-library/peers/discovery-go/main.go"), "wrong discovery source")
        result[name] = dict(command=cmd, sha256=digest(image), modules=details)
    return result


def c_roles(stage, out, cmake):
    prior = read(stage/"libcoap.json")
    require(run(out,cmake,"--version")==prior["cmake"],"different CMake")
    require(header_proof(stage)==read(out/"plan.json")["inputs"]["headers"],"changed C headers")
    dest = out/"cbuild"
    configure = ["-S",str(HERE/"roles-c"),"-B",str(dest),"-G","Visual Studio 17 2022",
                 "-A","x64","-DCLEAN_STAGE="+str(stage)]
    cmd = ["--build",str(dest),"--config","Release","--parallel","2"]
    with (out/"cmake.log").open("xb") as log:
        for args in (configure,cmd):
            subprocess.run([cmake,*args],stdout=log,stderr=subprocess.STDOUT,cwd=out,check=True,timeout=240)
    results = {name:copy_exe(dest/"Release"/(name+".exe"),out) for name in C}
    return dict(configure=configure,command=cmd,cmake=prior["cmake"],log=digest(out/"cmake.log"),
                archive=prior["library"],images=results)


def images(out):
    expected = {*RUST,*C,*GO,"discovery-coap"}
    require({p.name for p in (out/"bin").iterdir()}=={k+".exe" for k in expected}, "role roster")
    result = {k:digest(out/"bin"/(k+".exe")) for k in expected}
    require(len(set(result.values()))==len(expected),"shared role executable")
    return result


def validate(stage,out,record):
    plan = read(out/"plan.json")
    require(digest(out/"plan.json")==record["plan"] and plan["inputs"]==source(stage),
            "changed role sources or plan")
    for mode,name in (("rust","cargo.jsonl"),("c","cmake.log")):
        require(digest(out/name)==record[mode]["log"],"changed compiler log")
    require(digest(out/"cargo.stderr")==record["rust"]["diagnostics"], "changed compiler messages")
    for key in ("rust","go","c"):
        require(read(out/(key+".json")) == record[key], "altered builder sidecar")
    actual = images(out)
    require(record["images"]==actual and actual == {
        **{k:record["rust"]["records"][k]["sha256"] for k in RUST},
        **record["c"]["images"], **{k:r["sha256"] for k,r in record["go"].items()}},
        "mismatched executable set")
    require(record["c"]["archive"] == read(stage/"libcoap.json")["library"], "different native library")
    return plan


def verify(stage,out,receipt):
    require(digest(out/"build.json")==receipt,"untrusted role build")
    record = read(out/"build.json")
    return validate(stage,out,record), record["images"]


def leased(stage,out,go,cmake):
    lane = Path(os.environ["CARGO_TARGET_DIR"]).resolve(strict=True)
    rev = run(src.SUITE,"git","rev-parse","HEAD")
    src.clean(src.SUITE,rev)
    inputs = source(stage)
    require(not out.exists() and not any(out.is_relative_to(p) for p in (stage,lane,src.SUITE)), "new private sibling required")
    out.mkdir()
    (out/"bin").mkdir()
    save(out/"plan.json",dict(schema="native-role-build/1",builder=rev,inputs=inputs,limit=BUDGET,
                              schedule=dict(rust=list(RUST),go=[*GO,"discovery-coap"],c=list(C))))
    result = dict(plan=digest(out/"plan.json"))
    for key,task in [("rust",lambda:cargo(stage,lane,out)), ("go",lambda:go_roles(stage,lane,out,go)),
                     ("c",lambda:c_roles(stage,out,cmake))]:
        result[key] = task()
        save(out/(key+".json"),result[key])
        print("Built",key,flush=True)
    result["images"] = images(out)
    validate(stage,out,result)
    src.clean(src.SUITE,rev)
    total = sum(p.stat().st_size for p in out.rglob("*") if p.is_file())
    require(total+len(json.dumps(result))*2 <= BUDGET, "role build storage budget")
    save(out/"build.json",result)
    print(len(result["images"]),"native images. Retain separately",digest(out/"build.json"))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("stage",type=Path)
    cli.add_argument("folder",type=Path)
    mode = cli.add_mutually_exclusive_group(required=True)
    mode.add_argument("--leased",type=Path,nargs=2,metavar=("GO","CMAKE"))
    mode.add_argument("--verify")
    mode.add_argument("--preflight",action="store_true")
    opts=cli.parse_args()
    stage, out = opts.stage.resolve(), opts.folder.resolve()
    if opts.leased:
        leased(stage,out,*opts.leased)
    elif opts.verify:
        print("Verified",len(verify(stage,out,opts.verify)[1]),"role executables")
    else:
        print("Verified source",source(stage)["source"])
