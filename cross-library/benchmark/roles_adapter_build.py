"""Compile both suite adapters with the original verified product rlib held constant."""
import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess

from fresh_sources import clean, digest, read, save
from replay import require
import roles_token_evidence as evidence
import rs_length_audit as audit
import roles_build

src = audit.build.src
code_hash = audit.build.pins.code_hash
FIXTURE = evidence.pairs.prior.CLIENT_SOURCE
FLAGS = ["--edition=2021","--target",src.TARGET,"-Copt-level=3","-Cdebuginfo=0","--crate-name","coaptic_extended"]
LIB = "db6231299f89fccf25106e1247bd7daafd9b5eed4f2f3ff9c1a0d0ee8f9b6de0"
MACRO = "03fac398d402e21e44e158c4d9b286e850d7c6c52c1113c18e8b27f42b681cbf"
ARMS = ("original","revised")
BUDGET = 16*1024**2
OLD = '            let reply = result.expect("GET result");'
NEW = """            let reply = match result {
                Ok(reply) => reply,
                Err(error) => {
                    println!("ERROR {error:?}");
                    return ExitCode::from(4);
                }
            };"""


def check_delta(before,after):
    require(before.count(OLD)==1 and after==before.replace(OLD,NEW),"unrelated adapter change")


def inputs(stage,roles,revision=None):
    plan,_ = roles_build.verify(stage,roles,evidence.BUILD)
    compiler = read(stage/"rust.json")
    dependency = audit.item(audit.rows(roles/"cargo.jsonl"),"coaptic")
    macro = audit.item(audit.rows(roles/"cargo.jsonl"),"coaptic_io")
    [plugin] = [Path(f) for f in macro["filenames"] if f.endswith(".dll")]
    require(macro["target"]["kind"]==["proc-macro"] and
            Path(macro["manifest_path"]).samefile(stage/"suite/coaptic-benchmark-source/crates/coaptic-io/Cargo.toml"),
            "unmatched host macro")
    [path] = [Path(f) for f in dependency["filenames"] if f.endswith(".rlib")]
    require(compiler["records"]["coaptic"]["sha256"]==read(roles/"rust.json")["records"]["coaptic"]["sha256"]==LIB
            and dependency["features"]==audit.build.pins.FEATURES["coaptic"]
            and dependency["profile"]==audit.build.pins.PROFILE,"wrong measured library")
    sources = [stage/"suite"/FIXTURE,src.SUITE/FIXTURE]
    require(code_hash(sources[0])==evidence.pairs.prior.ORIGINAL_CLIENT,"wrong original client")
    check_delta(*(p.read_text(encoding="utf8") for p in sources))
    rev = revision or src.run(src.SUITE,"git","rev-parse","HEAD")
    require(re.fullmatch("[a-f0-9]{40}",rev),"invalid adapter revision")
    return dict(original=plan["inputs"]["source"],revised=rev,sources=dict(zip(ARMS,map(code_hash,sources),strict=True)),
                compiler=compiler["rustc"],library=LIB,rlib=path.name,core=src.CANDIDATE,flags=FLAGS,
                role_build=evidence.BUILD,driver=code_hash(Path(__file__)),
                macro=plugin.name,macro_digest=MACRO,
                manifest=digest(stage/"suite/coaptic-benchmark-source/Cargo.toml"))


def confirm(out,meta):
    require(read(out/"plan.json")==meta,"changed adapter inputs")
    images = {}
    for arm in ARMS:
        root = out/arm
        require(code_hash(root/FIXTURE)==meta["sources"][arm] and
                digest(root/"coaptic-benchmark-source/Cargo.toml")==meta["manifest"],"staged source differs")
        exe = root/"client.exe"
        images[arm]=digest(exe)
    require(len(set(images.values()))==2,"aliased adapter builds")
    return dict(plan=digest(out/"plan.json"),images=images)


def verify(out,meta,pin):
    require(digest(out/"build.json")==pin and read(out/"build.json")==confirm(out,meta),"changed adapter binaries")
    return read(out/"build.json")["images"]


def leased(stage,roles,out):
    lane = Path(os.environ["CARGO_TARGET_DIR"]).resolve(strict=True)
    deps = lane/src.TARGET/"release/deps"
    meta = inputs(stage,roles)
    lib = deps/meta["rlib"]
    host = lane/"release/deps"
    macro = host/meta["macro"]
    clean(src.SUITE,meta["revised"])
    require(digest(macro)==MACRO and digest(lib)==LIB and src.run(src.SUITE,"rustc","-vV")==meta["compiler"],"original library or compiler missing")
    require(not out.exists() and not out.is_relative_to(lane) and not out.is_relative_to(src.SUITE),"new private output")
    out.mkdir()
    save(out/"plan.json",meta)
    for arm,source in zip(ARMS,(stage/"suite",src.SUITE),strict=True):
        root = out/arm
        (root/FIXTURE).parent.mkdir(parents=True)
        (root/"coaptic-benchmark-source").mkdir()
        shutil.copyfile(source/FIXTURE,root/FIXTURE)
        shutil.copyfile(stage/"suite/coaptic-benchmark-source/Cargo.toml",root/"coaptic-benchmark-source/Cargo.toml")
        require(code_hash(root/FIXTURE)==meta["sources"][arm],"different compiler input")
        cmd = ["rustc",*FLAGS,"--extern","coaptic="+str(lib),"-L","dependency="+str(deps),
               "-L","dependency="+str(host),FIXTURE,"-o","client.exe"]
        proc = subprocess.run(cmd,cwd=root,capture_output=True,timeout=90)
        require(proc.returncode==0 and not proc.stdout and not proc.stderr,
                "compile error "+proc.stderr.decode("utf8","replace")[:400])
        require(src.run(root,root/"client.exe","version")==meta_version(stage),"wrong candidate version")
    require(digest(macro)==MACRO and digest(lib)==LIB and inputs(stage,roles)==meta,"different library or source after compile")
    clean(src.SUITE,meta["revised"])
    save(out/"build.json",confirm(out,meta))
    pin = digest(out/"build.json")
    require(sum(p.stat().st_size for p in out.rglob("*") if p.is_file())<=BUDGET,"pair build budget")
    print(pin,verify(out,meta,pin))


def meta_version(stage):
    return read(stage/"start.json")["before"]["versions"]["coaptic"]


if __name__=="__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for key in ("stage","roles","out"):
        cli.add_argument(key,type=Path)
    group = cli.add_mutually_exclusive_group(required=True)
    group.add_argument("--leased",action="store_true")
    group.add_argument("--verify")
    group.add_argument("--preflight",action="store_true")
    args = cli.parse_args()
    stage,roles,out = map(Path.resolve,(args.stage,args.roles,args.out))
    if args.leased:
        leased(stage,roles,out)
    elif args.verify:
        print(verify(out,inputs(stage,roles,read(out/"plan.json")["revised"]),args.verify))
    else:
        print(inputs(stage,roles)["rlib"],meta_version(stage))
