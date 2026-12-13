"""Build a pinned local process peer from the prepared Plugtest source tree."""
import json
from pathlib import Path
from hashlib import sha256
import subprocess
import sys
import os

CORE="25207ace119e793bd552b4d88f49561c1dea8190"
BASE="893cde4e460d78a56877b32be5e095f3bea44602"
LOCK="fd1fd2e52adbb36a9423fa40a0dea4c4cecbd71c43bd1e415933a1988dcc854b"
ARGS=["cargo","+1.99.0","build","--offline","--locked","-p","peer-coaptic","--bin","peer-coaptic",
      "--message-format=json-render-diagnostics","--config","profile.dev.package.coaptic.codegen-units=17",
      "--config","profile.dev.package.peer-coaptic.codegen-units=17"]


def check(condition,message):
    if not condition:
        raise ValueError(message)


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def match(root,git,commit,paths):
    data=subprocess.check_output(["git","-C",str(git),"ls-tree","-r","-z",commit,"--",*paths])
    tracked={}
    for line in data.split(b"\0")[:-1]:
        key,file=line.split(b"\t",1)
        tracked[file.decode()]=key.split()[2].decode()
    found=set()
    for rel in paths:
        src=root/rel
        for path in (src.rglob("*") if src.is_dir() else [src]):
            if path.is_file():
                name=path.relative_to(root).as_posix()
                value=path.read_bytes()
                if b"\0" not in value:
                    value=value.replace(b"\r\n",b"\n")
                from hashlib import sha1
                blob=sha1(b"blob "+str(len(value)).encode()+b"\0"+value).hexdigest()
                check(tracked.get(name)==blob,"source mismatch "+name)
                found.add(name)
    check(found==set(tracked) and tracked,"missing tracked inputs")
    return sha256(json.dumps(tracked,sort_keys=True).encode()).hexdigest()


def run(repo,src,out,core=CORE):
    def inputs():
        check(digest(src/"Cargo.lock")==LOCK,"wrong prepared lock")
        return dict(interop=match(src,repo,BASE,["tools/interop/support.rs","tools/interop/dtls_listener.rs"]),
                    suite=match(src,repo,BASE,["Cargo.toml","crates/peer-coaptic","vendor/webrtc-dtls"]),
                    core=match(src/"coaptic",repo/"coaptic",core,["Cargo.toml","src","crates"]))
    check(not any(name.startswith("CARGO_PROFILE_") or name in ("RUSTFLAGS","CARGO_ENCODED_RUSTFLAGS")
                  for name in os.environ) and os.environ.get("CARGO_INCREMENTAL")=="0","inherited flags")
    proof=inputs()
    exe=out/"peer-coaptic.exe"
    log=out/"rust-build.jsonl"
    check(not exe.exists() and not log.exists(),"choose empty destinations")
    with log.open("xb") as stream:
        subprocess.run(ARGS,cwd=src,stdout=stream,check=True,timeout=300)
    records=[json.loads(line) for line in log.read_bytes().splitlines()]
    check(records[-1]==dict(reason="build-finished",success=True),"incomplete build")
    builds={}
    for name,package in (("coaptic","coaptic"),("peer-coaptic","crates/peer-coaptic")):
        entry,=(r for r in records if r["reason"]=="compiler-artifact" and r["target"]["name"]==name)
        check(not entry["fresh"] and Path(entry["manifest_path"]).samefile(src/package/"Cargo.toml"),
              "missing source-bound rebuild")
        builds[name]=dict(features=entry["features"],profile=entry["profile"],fresh=entry["fresh"])
    check(inputs()==proof,"changed source")
    with exe.open("xb") as dest:
        dest.write(Path(entry["executable"]).read_bytes())
    result=dict(sources=proof,core=core,suite=BASE,lock=LOCK,args=ARGS,units=builds,binary=digest(exe),
                rustc=subprocess.check_output(["rustc","+1.99.0","-Vv"],text=True).strip(),log=digest(log))
    with (out/"rust.json").open("x",encoding="utf8") as f:
        json.dump(result,f,sort_keys=True)
    print(result["binary"],builds)


def recheck(repo,src,out,revision):
    """Swap only the pinned core in a fresh copy of the prepared workspace."""
    import tempfile
    from shutil import copytree, copy2
    check(len(revision)==40 and all(c in "0123456789abcdef" for c in revision),"expected full hash")
    out.mkdir()
    with tempfile.TemporaryDirectory(dir=src.parent,prefix="q-compare-") as tmp:
        tree=Path(tmp)
        for folder in ("crates","vendor"):
            copytree(src/folder,tree/folder)
        for name in ("Cargo.toml","Cargo.lock","tools/interop/support.rs","tools/interop/dtls_listener.rs"):
            (tree/name).parent.mkdir(exist_ok=True,parents=True)
            copy2(src/name,tree/name)
        library=repo/"coaptic"
        check(subprocess.check_output(["git","rev-parse","HEAD"],cwd=library,text=True).strip()==revision
              and not subprocess.check_output(["git","status","--porcelain"],cwd=library),"dirty library")
        for folder in ("src","crates"):
            copytree(library/folder,tree/"coaptic"/folder)
        for name in ("Cargo.toml","README.md"):
            copy2(library/name,tree/"coaptic"/name)
        run(repo,tree,out,core=revision)


if __name__=="__main__":
    paths=list(map(Path,sys.argv[1:4]))
    if len(sys.argv)==5:
        recheck(*paths,sys.argv[4])
    else:
        run(*paths)
