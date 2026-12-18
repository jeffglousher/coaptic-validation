"""Build two isolated parser modules and run the pinned discovery decoder schedule offline."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
from hashlib import sha256
from datetime import datetime,timezone
from zipfile import ZipFile

import fresh_build
import fresh_sources as src
import link_vectors as spec
from replay import require
from scope_gate import seal


HERE=Path(__file__).resolve().parent
LOCK="87d56a0c1bcd331e7758fd3dd95ed7dd87d118a3b7dc57d60332e17bc97c3f91"
RUST={"coaptic":"0aaa37109873152ec80db351c92a242a5871463b8f3f3ee22ecb488b001665fc",
      "coap-lite":"8f0da7c303f43e550e01861bdf565151af1f6b462c86a531ba64f85aa44ddf5d"}
EDITIONS={"coaptic":"2024","coap-lite":"2021"}
PY={"aiocoap/util/linkformat.py":"6f1afcf63a0c7f7039ad2e883c7753b3ad54c5394f2ea94a87035d87e07cae1c",
    "aiocoap/util/vendored/link_header.py":"49b560f9075ff0e7c36a5d1864938f1612cc5d59c021563834be3df88a4f4b25"}
COMPILER="58cf8f9c35b355199727627d07ae34a4e2846d67"
FILES=("link_probe.py","link_vectors.py","fixtures/links/decoder.rs","fixtures/links/decoder.py")
SOURCE="src/link_format.rs"
CRATE="coap-lite-0.13.3"
SHIM=HERE/"fixtures/links"


def stamp():
    return datetime.now(timezone.utc).isoformat()


def digest(data):
    return sha256(data).hexdigest()


def checkout(stage,tar):
    spec.verify_source(stage/"rfc-originals")
    core=stage/"suite/coaptic-benchmark-source"
    src.clean(core,src.CANDIDATE)
    src.clean(stage/"aiocoap",src.AIOCOAP)
    git=lambda repo,name:subprocess.check_output(["git","show","HEAD:"+name],cwd=repo,timeout=20)
    core_raw=git(core,SOURCE)
    require(digest(core_raw)==RUST["coaptic"] and (core/SOURCE).read_bytes().replace(b"\r\n",b"\n")==core_raw,
            "wrong Coaptic parser")
    require(src.digest(tar)==LOCK and LOCK in (HERE.parent/"Cargo.lock").read_text(),"wrong coap-lite crate")
    with tarfile.open(tar) as f:
        lite=f.extractfile(CRATE+"/"+SOURCE).read()
        require(digest(lite)==RUST["coap-lite"],"wrong coap-lite parser")
    pkg=stage/"site"
    meta=src.read(stage/"aiocoap.json")
    wheel=stage/"wheel/aiocoap-0.4.16-py3-none-any.whl"
    require(src.digest(wheel)==meta["sha256"] and meta["version"]=="0.4.16"
            and fresh_build.package_hash(stage/"aiocoap/aiocoap")==fresh_build.package_hash(pkg/"aiocoap")
            ==meta["package"]==src.AIOSHA,"wrong aiocoap source")
    modules={}
    with ZipFile(wheel) as z:
        for k,h in PY.items():
            b=(pkg/k).read_bytes()
            require(z.read(k)==b and git(stage/"aiocoap",k)==b.replace(b"\r\n",b"\n") and
                    digest(b.replace(b"\r\n",b"\n"))==h,"unmatched aiocoap module")
            modules[k]=digest(b)
    compiler=src.run(HERE,"rustc","-Vv")
    require(COMPILER in compiler and src.TARGET in compiler,"different Rust compiler")
    return dict(coaptic=src.CANDIDATE,crate=CRATE,crate_sha256=LOCK,modules=RUST,editions=EDITIONS,
                aiocoap=src.AIOCOAP,package=src.AIOSHA,wheel=meta["sha256"],python_modules=modules,
                python=sys.version,python_sha256=src.digest(Path(sys.executable)),compiler=compiler,
                suite=src.run(HERE,"git","rev-parse","HEAD"),
                drivers={k:digest((HERE/k).read_bytes().replace(b"\r\n",b"\n")) for k in FILES})


def compile_module(name,stage,tar,out):
    # Both source modules are self-contained. Keep each stock edition and
    # expose only the one public decoder, without either endpoint runtime.
    root=stage/"suite/coaptic-benchmark-source"
    if name=="coap-lite":
        with tarfile.open(tar) as f:
            raw=f.extractfile(CRATE+"/"+SOURCE).read()
    else:
        raw=subprocess.check_output(["git","show","HEAD:"+SOURCE],cwd=root,timeout=20)
    require(digest(raw)==RUST[name],"different parser module")
    work=out/name
    work.mkdir()
    (work/"stock.rs").write_bytes(raw)
    adapter=(SHIM/"decoder.rs").read_text(encoding="utf8")
    (work/"main.rs").write_text(adapter.replace("__VERIFIED_SOURCE__","stock.rs"),encoding="utf8",newline="\n")
    image=work/"decode.exe"
    cmd=["rustc","--edition="+EDITIONS[name],"--cfg",name.replace("-","_"),"-C","debuginfo=0",
         "-C","opt-level=0","main.rs","-o",image.name]
    env=dict(os.environ,TEMP=str(work),TMP=str(work))
    proc=subprocess.run(cmd,cwd=work,capture_output=True,env=env,timeout=spec.POLICY["build_timeout_seconds"])
    (work/"build.log").write_bytes(proc.stdout+proc.stderr)
    require(proc.returncode==0 and image.is_file(),"build failed, see private build.log")
    return dict(command=cmd,exit=proc.returncode,adapter=src.digest(work/"main.rs"),
                module=src.digest(work/"stock.rs"),image=src.digest(image),log=src.digest(work/"build.log"))


def records(output,peer,modules,ticket,body,complete=True):
    lines=output.decode("ascii").splitlines()
    if peer=="aiocoap":
        require(set(modules)==set(PY) and lines[:2]==["M\t"+k+"\t"+v for k,v in modules.items()],"unverified Python imports")
        lines=lines[2:]
    require(type(ticket) is str and len(ticket)==32 and bytes.fromhex(ticket).hex()==ticket
            and lines and lines.pop(0)=="R\t"+ticket+"\t"+body.encode().hex(),"wrong launch or input")
    require(lines and lines.pop()==("END" if complete else "REJECT"),"missing decoder completion")
    result=[]
    for row in lines:
        kind,*fields=row.split("\t")
        require(kind in ("T","V","F") and len(fields)==1+(kind=="V"),"unexpected decoder field")
        attrs=[bytes.fromhex(x).decode("utf8") for x in fields]
        require(all(v.encode().hex()==x for x,v in zip(fields,attrs,strict=True)),"bad transcript encoding")
        if kind=="T":
            result.append([attrs[0],[]])
        else:
            require(len(result)>0,"attribute before target")
            result[-1][1].append([attrs[0],attrs[1] if kind=="V" else None])
    spec.signature(result)
    return result


def interpret(job,body,meta):
    try:
        output=bytes.fromhex(job["stdout"])
        require(len(output)<=spec.POLICY["max_output"] and not job["truncated"],"long transcript")
        code=job["exit"]
        if type(code) is not int or code not in (0,2) or job["peer"] not in spec.PEERS:
            return "BLOCKED",[]
        actual=records(output,job["peer"],meta.get("python_modules",{}),job.get("ticket"),body["body"],code==0)
        if code==2:
            return "FAIL",actual
        return spec.grade(actual,code,body["links"]),actual
    except (ValueError,TypeError,IndexError):
        return "BLOCKED",[]


def execute(out,stage,frozen,job):
    peer=job["peer"]
    v=frozen["plan"]["cases"][job["vector"]]
    if peer=="aiocoap":
        cmd=[sys.executable,"-I","-B","-S","-X","pycache_prefix="+str(out/"empty-cache"),
             str(SHIM/"decoder.py"),str(stage/"site")]
        image=frozen["inputs"]["wheel"]
    else:
        binary=out/peer/"decode.exe"
        image=src.digest(binary)
        require(image==frozen["rust"][peer]["image"],"changed decoder")
        cmd=[binary]
    raw=v["body"].encode()
    require(digest(raw)==job["sha256"] and len(raw)<=spec.POLICY["max_input"],"wrong vector")
    ticket=frozen["tickets"][job["index"]]
    start=stamp()
    try:
        p=subprocess.run(cmd,input=raw,capture_output=True,cwd=out,env=dict(os.environ,LINK_RECEIPT=ticket),
                         timeout=spec.POLICY["timeout_seconds"])
        code,stdout,stderr=p.returncode,p.stdout,p.stderr
    except subprocess.TimeoutExpired as e:
        code,stdout,stderr=None,e.stdout or b"",e.stderr or b""
    except OSError as e:
        code,stdout,stderr=None,b"",type(e).__name__.encode()
    limit=spec.POLICY["max_output"]
    row=dict(job,ticket=ticket,started=start,ended=stamp(),exit=code,stdout=stdout[:limit].hex(),truncated=len(stdout)>limit,
             stdout_sha256=digest(stdout),stderr_sha256=digest(stderr),image=image)
    row["status"],row["actual"]=interpret(row,v,frozen["inputs"])
    return row


def collect(stage,tar,out):
    source=checkout(stage,tar)
    src.clean(src.SUITE,source["suite"])
    out.mkdir()
    plan=spec.plan()
    tickets=[os.urandom(16).hex() for _ in plan["jobs"]]
    require(len(set(tickets))==len(tickets),"duplicate launch identifiers")
    src.save(out/"schedule.json",dict(plan=plan,inputs=source,tickets=tickets))
    builds={k:compile_module(k,stage,tar,out) for k in RUST}
    frozen=dict(plan=plan,inputs=source,tickets=tickets,rust=builds)
    src.save(out/"frozen.json",frozen)
    with (out/"events.jsonl").open("x",encoding="utf8",newline="\n") as log:
        for job in plan["jobs"]:
            item=execute(out,stage,frozen,job)
            log.write(json.dumps(item,sort_keys=True)+"\n")
            log.flush()
    require(seal(checkout(stage,tar))==seal(source),"source drift")
    src.clean(src.SUITE,source["suite"])
    for name,build in builds.items():
        require(src.digest(out/name/"decode.exe")==build["image"],"image drift")
    src.save(out/"end.json",dict(frozen_sha256=src.digest(out/"frozen.json"),events_sha256=src.digest(out/"events.jsonl"),
                               schedule_sha256=src.digest(out/"schedule.json"),inputs=source))
    print("Finished",len(plan["jobs"]),"codec positions",src.digest(out/"end.json"))


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage",type=Path)
    parser.add_argument("crate",type=Path)
    parser.add_argument("new",type=Path)
    args=parser.parse_args()
    collect(args.stage.resolve(strict=True),args.crate.resolve(strict=True),args.new.resolve())
