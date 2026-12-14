"""One native plgd Q-Block1 transaction per independently pinned server."""
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys

import plgd_window as current
from plgd_window import p, w, source, require

DRIVER = "5b25a4a434c7bbba11112a94c3fa9c1502c0f377bd971705ee8e07b8e3c12620"
ORDER = [w.CORE, current.CORE, p.C]
SERVERS = {w.CORE:w.IMAGE, current.CORE:current.IMAGE, p.C:p.IMAGES[p.C]}
BUILD = [*p.FLAGS, "-o", "q64.exe", "qmatch.go"]
POLICY = dict(
    case="P-QBLOCK-GO392-CON-64", schema="native-q64/1", obligation="Conditional",
    rfc=["9177#section-"+s for s in ("4.2","4.3","4.6","4.7","6","7.1")]+
        ["7252#section-4.2","7252#section-4.7","7252#section-5.3"],
    requirement="Complete a Q-Block1 POST across receiver window and integer encoding boundaries.",
    applicability="Supplementary IPv4 UDP loopback, unprotected. One Go 3.9.2 client image, "
        "two Coaptic images and the same stock C control as the two-block campaign.",
    order=ORDER, servers=SERVERS, env=p.ENV, build=BUILD, compiler=DRIVER,
    go={k:p.POLICY[k] for k in ("go","version","commit","module","sum")},
    C=p.POLICY["C"], rust_receipts=[w.RECEIPT,current.RECEIPT],
    seed="2,000 bytes i modulo 251. Keep native MIDs, tokens and tag in each capture.",
    procedure="Only change the client SZX1024 to SZX64 in qmatch.go. GET, CON POST, GET on "
        "/upload. One server per arm and one fresh client per operation. Serial CON, one "
        "outstanding request. 12 s each plus 4 s process guard. No injection or reruns.",
    expected="32 ordered requests with unique eight-byte tokens, stable tag, Size1 2000, "
        "SZX 2, 31 x 64 then 16 bytes. 31 Empty ACKs then piggybacked 2.01. "
        "Successful client receipts and accepted:calls 0:0 to 1:1.",
    oracle="q64_view.check_row replays each datagram and counter independently of the build seals.",
    limits="One native upload per arm. Grade the fixture path only. Other legal response forms "
        "need review. NUM 10, 20 and 30 are Coaptic implementation boundaries. No claim about "
        "NON pacing, fault recovery, throughput, allocation, Q-Block2 or Go 3.6.0.")


def client_sources():
    files = {n:(p.MODULE/n).read_bytes().replace(b"\r\n",b"\n")
             for n in ("qmatch.go","go.mod","go.sum")}
    src = files["qmatch.go"]
    require(src.count(b"blockwise.SZX1024")==2 and
            src.index(b"func client(")<src.index(b"blockwise.SZX1024")<src.index(b"func server("),
            "changed Go fixture")
    files["qmatch.go"] = src.replace(b"blockwise.SZX1024",b"blockwise.SZX64",1)
    return files


def hashes(files):
    return {name:sha256(body).hexdigest() for name,body in files.items()}


def servers(stage):
    images = {p.C:p.paths(stage)[p.C]}
    proofs = {}
    for build in (w,current):
        folder = stage/("q-"+build.CORE[:7])
        images[build.CORE] = folder/"peer-coaptic.exe"
        require(p.b.digest(folder/"rust.json")==build.RECEIPT,"changed Rust build")
        proof = p.b.load(folder/"rust.json")
        require(p.b.digest(folder/"rust-build.jsonl")==proof["log"]
                and proof["core"]==build.CORE and proof["binary"]==build.IMAGE,"Rust provenance")
        proofs[build.CORE] = proof
    require({k:p.b.digest(v) for k,v in images.items()}==SERVERS,"changed server")
    return images,proofs


def environment():
    old = w.documents()[-1]["inputs"]
    env = dict(platform=p.platform.platform(),arch=p.platform.machine(),
               python=p.platform.python_version(),sources=p.sources())
    require(all(old[k]==v for k,v in env.items()),"different host or adapter")
    require(p.b.git(p.q.ROOT,"status","--porcelain")=="","dirty suite")
    return dict(env,collector=source(sys.modules[__name__]),suite=p.b.git(p.q.ROOT,"rev-parse","HEAD"))


def capture(stage, go, out):
    images, proofs = servers(stage)
    inputs = environment()
    require(p.b.digest(go)==DRIVER and not out.exists() and out.parent==stage
            and not out.is_relative_to(p.q.ROOT),"changed compiler or output location")
    files = client_sources()
    out.mkdir()
    for name,body in files.items():
        (out/name).write_bytes(body)
    env = {k:v for k,v in os.environ.items() if not k.upper().startswith("GO") or
           k in ("GOCACHE","GOMODCACHE","GOPATH")}
    env.update(p.ENV)
    def cmd(*args):
        return subprocess.check_output([str(go),*args],cwd=out,env=env,text=True,timeout=90).strip()
    require(cmd("version")==p.POLICY["go"] and cmd("mod","verify")=="all modules verified",
            "wrong compiler or modules")
    cmd(*BUILD)
    image = out/"q64.exe"
    meta = cmd("version","-m",image.name).splitlines()
    require("\tdep\t"+p.POLICY["module"]+"\tv3.9.2\t"+p.POLICY["sum"] in meta
            and not any("=>" in line for line in meta),"changed Go peer")
    record = dict(policy=POLICY,inputs=inputs,rust=proofs,files=hashes(files),
                  go=p.b.digest(image),metadata=meta,started=datetime.now(timezone.utc).isoformat(),runs={})
    for name in ORDER:
        server = p.C if name==p.C else p.APP
        try:
            row = p.observe({p.GO:image,server:images[name]},p.GO,server,"upload")
        except Exception as exc:
            row = dict(incomplete=type(exc).__name__)
        record["runs"][name] = row
        print(name[:7],row.get("incomplete"),[len(s["trace"]) for s in row.get("steps",[])],flush=True)
    record["finished"] = datetime.now(timezone.utc).isoformat()
    require(servers(stage)==(images,proofs) and environment()==inputs and
            p.b.digest(image)==record["go"] and p.b.digest(go)==DRIVER
            and all((out/n).read_bytes()==data for n,data in files.items()),"inputs changed")
    raw = p.encoded(record)
    require(len(raw)<=512*1024,"evidence budget")
    with (out/"capture.json").open("xb") as stream:
        stream.write(raw)
    print(sha256(raw).hexdigest(),len(raw))


if __name__=="__main__":
    capture(*(Path(arg).resolve() for arg in sys.argv[1:]))
