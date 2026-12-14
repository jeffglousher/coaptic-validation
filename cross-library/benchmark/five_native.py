"""Rotated unprotected GETs with two Coaptic clients and five independent server arms."""
from hashlib import sha256
from importlib import metadata
from pathlib import Path
import os
import sys

from replay import require
import two_peer as pair

base = pair.base
native = pair.native
CHECKOUT = "7e4d9e80293ac0705c3b05f156041c79edb284f9"
GO_SOURCE = "a993f1867794aa9835bb556d9b18aea9bb5d272a"
GO_SHA = "9bc19bad1f0016d28e9b14b2ebeba77e1df675bb0d81a1a72e2804e07634311e"
RUST, C = base.RUST, base.C
GO, RS, PY = "go-coap", "coap-rs", "aiocoap"
SERVERS = (RUST, C, GO, RS, PY)
ARMS = dict(zip("ABCDE",SERVERS,strict=True))
# Reverse each five-server pass to balance mean position. Use a different
# central server in each pair. No pooling with the earlier two-server run.
ORDERS = ("ABCDE","BDEAC","CEABD","DCBEA")
POLICY = dict(pair.POLICY,case="HOST-FIVE-C1-200",schema="native-five/1",
    procedure="Ten relay checks before 80 fresh direct windows. Two native Coaptic clients, "
              "one bootstrap and 32 warmup GETs each, one second idle, 3,200 reads each at 200/s. "
              "Verify complete payloads. Four rounds per size with each ordering followed by "
              "its reverse. Alternate size order. Reverse signal order for each repeat.",
    limits=pair.POLICY["limits"].replace("Stock C adds", "Stock C and Go add")+
           " No matching storage ledger for Go, coap-rs or aiocoap. Runtime and retention differ. "
           "The coap-rs handler serves every request without path or method selection and "
           "copies the full body. Only the specified successful GETs are comparable. "
           "Counter limits cover up to 16 processors for Go and three for coap-rs. "
           "CPU costs are whole-process totals without division by worker count.",
    cpu="Same 20-tick floor per process. Show all four paired differences against every peer. "
        "Require every timing and CPU floor, unanimous direction beyond the largest absolute "
        "same-binary gap and two ticks per window, and cycle agreement. A missing window vetoes "
        "that comparison. Unmatched capacities prevent an overall CPU or memory ranking.",
    versions={RUST:"Coaptic async 1cb9dfc",C:"stock libcoap 4.3.5b 851533c3",
              GO:"plgd/go-coap 3.6.0",RS:"coap-rs 0.29.0, Tokio two workers",PY:"aiocoap 0.4.16, simplesocketserver"},
    orders=list(ORDERS),arms=ARMS,max_bytes=16*1024*1024,max_seconds=2280)


def plan():
    rows = [dict(slot=i*2+j,server=server,size=size)
            for i,server in enumerate(SERVERS) for j,size in enumerate((64,4096))]
    for turn,order in enumerate(ORDERS):
        for size in ((4096,64) if turn%2 else (64,4096)):
            for repeat,sequence in enumerate((order,order[::-1])):
                for arm in sequence:
                    rows.append(dict(slot=len(rows)-10,turn=turn,repeat=repeat,arm=arm,
                                     server=ARMS[arm],size=size))
    return rows


def image_map(python):
    return dict(base.METADATA.binaries,**{GO:GO_SHA, RS:base.METADATA.binaries[RUST], PY:python})


def python_inputs(packages):
    dist = metadata.Distribution.at(packages/"aiocoap-0.4.16.dist-info")
    require(dist.version=="0.4.16" and sys.version_info[:3]==(3,14,4), "different Python peer")
    members = {p.relative_to(packages).as_posix():native.digest(p)
               for p in (packages/"aiocoap").rglob("*") if p.is_file() and "__pycache__" not in p.parts}
    require("aiocoap/protocol.py" in members, "missing Python peer")
    return dict(version=sys.version, runtime=native.digest(Path(sys._base_executable)),
                package=dist.version,tree=sha256(base.encoded(members)).hexdigest())


def identity(stage):
    paths, build = base.tool_inputs(stage,base.METADATA)
    core = base.ROOT/"coaptic"
    refs = {k:native.source_identity(path) for k,path in (("core",core),("suite",base.ROOT))}
    require(not any(r["status"] for r in refs.values()) and refs["core"]["revision"]==CHECKOUT and
            base.dev.git(core,"diff","--name-only",base.METADATA.core,CHECKOUT)=="PLAN.md",
            "different deployed sources")
    require(base.dev.git(base.ROOT,"diff","--name-only",GO_SOURCE,"HEAD","--","tools/benchmark/peers/go")=="",
            "Go adapter changed since build")
    packages = stage/"existing-285/env/Lib/site-packages"
    python = python_inputs(packages)
    require(build["host"]["logical_cpus"]==os.cpu_count()==16, "different host width")
    require(python["tree"]=="87c8bd3217bcaa1d8d531a646433949222221c12cfee20c6a7d75098696ef098" and
            python["runtime"]=="7ca24f26d6e3f463419ee4f537ddd3acd312c38fe45e678cce08572f26a8bd1a",
            "Python peer inputs changed")
    paths.update({GO:stage/"dual-go-360/bench-go.exe", RS:paths[RUST], PY:Path(sys._base_executable)})
    images = image_map(python["runtime"])
    require({k:native.digest(p) for k,p in paths.items()}==images,"wrong five-server image")
    require(not os.environ.get("GOMAXPROCS") and not os.environ.get("GODEBUG"),"unexpected Go override")
    files = [Path(__file__),*(base.HERE/k for k in ("two_peer.py","shared_aiocoap.py","wire.py",
                                                    "secure_wire.py","benchmark.py"))]
    go = base.ROOT/"tools/benchmark/peers/go"
    files.extend([go/"go.mod",go/"go.sum",*go.glob("*.go")])
    sources = dict(base.source())
    sources.update({p.relative_to(base.ROOT).as_posix():sha256(p.read_bytes().replace(b"\r\n",b"\n")).hexdigest()
                    for p in files})
    return paths,dict(build=build,checkouts=refs,sources=sources,images=images,python=python,
                      go=dict(compiler="go1.27.2 windows/amd64",source=GO_SOURCE,flags="CGO_ENABLED=0 go build -mod=readonly -trimpath",runtime="default GOMAXPROCS"))


if __name__=="__main__":
    if len(sys.argv)!=3:
        raise SystemExit("usage: five_native.py PREPARED_STAGE NEW_PRIVATE_OUTPUT")
    pair.capture(Path(sys.argv[1]).resolve(strict=True),Path(sys.argv[2]).resolve(),
                 policy=POLICY,identify=identity,schedule=plan,controls=10)
