"""Measure the same NSTART workload on an independently rebuilt C archive."""
import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import platform
import re
import sys

import bootstrap_limit as boot
import libcoap_limit as native
from libcoap_limit import b, control, observe
from replay import require


def inputs():
    return {**native.sources(), **boot.sources(boot.ROOT),
            "cross-library/benchmark/source_limit.py": observe.digest(Path(__file__))}


def policy(receipt):
    return dict(native.POLICY, archive=receipt["files"][boot.ARCHIVE],
                build="Fresh stock archive. Single-threaded client. No thread-safety claim.")


def check_receipt(doc):
    receipt = doc["receipt"]
    files = receipt["files"]
    expected = {boot.ARCHIVE,*boot.HEADERS,"build.log","CMakeCache.txt",
                "Release/common-libcoap.exe","Release/limit-libcoap.exe"}
    require(set(files)==expected and all(re.fullmatch("[a-f0-9]{64}",v) for v in files.values())
            and len(set(files.values()))==len(files), "wrong build outputs")
    require(receipt==dict(schema="libcoap-source-build/1",revision=boot.REVISION,tree=boot.TREE,
                          sources=boot.sources(boot.ROOT),cmake=boot.CMAKE,compiler=boot.COMPILER,
                          cache=boot.CACHE,files=files,version=boot.VERSION),
            "wrong libcoap revision, source or toolchain")
    require(doc["binary"]==files["Release/limit-libcoap.exe"] and doc["build"]==files["build.log"]
            and doc["policy"]==policy(receipt) and doc["sources"]==inputs(),
            "different build or policy")


def verify(doc,suite):
    check_receipt(doc)
    fields={"suite","policy","receipt","build","sources","binary","diagnostic","os","python",
            "python_sha256","psutil","row","result","finished"}
    require(set(doc)==fields and doc["diagnostic"] is False and doc["suite"]==suite
            and re.fullmatch("[a-f0-9]{40}",suite) and re.fullmatch("[a-f0-9]{64}",doc["python_sha256"])
            and doc["os"].startswith("Windows-") and doc["psutil"]=="7.2.2"
            and doc["python"].startswith("3.14.4 ") and
            datetime.fromisoformat(doc["finished"]).tzinfo==timezone.utc,"wrong runtime")
    result=native.replay(doc["row"])
    require(json.dumps(result,sort_keys=True)==json.dumps(doc["result"],sort_keys=True),"wrong outcome")
    return result


def identity(stage):
    require(sys.platform=="win32" and b.git(boot.ROOT,"status","--porcelain")=="","clean source required")
    receipt=boot.verify(stage)
    for name in boot.BINARIES:
        require(b.capture([str(stage/"Release"/(name+".exe")),"version"])==boot.VERSION,
                "native version mismatch")
    return dict(suite=b.git(boot.ROOT,"rev-parse","HEAD"),policy=policy(receipt),
                receipt=receipt,build=receipt["files"]["build.log"],sources=inputs(),
                binary=receipt["files"]["Release/limit-libcoap.exe"],diagnostic=False,
                python=sys.version,python_sha256=b.digest(Path(sys.executable)),
                psutil=control.psutil.__version__,os=platform.platform())


def capture(path,stage):
    failed=path.with_suffix(".incomplete.json")
    require(not path.exists() and not failed.exists(),"choose a new output")
    initial=identity(stage)
    doc=dict(initial,row={})
    try:
        doc["result"]=native.capture(stage/"Release/limit-libcoap.exe",doc["row"])
        require(identity(stage)==initial,"changed build")
        doc["finished"]=datetime.now(timezone.utc).isoformat()
        verify(doc,doc["suite"])
    except Exception as exc:
        control.save(failed,dict(doc,interruption=type(exc).__name__))
        raise
    control.save(path,doc)
    print(observe.digest(path),doc["result"])


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path",type=Path)
    parser.add_argument("--capture",type=Path)
    parser.add_argument("--suite")
    parser.add_argument("--sha256")
    args=parser.parse_args()
    if args.capture:
        capture(args.path,args.capture.resolve())
    else:
        raw=args.path.read_bytes().replace(b"\r\n",b"\n")
        require(args.suite and args.sha256==sha256(raw).hexdigest(),"wrong input digest")
        print(verify(json.loads(raw),args.suite))
