"""Second reader for both declared release targets and the stock dependency closure."""
import json
from pathlib import Path

import rs_length_build as build
from replay import require

TARGETS = {"rs-lengths":"coap-rs-peer","coaptic-extended":"coaptic-udp"}
LIBS = ("coap","coap_lite","tokio","windows_sys")


def rows(file):
    return [json.loads(line) for line in file.read_bytes().splitlines()]


def item(log,name):
    result = [r for r in log if r["reason"]=="compiler-artifact" and r["target"]["name"]==name]
    require(len(result)==1,"expected one artifact for "+name)
    return result[0]


def audit(log,original,root):
    require([i for i,r in enumerate(log) if r["reason"]=="build-finished"]==[len(log)-1]
            and log[-1]["success"] is True,"non-unique Cargo completion")
    examples = [r for r in log if r["reason"]=="compiler-artifact" and r["target"]["kind"]==["example"]]
    require(sorted(r["target"]["name"] for r in examples)==sorted(TARGETS),"wrong example selection")
    lanes = set()
    for name,package in TARGETS.items():
        row = item(log,name)
        crate = root/"peers"/package
        exe = Path(row["executable"])
        require(row["package_id"]=="path+"+crate.as_uri()+"#0.1.0"
                and Path(row["manifest_path"])==crate/"Cargo.toml"
                and Path(row["target"]["src_path"])==crate/"examples"/(name+".rs")
                and row["profile"]==build.pins.PROFILE and row["features"]==[] and row["fresh"] is False
                and exe.is_absolute() and exe.parts[-4:]==(build.src.TARGET,"release","examples",name+".exe")
                and [p for p in row["filenames"] if p.endswith(".exe")]==[str(exe)],
                "wrong package, example or target "+name)
        lanes.add(exe.parents[1])
    require(len(lanes)==1,"examples from different lanes")
    [release] = lanes
    result = {}
    for name in LIBS:
        current,first = item(log,name),item(original,name)
        fields = ("package_id","features","profile","filenames")
        [lib] = [Path(f) for f in current["filenames"] if f.endswith(".rlib")]
        require(all(current[k]==first[k] for k in fields) and current["fresh"] is True
                and current["profile"]==build.pins.PROFILE and lib.parent==release/"deps",
                "changed matched dependency "+name)
        result[name] = dict(package=current["package_id"],features=current["features"],artifact=lib.name)
    return result


def reviewed(stage,out,receipt):
    record = build.verify(stage,out,receipt)
    libs = audit(rows(out/"cargo.jsonl"),rows(stage/"cargo.jsonl"),out/"suite/cross-library")
    return dict(revision=record["revision"],image=record["image"],files=record["files"],
                rustc=record["rustc"],cargo=record["cargo"],command=record["command"],
                log=record["log"],records=record["records"],dependencies=libs)
