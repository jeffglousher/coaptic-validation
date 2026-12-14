"""Match a four-upload target using explicit fixed pools and the same release library."""
import json
import os
from pathlib import Path
import subprocess
import sys
from unittest.mock import patch

import block1_reclaim as original
import block1_reclaim_view as earlier
from block1_reclaim import b, baseline, clock, depth, f, hold, require, x


OLD = depth.build
NAME = "coaptic-upload-four"
SOURCE = OLD.SOURCE.with_name(NAME+".rs")
CORE = baseline.current.CORE
ARGS = [*OLD.ARGS[:-1],NAME]
MODES = {"four":[4,4096],"three":[3,4096],"short4":[4,1024]}
POLICY = dict(original.POLICY,id="WIN-BLOCK1-FOUR",modes=MODES,
    question="Can four fixed slots satisfy the four-upload target and what is the App size?",
    setup=original.POLICY["setup"].replace("same five images","same four independent images")
          +" A new example links the same verified library. Keep the original three-slot "
           "4096-byte setting and add two four-slot settings. No changes to other pools.",
    acceptance="Apply each original depth grade. Compare the four-slot Apps separately "
        "to their own three-slot baselines. No pressure relief by narrowing a 4096 B slot. "
        "Keep the three by 4096 B control and independent peer request and response bytes "
        "identical across both orders. Preserve all mismatches and refusals.",
    oracle="block1_four_view.verify and block1_reclaim_view.replay")
ORDER = [[{"two":"four","short":"short4"}.get(a,a),v] for a,v in original.order()]
ROOT = b.SUITE.parent/"coaptic-benchmark-source"


def example():
    text = OLD.SOURCE.read_text(encoding="utf8")
    for before,after in (("two or three","three or four"),("TwoUploads","FourUploads"),
                         ("ThreeShort","FourShort"),('Some("two")','Some("four")'),
                         ('Some("short")','Some("short4")'),
                         ("rx_body: (2, 4096)","rx_body: (4, 4096)"),
                         ("rx_body: (3, 1024)","rx_body: (4, 1024)")):
        require(before in text,"control example changed")
        text = text.replace(before,after)
    return text


def identity(stage):
    folder = stage/"q-window-1/build"
    old = b.load(folder/"build.json")
    require(b.digest(folder/"build.json")==baseline.current.BUILD and CORE==old["core"]
            and x.c.observe.digest(OLD.SOURCE)==old["source"] and OLD.ARGS==old["args"]
            and SOURCE.read_text(encoding="utf8")==example(),"different fixture")
    require(not b.git(ROOT,"status","--porcelain") and not b.git(b.SUITE,"status","--porcelain"),
            "clean checkouts required")
    revision = b.git(ROOT,"rev-parse","HEAD")
    changed = b.git(ROOT,"diff","--name-only",CORE,revision).splitlines()
    require(changed in ([],["PLAN.md"]) and b.digest(b.SUITE/"Cargo.lock")==old["lock"]
            and b.capture(["rustc","+1.99.0","-vV"])==old["rust"] and
            b.capture(["cargo","+1.99.0","-V"])==old["cargo"],"changed release inputs")
    require(os.environ.get("CARGO_INCREMENTAL")=="0" and os.environ.get("CARGO_BUILD_JOBS")=="2"
            and not any(k.startswith("CARGO_PROFILE_") or k in ("RUSTFLAGS","CARGO_ENCODED_RUSTFLAGS",
                        "CARGO_BUILD_TARGET","RUSTC_WRAPPER","RUSTUP_TOOLCHAIN") for k in os.environ),
            "uncontrolled build")
    return old,dict(core=CORE,checkout=revision,changed=changed,suite=b.git(b.SUITE,"rev-parse","HEAD"),
        source=x.c.observe.digest(SOURCE),builder=x.c.observe.digest(Path(__file__)),args=ARGS,
        previous=baseline.current.BUILD,jobs=2,incremental=False,modes=MODES,
        lock=old["lock"],rust=old["rust"],cargo=old["cargo"])


def build(stage,out):
    old,meta = identity(stage)
    require(out.parent==stage and not out.exists() and not out.is_relative_to(b.SUITE.parent),
            "fresh private directory")
    out.mkdir()
    log = out/"build.log"
    with log.open("xb") as stream:
        subprocess.run(ARGS,cwd=b.SUITE,stdout=stream,timeout=300,check=True)
    rows = [json.loads(line) for line in log.read_bytes().splitlines()]
    require(rows[-1]==dict(reason="build-finished",success=True),"build failed")
    units = {}
    for name,path in (("coaptic",ROOT/"src/lib.rs"),(NAME,SOURCE)):
        item, = (r for r in rows if r["reason"]=="compiler-artifact" and r["target"]["name"]==name)
        lib = name=="coaptic"
        ref = old["units"][name if lib else OLD.NAME]
        files = [b.digest(Path(k)) for k in item["filenames"]]
        require(Path(item["target"]["src_path"]).samefile(path) and
                item["profile"]==ref["profile"] and item["features"]==ref["features"],
                "changed features, paths or optimization")
        require(files==ref["files"] if lib else not item["fresh"] and files!=ref["files"],
                "unverified library or old example")
        units[name] = dict(profile=item["profile"],files=files,features=item["features"],fresh=item["fresh"])
    binary = out/(NAME+".exe")
    with binary.open("xb") as stream:
        stream.write(Path(item["executable"]).read_bytes())
    sizes = {m:int(b.capture([binary,m,"size"])) for m in MODES}
    require(sizes["three"]==old["sizes"]["three"] and b.digest(binary)==files[0]
            and identity(stage)==(old,meta),"changed three-slot control")
    clock.save(out/"build.json",dict(meta,log=b.digest(log),units=units,sizes=sizes,binary=files[0]))
    print(b.digest(out/"build.json"),files[0],sizes,flush=True)


def inputs(stage,folder):
    old,meta = identity(stage)
    receipt = b.load(folder/"build.json")
    path = folder/(NAME+".exe")
    require(dict(meta,**{k:receipt[k] for k in ("sizes","units","binary","log")})==receipt
            and b.digest(folder/"build.log")==receipt["log"] and b.digest(path)==receipt["binary"]
            and receipt["units"]["coaptic"]["files"]==old["units"]["coaptic"]["files"]
            and receipt["sizes"]=={m:int(b.capture([path,m,"size"])) for m in MODES},
            "changed release or sizes")
    commands,active,control = f.inputs(stage)
    x.equal(control,dict(baseline.metadata(x.BASE),suite=meta["suite"]),"different original peers")
    for mode in MODES:
        commands[mode] = [path,mode]
    active = dict(active,server=dict(active["server"],coaptic=receipt["binary"]))
    return commands,active,dict(policy=POLICY,order=ORDER,baseline=earlier.PACKED,build=receipt,
        source=x.c.observe.digest(Path(original.__file__)),harness=hold.source(),
        images=active["server"],versions=control["versions"],python=active["python_image"])


def run(stage,folder,out):
    # Reuse the whole frozen acquisition. Vary only the declared arms and binary.
    with (patch.object(original,"inputs",lambda s:inputs(s,folder)),
          patch.object(original,"MODES",MODES),patch.object(original,"POLICY",POLICY)):
        original.run(stage,out)


if __name__=="__main__":
    args = [Path(k).resolve() for k in sys.argv[1:]]
    (build if len(args)==2 else run)(*args)
