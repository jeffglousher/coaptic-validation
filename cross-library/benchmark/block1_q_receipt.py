"""Repeat the measured Block1 capacities after the Q receipt storage change."""
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess
import sys

import block1_depth_view as ref
from block1_depth import b, build, clock, hold, now, order, require, wire, x

POLICY = dict(ref.study.POLICY, id="WIN-BLOCK1-Q-RECEIPT",
              oracle="block1_q_view.verify and block1_hold_view.replay",
              acceptance="Same two and three service verdicts, admitted prefixes, "
                         "confirmed effects, refusal types, atomic handling and reuse as the "
                         "original for each arm and lane order. Whole bound App must shrink "
                         "with identical body and exchange capacities. Retain all peer losses. "
                         "No CPU ranking. Separate private allocation and peak working set.")
ROOT = b.SUITE.parent/"coaptic-benchmark-source"
EXPECTED = ["PLAN.md", "src/storage/block.rs", "tests/block_sweep.rs"]


def identity(stage):
    anchor = b.load(stage/"upload-depth-1/build.json")
    require(b.digest(stage/"upload-depth-1/build.json") == ref.study.BUILD
            and anchor["core"] == ref.CORE and anchor["source"] == x.c.observe.digest(build.SOURCE)
            and anchor["args"] == build.ARGS and b.digest(b.SUITE/"Cargo.lock") == anchor["lock"]
            and anchor["rust"] == b.capture(["rustc","+1.99.0","-vV"])
            and anchor["cargo"] == b.capture(["cargo","+1.99.0","-V"]), "different release control")
    require(not b.git(ROOT,"status","--porcelain") and not b.git(b.SUITE,"status","--porcelain"),
            "commit both sources before measurement")
    core = b.git(ROOT,"rev-parse","HEAD")
    require(b.git(ROOT,"diff","--name-only",ref.CORE,core).splitlines() == EXPECTED,
            "only the role and storage change is eligible")
    require(os.environ.get("CARGO_INCREMENTAL") == "0" and os.environ.get("CARGO_BUILD_JOBS") == "2"
            and not any(k.startswith("CARGO_PROFILE_") or k in ("RUSTFLAGS","CARGO_ENCODED_RUSTFLAGS",
                        "CARGO_BUILD_TARGET","RUSTC_WRAPPER","RUSTUP_TOOLCHAIN") for k in os.environ),
            "uncontrolled build")
    return anchor, dict(core=core, suite=b.git(b.SUITE,"rev-parse","HEAD"),
                        original=ref.study.BUILD, args=build.ARGS, lock=anchor["lock"],
                        rust=anchor["rust"], cargo=anchor["cargo"], modes=build.MODES,
                        source=anchor["source"], incremental=False, jobs=2,
                        changed={k:x.c.observe.digest(ROOT/k) for k in EXPECTED},
                        builder=x.c.observe.digest(Path(__file__)))


def compile_release(stage, root):
    old, meta = identity(stage)
    folder = root/"build"
    folder.mkdir()
    log = folder/"build.log"
    with log.open("xb") as f:
        subprocess.run(build.ARGS,cwd=b.SUITE,stdout=f,timeout=300,check=True)
    lines = [json.loads(line) for line in log.read_bytes().splitlines()]
    require(lines[-1] == dict(reason="build-finished",success=True), "compilation incomplete")
    units = {}
    for name,path in (("coaptic",ROOT/"src/lib.rs"), (build.NAME,build.SOURCE)):
        unit, = (r for r in lines if r["reason"] == "compiler-artifact" and r["target"]["name"] == name)
        prior = old["units"][name]
        files = [b.digest(Path(k)) for k in unit["filenames"]]
        require(Path(unit["target"]["src_path"]).samefile(path) and unit["fresh"] is False
                and files != prior["files"] and unit["features"] == prior["features"]
                and unit["profile"] == prior["profile"], "stale or mismatched Cargo unit")
        units[name] = dict(fresh=False, features=unit["features"], profile=unit["profile"], files=files)
    binary = folder/(build.NAME+".exe")
    with binary.open("xb") as out:
        out.write(Path(unit["executable"]).read_bytes())
    sizes = {m:int(b.capture([binary,m,"size"])) for m in build.MODES}
    require(b.digest(binary) == files[0] and identity(stage) == (old,meta), "build changed")
    receipt = dict(**meta, sizes=sizes, units=units, log=b.digest(log), binary=b.digest(binary))
    clock.save(folder/"build.json",receipt)
    print("Bytes", old["sizes"], sizes, b.digest(folder/"build.json"), flush=True)
    return binary, receipt


def run(stage, root):
    require(not root.exists() and not root.is_relative_to(b.SUITE.parent)
            and not root.is_relative_to(ROOT.resolve()), "fresh private destination")
    commands, active, baseline = ref.study.inputs(stage)
    root.mkdir()
    binary, receipt = compile_release(stage, root)
    for arm in build.MODES:
        commands[arm] = [binary,arm]
    active = dict(active,server=dict(active["server"],coaptic=receipt["binary"]))
    plan = dict(policy=POLICY, build=receipt, reference=baseline["reference"], source=ref.study.sources(),
                order=order(), started=datetime.now(timezone.utc).isoformat())
    clock.save(root/"plan.json",plan)
    hashes, total = [], 0
    for i,(arm,lanes) in enumerate(order()):
        name = "coaptic" if arm in build.MODES else arm
        row = dict(actor=name,arm=arm,lanes=lanes,index=i,start=now(),events=[],memory=[])
        try:
            hold.trial(commands[arm],active,row)
            row["complete"] = True
        except (ValueError,wire.Mismatch,OSError,b.Blocked,clock.psutil.Error) as exc:
            row.update(complete=False,error=type(exc).__name__)
        row["end"] = now()
        file = root/f"{i:02}.json"
        with file.open("x",encoding="utf8",newline="\n") as stream:
            json.dump(row,stream,allow_nan=False,separators=(",",":"),sort_keys=True)
            stream.write("\n")
        hashes.append(b.digest(file))
        total += file.stat().st_size
        require(total <= POLICY["max_bytes"], "capture limit")
        print(i,arm,len(row["events"]),row["complete"],flush=True)
    require(b.digest(binary) == receipt["binary"] and
            identity(stage)[1] == {k:v for k,v in receipt.items() if k not in ("units","log","sizes","binary")}
            and ref.study.inputs(stage)[2] == baseline, "sources or controls changed")
    clock.save(root/"finish.json",dict(plan=b.digest(root/"plan.json"),hashes=hashes,
                                     finished=datetime.now(timezone.utc).isoformat()))
    print(b.digest(root/"finish.json"),total)


if __name__ == "__main__":
    run(*(Path(p).resolve() for p in sys.argv[1:]))
