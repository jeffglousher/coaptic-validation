"""One bounded, standalone comparison. The runner never loads an endpoint."""
from hashlib import sha256
import json
from pathlib import Path
import platform
import subprocess
import sys
from time import perf_counter_ns
from datetime import datetime, timezone

from replay import require

ROOT = Path(__file__).resolve().parents[2]
SOURCE = Path(__file__).with_suffix(".rs")
FLAGS = ["--edition=2024","-C","opt-level=3","-C","lto=thin","-C","codegen-units=1",
         "-C","debuginfo=0","-C","strip=symbols"]
POLICY = dict(case="HOST-WAIT-400", scope="Windows timer only, no protocol grade or CPU attribution",
              orders=["ABDC","BCAD","CDBA","DACB"], period_ns=2_500_000, count=256,
              pauses=[32,96,160,224], late_slots=16, always=["A","C"], skip=["B","D"],
              metric="Mean wall ns from decision to release across 64 forced slots per window",
              acceptance="All four signed paired mean differences must exceed the largest absolute "
                         "within-arm repeat gap in a consistent direction. Keep all raw timestamps.",
              limits="Two clock reads bracket a branch and an optional wait. Includes scheduling. "
                     "No simulated network, application work, or estimate of endpoint savings.",
              max_bytes=256*1024, max_seconds=45)


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def source():
    return {p.name:sha256(p.read_bytes().replace(b"\r\n",b"\n")).hexdigest()
            for p in (SOURCE,Path(__file__))}


def identity():
    def git(*args):
        return subprocess.check_output(["git",*args],cwd=ROOT,text=True).strip()
    require(not git("status","--porcelain"),"use a clean revision")
    return dict(suite=git("rev-parse","HEAD"),source=source())


def collect(out):
    require(sys.platform=="win32" and not out.is_relative_to(ROOT),"private Windows stage required")
    before=identity()
    out.mkdir()
    compiler=Path(subprocess.check_output(["rustup","which","--toolchain","1.99.0","rustc"],
                                           text=True).strip())
    version=subprocess.check_output([compiler,"-Vv"],text=True)
    require("host: x86_64-pc-windows-msvc" in version and "release: 1.99.0" in version,"compiler")
    binary=out/"wait.exe"
    subprocess.run([compiler,*FLAGS,SOURCE,"-o",binary],check=True,timeout=90)
    plan=dict(before,policy=POLICY,compiler=version,rustc=digest(compiler),flags=FLAGS,
              image=digest(binary),platform=platform.platform(),machine=platform.machine(),
              processor=platform.processor())
    with (out/"plan.json").open("x",encoding="utf8") as stream:
        json.dump(plan,stream,sort_keys=True)
    started=datetime.now(timezone.utc).isoformat()
    start=perf_counter_ns()
    proc=subprocess.run([binary],capture_output=True,timeout=POLICY["max_seconds"])
    duration=perf_counter_ns()-start
    with (out/"trial.txt").open("xb") as stream:
        stream.write(proc.stdout)
    require(proc.returncode==0 and not proc.stderr and len(proc.stdout)<=POLICY["max_bytes"]
            and before==identity() and digest(binary)==plan["image"],"retain unsuccessful attempt")
    lines=iter(proc.stdout.decode("ascii").splitlines())
    rows=[]
    for turn,order in enumerate(POLICY["orders"]):
        for arm in order:
            require(next(lines)==f"{turn} {arm}","window order")
            rows.append(dict(turn=turn,arm=arm,samples=[
                [int(v) for v in next(lines).split()] for _ in range(POLICY["count"])]))
    require(next(lines,None) is None,"extra output")
    data=dict(plan=plan,windows=rows,started=started,elapsed_ns=duration,
              stdout_sha256=sha256(proc.stdout).hexdigest())
    with (out/"trial.json").open("x",encoding="utf8",newline="\n") as stream:
        stream.write(json.dumps(data,sort_keys=True,separators=(",",":"))+"\n")
    print("Receipt",digest(out/"trial.json"))


if __name__=="__main__":
    collect(Path(sys.argv[1]).resolve())
