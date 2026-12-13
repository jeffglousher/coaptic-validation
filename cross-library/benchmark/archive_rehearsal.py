"""Replay only files from the current commit. Operator supplies a trusted checkout."""
import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[2]
ARCHIVES = "tools/benchmark/evidence"
INCLUDE = {"comprehensive-windows-20261022","current-windows-20261023"}
LIMIT = 168*1024*1024


def rehearsal(stage):
    revision = subprocess.check_output(["git","rev-parse","HEAD"],cwd=ROOT,text=True).strip()
    target = stage / ("rehearsal-"+revision[:12]+".json")
    if target.exists():
        raise FileExistsError(target)
    names = subprocess.check_output(["git","ls-tree","-z","--name-only",revision+":"+ARCHIVES],
                                    cwd=ROOT).decode("utf8").rstrip("\0").split("\0")
    if not INCLUDE.issubset(names):
        raise ValueError("missing historical benchmark dependency")
    excluded = [ARCHIVES+"/"+name for name in names if name not in INCLUDE]
    exclusions = [":(exclude,literal)"+name for name in excluded]
    with tempfile.TemporaryDirectory(prefix="audit-export-",dir=stage) as tmp:
        tree = Path(tmp)
        size = entries = 0
        with subprocess.Popen(["git","archive","--format=tar",revision,"--",".",*exclusions],
                              cwd=ROOT,stdout=subprocess.PIPE) as source:
            try:
                with tarfile.open(fileobj=source.stdout,mode="r|") as tar:
                    for member in tar:
                        entries += 1
                        size += member.size
                        if (size > LIMIT or entries > 10000 or not (member.isfile() or member.isdir())):
                            raise ValueError("export outside rehearsal budget")
                        tar.extract(member,tree,filter="data")
                source.stdout.read()
            except BaseException:
                source.kill()
                raise
            if source.wait():
                raise RuntimeError("git archive failed")
        base = tree/"cross-library/benchmark"
        env = dict(os.environ,PYTHONPATH=str(tree/"tools/interop"),
                   PYTHONDONTWRITEBYTECODE="1",PYTHONNOUSERSITE="1",PYTHONUTF8="1")
        print("Export",revision,entries,size,flush=True)
        proc = subprocess.run([sys.executable,"-B","audit_release.py","--require-ready"],
                              env=env,cwd=base,capture_output=True,text=True,encoding="utf8",timeout=480)
        summary = [line for line in proc.stdout.splitlines()
                   if line.startswith(("Ran ","Portable ","Original obligations","Additional profiles","Replay succeeded."))]
        report = dict(source=revision,excluded=excluded,included_archives=sorted(INCLUDE),entries=entries,size=size,
                      status=proc.returncode,summary=summary,
                      tests=sum(map(int,re.findall(r"(?m)^Ran (\d+) tests?",proc.stdout))),
                      finished=datetime.now(timezone.utc).isoformat(),
                      python=sys.version,python_sha256=sha256(Path(sys.executable).read_bytes()).hexdigest(),
                      stdout_sha256=sha256(proc.stdout.encode()).hexdigest(),
                      stderr_sha256=sha256(proc.stderr.encode()).hexdigest(),
                      progress_sha256=sha256((base/"evidence/windows-20261211/extended/progress.json").read_bytes()
                                             .replace(b"\r\n",b"\n")).hexdigest())
    with target.open("x",encoding="utf8",newline="\n") as stream:
        json.dump(report,stream,indent=2)
        stream.write("\n")
    print(target,*summary,sep="\n")
    if proc.returncode not in (0,3) or "Replay succeeded." not in proc.stdout:
        print(proc.stderr[-1800:],file=sys.stderr)
        return 1
    return proc.returncode


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("existing_private_stage", type=Path)
    args = parser.parse_args()
    sys.exit(rehearsal(args.existing_private_stage.resolve(strict=True)))
