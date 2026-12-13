"""Rerun the original CoAP#4 jobs on the exact Block1 recovery candidate."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

import plug_current as runner
from plug_current import rust

CORE = "472b188423d3aec5b510cfb6684d13092f706a49"
HERE = Path(__file__).resolve().parent
SUITE = HERE.parents[1]
HELPER = "4b8c3912806b3c1591ba3cb403bff77ad309c3fe5756f87c20b7a6f8f0174262"
BUDGET = 768*1024*1024
FLAGS = [x.replace("units=23", "units=29") for x in runner.FLAGS]


def git(root, *args):
    return subprocess.check_output(["git", "-C", root, *args], text=True).strip()


def identity():
    rust.check(not git(SUITE, "status", "--porcelain"), "collector checkout changed")
    path = subprocess.check_output(["python3", "-B", "-c",
                                    "import sys;print(sys.executable)"], text=True).strip()
    rust.check(rust.digest(Path(path)) == HELPER and
               subprocess.check_output(["python3", "--version"], text=True).strip() == "Python 3.14.4",
               "python3 must select the verified helper")
    return dict(source=git(SUITE, "rev-parse", "HEAD"), helper=HELPER,
                driver=sha256(Path(__file__).read_bytes().replace(b"\r\n", b"\n")).hexdigest(),
                core=CORE, suite=rust.BASE, flags=FLAGS)


def clone(source, revision, dest):
    # Shared Git objects only. All working files and lock writes are private.
    subprocess.run(["git", "clone", "--quiet", "--shared", "--no-checkout", "--config",
                    "core.autocrlf=false", source, dest], check=True, timeout=90)
    git(dest, "switch", "--quiet", "--detach", revision)
    rust.check(git(dest, "rev-parse", "HEAD") == revision and not git(dest, "status", "--porcelain"),
               "unprepared tree not clean")


def capture(base, core, out):
    proof = identity()
    rust.check(not out.exists() and out.parent.is_dir() and
               all(not out.is_relative_to(p) for p in (base, core, SUITE)), "fresh private output")
    size = 0
    for repo, revision in ((base, rust.BASE), (core, CORE)):
        records = git(repo, "ls-tree", "-rl", revision)
        size += sum(int(line.split()[3]) for line in records.splitlines() if " blob " in line)
    rust.check(size < BUDGET and shutil.disk_usage(out.parent).free > 2*BUDGET, "checkout budget")
    out.mkdir()
    save = runner.existing.run_existing.save
    save(out/"plan.json", dict(**proof, checkout_bytes=size))
    # Keep the previous prepared lock set intact. Require every tracked
    # file for the original provenance checks, including the dated archives.
    with tempfile.TemporaryDirectory(dir=out, prefix="src-") as temp:
        tree = Path(temp)/"validation"
        clone(base, rust.BASE, tree)
        clone(core, CORE, tree/"coaptic")
        report = out/"prepared.json"
        subprocess.run([sys.executable, "-B", "tools/prepare.py", "--select-macro-locks",
                        "--expected-revision", CORE, "--output", report],
                       cwd=tree, stdout=subprocess.DEVNULL, check=True, timeout=180)
        # The archived runner is immutable. Configure it only in this
        # standalone process. Force both selected packages to rebuild.
        runner.CORE = CORE
        runner.FLAGS = FLAGS
        code = runner.collect(tree, report, out/"host")
        rust.check(identity() == proof, "collector changed")
        rec = json.loads((out/"host/plug-current.json").read_bytes())
        for name, cwd, cmd in runner.jobs():
            if "blocked" not in rec["jobs"][name]:
                runner.validate_job(name, rec["jobs"][name], cwd, cmd)
        save(out/"recovery.json", dict(plan=dict(**proof, checkout_bytes=size), run=rec))
    return code


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("validation_repo", "coaptic_repo", "new_output"):
        parser.add_argument(field, type=Path)
    args = parser.parse_args()
    sys.exit(capture(args.validation_repo.resolve(), args.coaptic_repo.resolve(),
                     args.new_output.resolve()))
