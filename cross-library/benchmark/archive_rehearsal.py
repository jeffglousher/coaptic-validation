"""Replay only files from the current commit. Operator supplies a trusted checkout."""
import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tarfile
import tempfile

import audit_cases

ROOT = Path(__file__).resolve().parents[2]
ARCHIVES = "tools/benchmark/evidence"
INCLUDE = {"comprehensive-windows-20261022","current-windows-20261023"}
LIMIT = 188*1024*1024


# An independent allowlist catches missing generators as well as unexpected files.
PRIVATE_VIEWS = frozenset("""
boundary-trials.csv boundary-steps.csv boundary-packets.csv
source-blocks.csv combined-example.csv
wait-windows.csv wait-reads.csv wait-frames.csv wait-order.csv driver-inputs.csv
early-windows.csv early-samples.csv early-storage.csv early-preflights.csv early-comparisons.csv
group-windows.csv group-reads.csv group-order.csv group-storage.csv
obligations.csv related-slots.csv host-packets.csv
agreement.csv cap.csv clocks.csv codec.csv compact.csv conditional.csv contracts.csv
contrasts.csv counter.csv deadlines.csv directories.csv discovery.csv dtls.csv
earlier-methods.csv earlier-plug.csv earlier-uploads.csv echo.csv errata.csv
first-put-controls.csv first-put.csv host-labels.csv host-profiles.csv index.html
lan-groups.csv lan-monitor.csv lan-reads.csv lan-reboots.csv local-tests.csv local-units.csv
client-periods.csv client-slots.csv client-samples.csv
lifetime.csv lifetime-periods.csv lifetime-slots.csv
offset-cells.csv offset-ops.csv offset-rounds.csv offset-deltas.csv
rotation-windows.csv rotation-samples.csv rotation-controls.csv rotation-storage.csv rotation-preflights.csv
loopback-faults.csv loopback-packets.csv lowpan-steps.csv lowpan.csv matrix.json matrix.md
memory.csv methods.csv native.csv observe.csv october-builds.csv october.csv
optional-mapping.csv origin.csv paced.csv passages.csv probes.csv process-gaps.csv
process-uploads.csv process.csv protected.csv provider-exchanges.csv provider-samples.csv
providers.csv qloss.csv relay.csv release-files.csv repeats.csv requirements.csv responses.csv
retention-probes.csv retention.csv roles.csv search.csv separate.csv sequential-packets.csv
serial.csv storage.csv tls-errata.csv tls-passages.csv token-coverage.csv token-rechecks.csv
tokens.csv trials.csv windows.csv
""".split())


def check_views(views,digest):
    if type(views) is not dict or set(views)!=PRIVATE_VIEWS:
        keys=set(views) if type(views) is dict else set()
        raise ValueError(f"incomplete private replay, missing {sorted(PRIVATE_VIEWS-keys)}, extra {sorted(keys-PRIVATE_VIEWS)}")
    if views["matrix.json"]!=digest or any(type(h) is not str or not re.fullmatch("[0-9a-f]{64}",h)
                                          for h in views.values()):
        raise ValueError("invalid private replay digest")


def check_directory(folder,views,digest):
    check_views(views,digest)
    entries=list(folder.iterdir())
    if {p.name for p in entries}!=PRIVATE_VIEWS:
        raise ValueError("different output directory roster")
    for p in entries:
        attributes=getattr(p.lstat(),"st_file_attributes",0)
        if not p.is_file() or p.is_symlink() or attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise ValueError("expected regular private output")
        with p.open("rb") as stream:
            h=sha256()
            for part in iter(lambda:stream.read(1<<20),b""):
                h.update(part)
        if views[p.name]!=h.hexdigest():
            raise ValueError("private output digest mismatch "+p.name)


def receipt_pairs(pairs):
    if len(dict(pairs))!=len(pairs):
        raise ValueError("duplicate replay output")
    return dict(pairs)


def strict_result(lines, status, progress, jobs=None):
    expected = ("Replay succeeded. Suite " + progress["readiness"] +
                ". Coaptic qualification " + progress["qualification"] + ".")
    if (not lines or lines[-1] != expected or
            status != (0 if progress["readiness"] == "PASS" else 3)):
        return False
    if any(audit_cases.contradictory(line) for line in lines):
        return False
    checks = [line for line in lines if line.startswith(("Portable ", "Benchmark ", "Ran ", "Replay succeeded."))]
    jobs = audit_cases.schedule() if jobs is None else jobs
    if len(checks)!=len(jobs)*2+1:
        return False
    for index,(family,names) in enumerate(jobs.items()):
        title,result = checks[2*index:2*index+2]
        hit = re.fullmatch(r"Ran ([1-9]\d*) tests? in \d+\.\d+s",result)
        if title!=audit_cases.header(family,names) or not hit or int(hit[1])!=len(names):
            return False
    return True


def bound_launcher(base):
    name = Path(__file__)
    exported = (base/name.name).read_bytes().replace(b"\r\n",b"\n")
    if name.read_bytes().replace(b"\r\n",b"\n") != exported:
        raise ValueError("launcher differs from committed source")
    for filename in ("audit_cases.py","audit_modules.txt","audit_methods.txt","audit_release.py","portable_host.py"):
        if (base/filename).read_bytes().replace(b"\r\n",b"\n") != (name.parent/filename).read_bytes().replace(b"\r\n",b"\n"):
            raise ValueError("different test roster or reader "+filename)
    return sha256(exported).hexdigest()


def attach_history(tree, revision):
    # The Windows pin test asks Git to apply real checkout filters against
    # HEAD. Keep refs private, borrow local objects and check out no files.
    # A simultaneous branch move must not mix two source revisions.
    if any(key in os.environ for key in ("GIT_DIR", "GIT_COMMON_DIR", "GIT_WORK_TREE",
                                          "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY")):
        raise ValueError("run the rehearsal outside a Git override environment")
    subprocess.run(["git", "clone", "--quiet", "--no-checkout", "--no-tags",
                    "--shared", "--single-branch", "--template=", "--", str(ROOT), str(tree)],
                   check=True, timeout=45)
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=tree, text=True).strip()
    if head != revision:
        raise ValueError("export and local Git history disagree")
    return head


def rehearsal(stage, comparison=None):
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
        head = attach_history(tree, revision)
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
        launcher = bound_launcher(base)
        planned = audit_cases.schedule()
        env = dict(os.environ,PYTHONPATH=str(tree/"tools/interop"),
                   PYTHONDONTWRITEBYTECODE="1",PYTHONNOUSERSITE="1",PYTHONUTF8="1")
        print("Export",revision,entries,size,flush=True)
        proc = subprocess.run([sys.executable,"-B","audit_release.py","--require-ready"],
                              env=env,cwd=base,capture_output=True,text=True,encoding="utf8",timeout=480)
        summary = [line for line in proc.stdout.splitlines()
                   if line.startswith(("Ran ","Portable ","Benchmark ","Original obligations","Additional profiles","Replay succeeded."))]
        views = None
        if comparison:
            folder, digest = comparison
            check = subprocess.run([sys.executable, "-B", "replay_private.py", str(folder), digest],
                                   env=env, cwd=base, capture_output=True, text=True, encoding="utf8", timeout=90)
            if check.returncode:
                raise ValueError("private replay failed: "+check.stderr[-1200:])
            views = json.loads(check.stdout,object_pairs_hook=receipt_pairs)
            check_directory(folder,views,digest)
        final_head = subprocess.check_output(["git","rev-parse","HEAD"],cwd=tree,text=True).strip()
        progress = json.loads((base/"evidence/windows-20261211/extended/progress.json").read_bytes())
        verified = (head == final_head and launcher == bound_launcher(base)
                    and audit_cases.schedule()==planned
                    and strict_result(proc.stdout.splitlines(),proc.returncode,progress,planned)
                    and proc.stdout.strip().endswith(summary[-1]))
        report = dict(source=revision,git_head=head,git_head_final=final_head,launcher_sha256=launcher,
                      verified=verified,excluded=excluded,included_archives=sorted(INCLUDE),entries=entries,size=size,
                      status=proc.returncode,summary=summary,comparison=views,
                      verified_methods=planned if verified else None,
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
    if not verified:
        print(proc.stderr[-1800:],file=sys.stderr)
        return 1
    return proc.returncode


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("existing_private_stage", type=Path)
    parser.add_argument("--comparison", nargs=2, metavar=("FOLDER", "SHA256"),
                        help="Also reproduce each private view from the separately verified matrix")
    args = parser.parse_args()
    if args.comparison:
        args.comparison[0] = Path(args.comparison[0]).resolve(strict=True)
    sys.exit(rehearsal(args.existing_private_stage.resolve(strict=True), args.comparison))
