"""Exercise portable test families from the existing host plan during strict release replay."""
from hashlib import sha256
import json
from pathlib import Path
import re

import existing
import run_existing
from replay import require

HERE=Path(__file__).resolve().parent
SUITE=HERE.parents[1]
# These whole modules stay in the prepared live host job, which has the
# platform, optional tools, git metadata or ESPHome environment they need.
HOST_ONLY={
    "python-benchmark":{"test_campaign","test_core_cost_probe","test_linux_cpu","test_linux_preflight",
                        "test_packet_trace","test_perf_sampling_probe","test_suite_process","test_windows_profile"},
    "python-qualification":{"test_host"},
    "python-esphome":{"test_configuration","test_libcoap_benchmark","test_lock_selection"},
}
FAMILIES={"python-"+name for name in ("interop","benchmark","qualification","esphome","security-profile")}


def selection(modules,prior,host):
    current=set(modules)
    require(len(modules)==len(current) and host<=current,"changed live host modules")
    required={name.split(".")[0] for name in prior}
    require(required<=current,"lost a recorded test module")
    chosen=tuple(sorted(current-host))
    wanted={name for name in prior if name.split(".")[0] in chosen}
    require(bool(chosen) and wanted,"empty portable test set")
    return chosen,wanted


def batches():
    path=HERE/"evidence/windows-20261211/extended/candidate-host-1.json"
    original=json.loads(path.read_bytes())["receipt"]["jobs"]
    seen=set()
    for name,directory,cmd in run_existing.plan(SUITE,preparation=False):
        if not name.startswith("python-"):
            continue
        require(name in FAMILIES-seen and directory=="tools/"+name[7:] and
                cmd[:5]==["python","-B","-m","unittest","-v"],"unknown host test job")
        seen.add(name)
        old=original[name]
        prior=old["passed"]+old["skipped"]+old["failed"]
        if name=="python-esphome":
            # The original process had an import error. Require the full
            # successful recheck, including the seven wire tests.
            repeat=HERE/"evidence/windows-20261211/extended/esphome-recheck-1.json"
            prior=json.loads(repeat.read_bytes())["result"]["passed"]
        modules,wanted=selection(cmd[5:],prior,HOST_ONLY.get(name,set()))
        yield name,SUITE/directory,modules,wanted
    require(seen==FAMILIES,"missing portable test job")


def verify(modules,wanted,summary):
    # A legitimate diagnostic (for example a zipfile warning) can end in
    # a standalone ok. Never let that obscure a failure or another method.
    headers=re.findall(r"^(\S+) \(([\w.]+)\) \.\.\. ([^\n]*)",summary,re.M)
    require(headers and all(method==name.rsplit(".",1)[-1] for method,name,_ in headers),
            "inconsistent unittest method")
    require(not re.search(r"(?:^| \.\.\. )(?:FAIL(?:ED)?|ERROR|skipped|expected failure|unexpected success)\b",
                          summary,re.M),"contradictory unittest verdict")
    result=existing.test_lists(summary,True)
    passed=result["passed"]
    require(not result["skipped"] and not result["failed"] and summary.strip().endswith("\nOK"),
            "non-passing portable module")
    require(len(set(passed))==len(passed) and wanted<=set(passed)
            and {name.split(".")[0] for name in passed}==set(modules),
            "missing, duplicate or empty test module")
    return sha256(json.dumps(sorted(passed),separators=(",",":")).encode()).hexdigest()


def execute(run,verify_summary):
    for name,directory,modules,wanted in batches():
        proc=run(directory,"-m","unittest","-v",*modules)
        verify_summary(proc.stderr)
        digest=verify(modules,wanted,proc.stderr)
        print("Portable",name,len(modules),"modules",digest,flush=True)
        print(next(line for line in proc.stderr.splitlines() if line.startswith("Ran ")),flush=True)
