"""Exercise portable test families from the existing host plan during strict release replay."""
from hashlib import sha256
import json
from pathlib import Path
import re

import audit_cases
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


# Required in current runs only. Losing a method must fail even if another
# method takes its place and the advertised total stays the same.
QBLOCK_METHODS = {
    "test_qblock_verified.Verified."+name for name in (
        "test_frozen_module_is_isolated",
        "test_request_correlation_and_delivery",
        "test_timer_claim_is_independent",
        "test_con_train_requires_matched_ack_in_both_directions",
        "test_no_missing_changed_or_duplicate_window_member",
        "test_application_and_route_proofs",
        "test_profile_and_truncated_marker",
        "test_failure_preserves_first_excess_event_and_rejects_spurious_release_fields",
        "test_only_the_live_relay_and_interval",
        "test_protocol_refusal_preserves_evidence",
        "test_non_uploads_use_unique_tokens_and_readback",
    )
}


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
    capture=json.loads(path.read_bytes())["receipt"]
    original=capture["jobs"]
    existing.historical_interop(original["python-interop"],capture["source"]["suite"]["revision"])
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
        if name=="python-interop":
            prior.extend(sorted(QBLOCK_METHODS))
        modules,wanted=selection(cmd[5:],prior,HOST_ONLY.get(name,set()))
        yield name,SUITE/directory,modules,wanted
    require(seen==FAMILIES,"missing portable test job")


def verify(modules,wanted,summary):
    # A legitimate diagnostic (for example a zipfile warning) can end in
    # a standalone ok. Never let that obscure a failure or another method.
    require(not re.search(r"^[ \t]+\S+ \([\w.]+\) \.\.\. ",summary,re.M),"indented unittest result")
    headers=re.findall(r"^(\S+) \(([\w.]+)\) \.\.\. ([^\n]*)",summary,re.M)
    require(headers and all(method==name.rsplit(".",1)[-1] for method,name,_ in headers),
            "inconsistent unittest method")
    require(not any(audit_cases.contradictory(line) for line in summary.splitlines())
            and summary.splitlines().count("OK")==1,"contradictory unittest verdict")
    # A warning can split one result across lines. Do not accept a
    # second status, a nested test header or free text as a warning.
    chunks=re.split(r"^\S+ \([\w.]+\) \.\.\. ",summary,flags=re.M)
    for chunk in chunks[1:]:
        status=re.split(r"^[-=]{20,}",chunk,flags=re.M)[0].strip()
        if status!="ok":
            require(status.endswith("\nok") and re.search(r"\w+Warning: ",status)
                    and not re.search(r"\.\.\. |^\s*(ok|FAIL|ERROR|skipped|expected failure|unexpected success)\b",
                                      status[:-3],re.M),"ambiguous portable result")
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
        proc=run(directory,HERE/"audit_cases.py","--portable",name,*modules)
        verify_summary(proc.stderr)
        digest=verify(modules,wanted,proc.stderr)
        title=f"Portable {name} {len(modules)} modules {digest}"
        headers=[line for line in proc.stdout.splitlines() if line.startswith("Portable ")]
        require(headers==[title] and title==audit_cases.header(name,wanted),
                "different portable callbacks, results or plan")
        print(title,flush=True)
        print(next(line for line in proc.stderr.splitlines() if line.startswith("Ran ")),flush=True)
