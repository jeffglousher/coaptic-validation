"""Replay original Engine and App test jobs on the Block1 recovery build."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path

import existing
import plug_current as runner
import plug_recovery as capture
import plug_report as prior
from replay import require


COLLECTOR = "caa788e39ab34fd3f7ba07ffffb8321fab5b562c"
FILE = "plug-472b188.json"
SHA = "a9a10f20a3226cb43579ce6d35c60787e7e242b2b53db8f2d844e7cfd5c2b680"
INPUTS = dict(prior.INPUTS, core="921f87f70eb2e9817882ea4945b432fda3b970896ab5815e0bbe9da04611c9b2", report="5ea3a37398687e944d3498c2e956418e3005e96734692010c6eca88308b81512")
LIMITS = ("In-memory Engine groups and Windows loopback App directions. The App comparison uses "
          "coap-rs 0.28.1 and a shared DTLS bridge. A policy check cannot upgrade a skipped "
          "direction. No device, certification or performance grade.")


def source(module):
    return sha256(Path(module.__file__).read_bytes().replace(b"\r\n",b"\n")).hexdigest()


def verify(record, previous):
    plan, doc = record["plan"], record["run"]
    require(plan == dict(source=COLLECTOR, helper=capture.HELPER, driver=source(capture),
                         core=capture.CORE, suite=runner.rust.BASE, flags=capture.FLAGS,
                         checkout_bytes=745183048), "wrong collector or helper")
    return evaluate(doc, previous, plan, INPUTS, FILE, runner.validate_job)


def app_consistency(job):
    # The pinned green reference lists each target's tests contiguously.
    # A run-wide total cannot say which executable recorded a failure.
    raw = (Path(__file__).parent/"evidence/windows-20261211/extended"/FILE).read_bytes().replace(b"\r\n",b"\n")
    require(sha256(raw).hexdigest() == SHA, "changed reference roster")
    roster = json.loads(raw)["run"]["jobs"]["app"]["passed"]
    require(len(set(roster)) == len(roster) == 94, "wrong reference App targets")
    units = []
    start = 0
    for count in (70,0,0,23,1,0):
        target = set(roster[start:start+count])
        units.append({state:sum(test in target for test in job[state])
                      for state in ("passed","failed","skipped")})
        start += count
    require(job["units"] == units, "App per-target results")
    for mode in ("ordinary","gcm"):
        name = f"dtls::record_policy::dtls_record_policy_{mode}_wrong_key_refusal_and_fresh_recovery"
        require(name in job["passed"], "policy report contradicts App test")
    smoke = [row for row in job["pairs"] if row[0] == "CORE_01"]
    require(len(smoke) == 3 and ("td_core_01_pcap_green" in job["passed"]) ==
            all(row[3] == "PASS" for row in smoke), "smoke test contradicts directed results")


def evaluate(doc, previous, plan, inputs, evidence, validate):
    require(doc["schema"] == "plug-current/2" and doc["collector"] == source(runner)
            and doc["inputs"] == dict(inputs, fixtures=existing.fixture_hashes())
            and doc["core"] == plan["core"] and doc["suite"] == plan["suite"]
            and doc["machine"] == "AMD64" and doc["system"] == "Windows-11-10.0.26300-SP0"
            and doc["rustc"].startswith("rustc 1.99.1 (58cf8f9c3 2026-10-13)\n")
            and doc["cargo"] == "cargo 1.99.1 (5f94df478 2026-08-27)"
            and doc["settings"] == existing.run_existing.SETTINGS, "wrong Plugtest setup")
    jobs = doc["jobs"]
    require(set(jobs) == set(doc["rebuild"]) == {"engine", "app"}, "missing Plugtest job")
    tests = {}
    for key, cwd, argv in runner.jobs():
        require(argv[3:3+len(runner.FLAGS)] == runner.FLAGS, "unrecognized Plugtest command")
        cmd = [*argv[:3], *plan["flags"], *argv[3+len(runner.FLAGS):]]
        runner.verify_units(key, doc["rebuild"][key])
        validate(key, jobs[key], cwd, cmd)
        j = jobs[key]
        tests[key] = dict(passed=len(j["passed"]), failed=j["failed"], exit=j["exit"])
    prior.span(doc, sum(item["elapsed_ns"] for item in jobs.values()))
    app_consistency(jobs["app"])
    policies = prior.policies(doc["record_policy"])
    require(sum(sum(p["elapsed"]) for p in policies)*1_000_000 <= jobs["app"]["elapsed_ns"],
            "impossible policy interval")
    rows = existing.td_matrix(doc)
    require(len(rows) == len(previous["rows"]) == 88 and
            [r["id"] for r in rows] == [r["id"] for r in previous["rows"]] and
            tuple(previous["pairs"]) == tuple(existing.PAIRS), "different TD population")
    # Share the archived descriptors only after reconstructing and comparing
    # every observation. Store changed cells separately, keyed by TD name.
    changes = {}
    for row, older in zip(rows, previous["rows"], strict=True):
        require(dict(row, cells=[]) == dict(older, cells=[]), "different TD definition")
        if row["cells"] != older["cells"]:
            changes[row["id"]] = row["cells"]
    counts = Counter(status for r in rows if r["group"] != "6LoWPAN" for status, _ in r["cells"][1:])
    return dict(core=doc["core"], suite=doc["suite"], collector=plan["source"], tests=tests,
                counts=dict(enginePassed=sum(r["cells"][0][0]=="PASS" for r in rows),
                            appPass=counts["PASS"], appSkip=counts["NOT TESTED"], appFail=counts["FAIL"]),
                evidence=evidence, limits=LIMITS, policies=policies, differences=changes,
                previous=previous["core"], finished=doc["finished"])


def load(root, previous):
    raw = (root/FILE).read_bytes().replace(b"\r\n", b"\n")
    require(0 < len(raw) <= 128*1024 and sha256(raw).hexdigest() == SHA,
            "wrong candidate Plugtest receipt")
    return verify(json.loads(raw), previous)


def markdown(group, title="CoAP#4 on the upload recovery candidate"):
    c = group["counts"]
    return ["## "+title, "", group["limits"], "",
            f"Core {group['core']}. Fixture {group['suite']}. Collector {group['collector']}.",
            f"[Both full jobs and their build identities]({group['evidence']}).",
            "", f"Engine passed {group['tests']['engine']['passed']} functions. "
            f"App passed {group['tests']['app']['passed']} functions. "
            f"{c['enginePassed']} Engine scenarios passed. App directions include "
            f"{c['appPass']} passes, {c['appSkip']} skips and {c['appFail']} failures. "
            f"{len(group['differences'])} TD rows changed relative to {group['previous'][:7]}. "
            "The 29 6LoWPAN scenarios remain untested.", ""]
