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
    require(doc["schema"] == "plug-current/2" and doc["collector"] == source(runner)
            and doc["inputs"] == dict(INPUTS, fixtures=existing.fixture_hashes())
            and doc["core"] == plan["core"] and doc["suite"] == plan["suite"]
            and doc["machine"] == "AMD64" and doc["system"] == "Windows-11-10.0.26300-SP0"
            and doc["rustc"].startswith("rustc 1.99.1 (58cf8f9c3 2026-10-13)\n")
            and doc["cargo"] == "cargo 1.99.1 (5f94df478 2026-08-27)"
            and doc["settings"] == existing.run_existing.SETTINGS, "wrong Plugtest setup")
    jobs = doc["jobs"]
    require(set(jobs) == set(doc["rebuild"]) == {"engine", "app"}, "missing Plugtest job")
    tests = {}
    for key, cwd, argv in runner.jobs():
        cmd = [arg.replace("units=23","units=29") for arg in argv]
        runner.verify_units(key, doc["rebuild"][key])
        runner.validate_job(key, jobs[key], cwd, cmd)
        j = jobs[key]
        tests[key] = dict(passed=len(j["passed"]), failed=j["failed"], exit=j["exit"])
    prior.span(doc, sum(item["elapsed_ns"] for item in jobs.values()))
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
    return dict(core=doc["core"], suite=doc["suite"], collector=COLLECTOR, tests=tests,
                counts=dict(enginePassed=sum(r["cells"][0][0]=="PASS" for r in rows),
                            appPass=counts["PASS"], appSkip=counts["NOT TESTED"], appFail=counts["FAIL"]),
                evidence=FILE, limits=LIMITS, policies=policies, differences=changes,
                previous=previous["core"], finished=doc["finished"])


def load(root, previous):
    raw = (root/FILE).read_bytes().replace(b"\r\n", b"\n")
    require(0 < len(raw) <= 128*1024 and sha256(raw).hexdigest() == SHA,
            "wrong candidate Plugtest receipt")
    return verify(json.loads(raw), previous)


def markdown(group):
    c = group["counts"]
    return ["## CoAP#4 on the upload recovery candidate", "", group["limits"], "",
            f"Core {group['core']}. Fixture {group['suite']}. Collector {group['collector']}.",
            f"[Both full jobs and their build identities]({FILE}).",
            "", f"Engine passed {group['tests']['engine']['passed']} functions. "
            f"App passed {group['tests']['app']['passed']} functions. "
            f"{c['enginePassed']} Engine scenarios passed. App directions include "
            f"{c['appPass']} passes, {c['appSkip']} skips and {c['appFail']} failures. "
            f"{len(group['differences'])} TD rows changed relative to {group['previous'][:7]}. "
            "The 29 6LoWPAN scenarios remain untested.", ""]
