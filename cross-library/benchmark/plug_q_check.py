"""Re-run both original CoAP#4 jobs with the new outgoing Q-Block regression."""
from hashlib import sha256
import json
from pathlib import Path
import sys

import plug_recovery as base
from plug_recovery import runner, rust

CORE = "1e43e5129076c8dc650d0ac5868d9eacc092ea2b"
GUARD = "outgoing_q_rejects_incoming_writes_without_mutating_the_window"
FLAGS = [arg.replace("units=29", "units=31") for arg in base.FLAGS]
PRIOR = Path(__file__).parent / "evidence/windows-20261211/extended/plug-472b188.json"
VALIDATE = runner.validate_job
IDENTITY = base.identity


def identity():
    return dict(IDENTITY(), extension=sha256(Path(__file__).read_bytes().replace(b"\r\n",b"\n")).hexdigest(),
                extra_engine_case=GUARD)


def validate(name, job, cwd, command):
    if name == "app":
        return VALIDATE(name, job, cwd, command)
    rust.check(name == "engine", "unknown Plugtest role")
    runner.existing.validate_job(name, job, cwd, command)
    raw = PRIOR.read_bytes().replace(b"\r\n", b"\n")
    rust.check(sha256(raw).hexdigest() == "a9a10f20a3226cb43579ce6d35c60787e7e242b2b53db8f2d844e7cfd5c2b680",
               "changed comparison roster")
    previous = json.loads(raw)["run"]["jobs"]["engine"]
    rust.check(previous["units"] == [dict(passed=n, failed=0, skipped=0) for n in (12,8)]
               and not previous["skipped"] and not previous["failed"], "wrong earlier jobs")
    sweep = set(previous["passed"][:12]) | {GUARD}
    plug = set(previous["passed"][12:])
    rust.check(len(sweep) == 13 and len(plug) == 8 and not sweep & plug and not job["skipped"]
               and set(job["passed"] + job["failed"]) == sweep | plug
               and job["exit"] == (101 if job["failed"] else 0), "wrong Engine roster")
    # Bind each outcome to its own executable. Total counts alone permit
    # a failure to move from one executable to the other.
    states = ("passed","failed","skipped")
    expected = [{key:sum(t in tests for t in job[key]) for key in states} for tests in (sweep,plug)]
    rust.check(len(job["units"]) == len(expected) and job["units"] == expected
               and all(type(n) is int for unit in job["units"] for n in unit.values()),
               "Engine per-target results")


if __name__ == "__main__":
    # Configure the frozen collector only in this one-use acquisition process.
    base.CORE = CORE
    base.FLAGS = FLAGS
    base.identity = identity
    runner.validate_job = validate
    sys.exit(base.capture(*(Path(p).resolve() for p in sys.argv[1:])))
