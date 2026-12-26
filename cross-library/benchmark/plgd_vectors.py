"""Replay stock plgd OSCORE unit results. Discard all native diagnostic text."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
from time import perf_counter_ns


PACKAGE = "github.com/plgd-dev/go-coap/v3/net/oscore"
# In the pinned v3.9.2 source, context_test.go contains C.1-C.4 and
# protect_test.go contains C.5-C.8. Go lists C.2 before C.1.
TESTS = (
    ("TestRFC8613AppendixC1DerivationWithMasterSalt", "C.1.1",
     "Client with master salt. Sender and recipient key derivations and context common IV."),
    ("TestRFC8613AppendixC2DerivationAndNonce", "C.2.1",
     "Client without salt. Both key derivations, common IV and both nonces at Partial IV zero."),
    ("TestRFC8613AppendixC3DerivationWithIDContext", "C.3.1",
     "Client with ID Context. Both key derivations and context common IV."),
    ("TestRFC8613AppendixC4Encryption", "C.4",
     "Supplied plaintext and AAD. Client Seal checks Partial IV and ciphertext. Server Open checks plaintext."),
    ("TestRFC8613AppendixC5ProtectedRequest", "C.5",
     "Client ProtectRequest without salt. Check envelope, OSCORE option, outer host, hidden path and ciphertext."),
    ("TestRFC8613AppendixC6ProtectedRequestWithIDContext", "C.6",
     "Client ProtectRequest with ID Context. Check envelope, OSCORE option, outer host, hidden path and ciphertext."),
    ("TestRFC8613AppendixC7ProtectedResponse", "C.7",
     "Server response envelope, empty OSCORE option and ciphertext. Client checks code, payload and replay refusal."),
    ("TestRFC8613AppendixC8ProtectedResponseWithPartialIV", "C.8",
     "Server OSCORE option with Partial IV, ciphertext and next Partial IV. Client checks response code and payload."),
)
NAMES = tuple(name for name, _, _ in TESTS)
TIMEOUT = 120
POLICY = dict(
    schema="plgd-oscore-vectors/1", package=PACKAGE, timeout_seconds=TIMEOUT,
    rfc=["8613#appendix-"+section for _, section, _ in TESTS],
    requirement="Match the selected public RFC 8613 examples in the stock native OSCORE package.",
    procedure="Run eight named Go unit tests once without test-result caching. Require one serial "
              "run and one outcome per name, matching package outcome and process exit.",
    oracle="Upstream assertions plus ordered Go JSON events. Retain names, outcomes and durations only.",
    limits="Unit tests only. C.1-C.3 call deriveKey directly for client inputs. No server derivation "
           "grade. C.4 supplies AAD. C.7 and C.8 inject exchange state. Volatile sequences and replay "
           "state loss are enabled. No UDP, persistence, endpoint interoperability or speed grade.")


def command():
    return ["test", "-mod=readonly", "-p=1", "-count=1", "-json", "-run",
            "^("+"|".join(NAMES)+")$", PACKAGE]


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def commitment(events):
    return sha256(json.dumps(events, separators=(",", ":"), allow_nan=False).encode()).hexdigest()


def verify(job: dict) -> list[dict]:
    require(type(job) is dict and set(job) == {"args", "exit", "wall_ns", "events", "events_sha256"}
            and job["args"] == command() and type(job["exit"]) is int and job["exit"] in (0, 1)
            and type(job["wall_ns"]) is int and 0 < job["wall_ns"] <= TIMEOUT*10**9,
            "wrong Go invocation or duration")
    events = job["events"]
    require(type(events) is list and len(events) == 2*len(TESTS)+2
            and commitment(events) == job["events_sha256"]
            and events[0] == ["start", PACKAGE, "", None], "incomplete or changed events")

    def outcome(event):
        require(type(event) is list and len(event) == 4, "malformed test result")
        action, pkg, name, duration = event
        require(action in ("pass", "fail") and pkg == PACKAGE
                and type(duration) in (int, float) and 0 <= duration <= TIMEOUT, "invalid test result")
        return action, name, duration

    results = {}
    elapsed = 0
    for i in range(1, len(events)-1, 2):
        action, name, duration = outcome(events[i+1])
        require(name in NAMES and name not in results and events[i] == ["run", PACKAGE, name, None],
                "unknown, repeated or overlapping test")
        results[name] = action.upper()
        elapsed += duration
    action, name, duration = outcome(events[-1])
    require(name == "" and set(results) == set(NAMES)
            and (action == "pass") == all(v == "PASS" for v in results.values())
            and (action == "pass") == (job["exit"] == 0), "contradictory package result")
    # Go reports individual test times in hundredths of a second.
    require(elapsed <= duration + len(TESTS)*0.005 + 0.001
            and duration <= job["wall_ns"]/1e9 + 0.020, "impossible elapsed time")
    return [dict(id="plgd/oscore/"+name, rfc="8613#appendix-"+section,
                 status=results[name], scope=scope) for name, section, scope in TESTS]


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "duplicate Go JSON field")
    return obj


def collect(go: Path, module: Path, env: dict) -> dict:
    args = command()
    start = perf_counter_ns()
    proc = subprocess.run([str(go), *args], cwd=module, env=env, capture_output=True, timeout=TIMEOUT)
    wall = perf_counter_ns()-start
    require(not proc.stderr and 0 < len(proc.stdout) <= 1024**2 and proc.stdout.endswith(b"\n"),
            "unexpected Go diagnostics or incomplete stream")
    events, output = [], []
    for line in proc.stdout.splitlines():
        item = json.loads(line, object_pairs_hook=unique)
        require(type(item) is dict and item.get("Package") == PACKAGE
                and item.get("Test", "") in ("", *NAMES)
                and set(item) <= {"Time", "Action", "Package", "Test", "Elapsed", "Output"},
                "unexpected package, test or field")
        action = item.get("Action")
        if action == "output":
            require(type(item.get("Output")) is str and "Elapsed" not in item, "bad test output")
            output.append(item["Output"])
        else:
            require("Output" not in item, "unexpected diagnostic")
            events.append([action, item["Package"], item.get("Test", ""), item.get("Elapsed")])
    logs = "".join(output)
    require("(cached)" not in logs and "--- SKIP:" not in logs, "cached or skipped test")
    job = dict(args=args, exit=proc.returncode, wall_ns=wall, events=events,
               events_sha256=commitment(events))
    verify(job)
    return job
