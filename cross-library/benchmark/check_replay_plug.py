"""Independent check of the candidate's repeated CoAP#4 harness jobs."""
from hashlib import sha256
import json
from pathlib import Path
import sys
from collections import Counter

import existing
from replay import require

SUITE = "f5314ec3b9ac9aa43a30d04d57320c34fb3979da"
CORE = "da69b4973f02807067f0b7eb7ea4aca2ad68c89e"


def collect(root, app_exit):
    preparation = json.loads((root/"prepared.json").read_bytes())
    require(preparation["source"] == CORE and preparation["suite_source"] == SUITE, "wrong source")
    jobs = {}
    for name, status in (("engine", 0), ("app", app_exit)):
        path = root/(name+".log")
        raw = path.read_bytes()
        jobs[name] = dict(exit=status, log=sha256(raw).hexdigest(),
                          **existing.parse_log(name, raw.removeprefix(b"\xef\xbb\xbf"), status))
    return dict(core=CORE, suite=SUITE, jobs=jobs, lock=preparation["suite_locks"]["Cargo.lock"],
                initial="BLOCKED: working checkout needed Cargo.lock selection. Prepared with tools/prepare.py "
                        "--select-macro-locks against the candidate in an isolated local checkout.")


def digest(value):
    return sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest()


def verify(record):
    # Fresh existing-test runs replace only the comparison column. Always
    # check the archived rerun digest independently of its available counterpart.
    section = record["replay_plug"]
    require(digest(section) == "762d124930f70036fe7cc0f6fc6f4eb0dc5d4d7463c1f3c0c2d7854c1f1e8a71",
            "changed archived Plugtest rerun")
    if record["existing"]["schema"] == 1:
        require(digest(record["existing"]) == "0b9a3472dbf6d74aa2e1525236bc1906928b5ba1fce1806a420486c5d4c37f4a",
                "changed archived host results")
    jobs = section["jobs"]
    require(section["suite"] == SUITE and section["core"] == CORE and
            section["lock"] == "fd1fd2e52adbb36a9423fa40a0dea4c4cecbd71c43bd1e415933a1988dcc854b",
            "wrong candidate revision or prepared lock")
    current = existing.td_matrix(section)
    previous = existing.verify(record["existing"])
    def names(job):
        return Counter(job["passed"]+job["failed"]+job["skipped"])

    for name in ("engine", "app"):
        job = jobs[name]
        reference = record["existing"]["jobs"][name]
        if "blocked" in reference:
            continue
        require(names(job) == names(reference) and len(bytes.fromhex(job["log"])) == 32
                and job["exit"] == (101 if job["failed"] else 0)
                and sorted(job["skipped"]) == sorted(reference["skipped"]), "changed test roster or outcome")
    counts = Counter(x[0] for r in current if r["group"] != "6LoWPAN" for x in r["cells"][1:])
    return dict(matched=current == previous, appPass=counts["PASS"],
                appSkip=counts["NOT TESTED"], appFail=counts["FAIL"],
                enginePassed=sum(x["cells"][0][0] == "PASS" for x in current),
                tests={k: [len(v["passed"]), len(v["failed"])] for k, v in jobs.items()},
                failures=jobs["app"]["failed"]+jobs["engine"]["failed"])


def markdown(record, lines, table):
    c = verify(record)
    lines.extend(["### Candidate Plugtest rerun", "",
                  "Validation f5314ec, Coaptic da69b49. Initial App build BLOCKED by lockfile selection. "
                  "Rerun in an isolated checkout with the existing macro-lock preparation. "
                  "Engine Plugtests and block sweep use default features. App uses dtls,oscore. "
                  "See `replay_plug.jobs` for test names, failures, hashes, scenarios and directions. "
                  "Engine scenario grades come from group assertions. Smoke repetitions are excluded.", ""])
    table(lines, ["Engine scenarios passed", "App directions passed", "Skipped", "Failed", "Same TD outcomes"],
          [[c["enginePassed"], c["appPass"], c["appSkip"], c["appFail"], c["matched"]]])
    table(lines, ["Harness", "Test functions passed", "Failed", "Exceptions"],
          ([k, *v, ", ".join(record["replay_plug"]["jobs"][k]["failed"]) or "—"] for k, v in c["tests"].items()))


if __name__ == "__main__":
    c = verify(json.loads(Path(sys.argv[1]).read_bytes()))
    print("Candidate Plugtests", c["tests"], c["appPass"], "directions passed", c["appSkip"], "skipped.")
