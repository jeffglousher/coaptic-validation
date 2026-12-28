"""Replay the archived five-peer UDP schedule against separate source files.

No archive URL or embedded command is followed. Only caller-specified local
inputs and named files under the rebuild directory are read. This checks
consistency, not authorship, a new build, or a new endpoint execution.
"""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path, PureWindowsPath
import re

from release_inventory import STACKS, replay_m_failure
from replay import replay_pass, replay_receipt, require


CLEAN = "Clean rebuild"
ATTEMPTS = {CLEAN, "Initial attempt", "Five stacks"}
MANIFESTS = {"aiocoap", "rust", "go", "libcoap", "plan"}
SCOPE = ("The reader matched recorded image hashes across manifests and receipts. It did not hash executable files. "
         "It replayed the saved clean UDP exchanges and local known-answer outputs. "
         "This does not rebuild binaries, authenticate captures, verify other profiles or qualify a product.")


def same(left, right):
    def encode(value):
        return json.dumps(value, sort_keys=True, allow_nan=False)
    return encode(left) == encode(right)


def source_matches(path, digest):
    lf = path.read_bytes().replace(b"\r\n", b"\n")
    return digest in (sha256(lf).hexdigest(), sha256(lf.replace(b"\n", b"\r\n")).hexdigest())


def check_commands(peers):
    # This archive records the Windows fixture names. Never execute a recorded command.
    commands = {"coaptic": ("coaptic-udp.exe",), "coap-rs": ("coap-rs-peer.exe",),
                "go-coap": ("common-coap.exe",), "libcoap": ("common-libcoap.exe",),
                "aiocoap": ("python.exe", "aiocoap_peer.py")}
    sources = {"coaptic": "coaptic-udp/src/main.rs", "coap-rs": "coap-rs-peer/src/main.rs",
               "aiocoap": "aiocoap_peer.py"}
    directory = Path(__file__).resolve().parent.parent / "peers"
    for name, expected in commands.items():
        peer = peers[name]
        command = peer["command"]
        require(type(command) is list and all(type(arg) is str for arg in command)
                and tuple(PureWindowsPath(arg).name.lower() for arg in command) == expected,
                "wrong adapter command")
        require(peer["bundled_adapter"] is (name in sources), "wrong adapter type")
        if name in sources:
            require(source_matches(directory / sources[name], peer.get("bundled_adapter_source_sha256")),
                    "wrong bundled adapter source")


def checked_catalog(clean):
    """Use the reader's policy, with the five named endpoints from this schedule."""
    here = Path(__file__).resolve().parent
    for name in ("cases.json", "capabilities.json", "discovery.py"):
        require(source_matches(here / name, clean["input_sha256"][name]), "different replay policy")
    catalog = json.loads((here / "cases.json").read_bytes())
    inventory = json.loads((here / "capabilities.json").read_bytes())
    require(all(same(clean[k], catalog[k]) for k in ("schema", "profile", "cases"))
            and same(clean["standards"], inventory["standards"]), "different catalog")
    peers = clean["implementations"]
    require(set(peers) == set(STACKS), "wrong native roster")
    entries = {r["id"]: r for r in inventory["implementations"]}
    for name, impl in peers.items():
        require(all(same(impl[k], v) for k, v in entries[name].items()), "changed capability")
    cases = {case["id"]: case for case in catalog["cases"]}
    require(len(cases) == len(catalog["cases"]) == 30, "unexpected case roster")
    return cases


def schedule(cases):
    expected = set()
    for name, case in cases.items():
        for actor in STACKS:
            role = case["role"]
            if role == "pair":
                expected.update((name, role, actor, server) for server in STACKS if server != actor)
            else:
                for side in ("client", "server") if role == "both" else (role,):
                    expected.add((name, side, actor, ""))
    return expected


def check_history(register, matrix):
    old = matrix["historical"]
    common = matrix["common"]
    require(matrix["schema"] == "private-coap-view/58"
            and old["versions"] == register["versions"]
            and set(common) == set(register["images"]) == ATTEMPTS
            and all(register["revisions"][k] == old["archive_" + k] for k in ("suite", "core")),
            "different source roster")
    rows = register["rows"]
    require(len(old["rows"]) >= len(rows) and all(
        r["scheduled"] is (i < len(rows)) for i, r in enumerate(old["rows"])), "missing scheduled position")
    for key, run in common.items():
        require(same(run["images"], register["images"][key])
                and len(run["rows"]) == len(rows), "different attempt images or length")
    for i, row in enumerate(rows):
        cell, prior = row["cell"], old["rows"][i]
        require(cell["historical"] == f"#/historical/rows/{i}"
                and all(cell[k] == prior[k] for k in ("case", "role", "actor", "server"))
                and cell["expected"] == prior["requirement"] and cell["original"] == prior["status"]
                and row["obligation"] == prior["obligation"] and same(row["trials"], prior["trials"]),
                "different historical position or observation")
        for name, run in common.items():
            attempt = row["attempts"][name]
            fields = ("index", "case", "role", "actor", "server", "status", "reason", "datagrams", "loss")
            require(same(run["rows"][i], {k: attempt[k] for k in fields}), "changed matrix attempt")


def check_build(run, clean, start, reports):
    plan = run["plan"]
    require(same(start["before"], plan) and re.fullmatch(r"[a-f0-9]{64}", start["launcher"])
            and run["generated"] == clean["generated_utc"], "changed launch record")
    for name, field, key in (("suite", "suite_checkout", "commit"), ("core", "coaptic_checkout", "candidate_commit")):
        commit = plan[name]
        require(re.fullmatch(r"[a-f0-9]{40}", commit) and reports["plan"][name] == commit
                and clean[field] == {key: commit, "dirty": False} and clean[field]["dirty"] is False,
                "unbound or dirty rebuild revision")
    images = plan["images"]
    require(set(images) == set(plan["versions"]) == set(run["images"]) == set(clean["implementations"]) == set(STACKS)
            and len(set(images.values())) == len(STACKS), "incomplete or repeated build image")
    for name, cargo in (("coaptic", "coaptic-udp"), ("coap-rs", "coap-rs-peer")):
        artifact = reports["rust"]["records"][cargo]
        require(artifact["fresh"] is False and artifact["sha256"] == images[name], "different Rust build")
    for name, report in (("libcoap", "libcoap"), ("go-coap", "go")):
        require(reports[report]["sha256"] == images[name] == clean["implementations"][name]["adapter_artifact_sha256"],
                "different native build")
    python = reports["aiocoap"]
    require(python["sha256"] == run["wheel"] and python["version"] == plan["versions"]["aiocoap"]
            and python["package"] == plan["package"] and re.fullmatch(r"[a-f0-9]{64}", python["package"])
            and len({images["aiocoap"], python["package"], run["wheel"]}) == 3,
            "wrong aiocoap package, wheel or interpreter")
    check_commands(clean["implementations"])
    challenges = set()
    for name, peer in clean["implementations"].items():
        profile = run["images"][name]
        require(peer["adapter"] == "READY" and peer["configuration"] == profile["configuration"]
                and peer["version"] == profile["version"] == plan["versions"][name].removeprefix("libcoap ")
                and peer["observed_version"] == peer["expected_version"] == plan["versions"][name]
                and images[name] == profile["sha256"] == peer["executable_sha256"], "different executed profile")
        control = peer["receipt_control"]
        replay_receipt(control)
        challenge = control["observed"]["challenge"]
        require(challenge not in challenges, "reused receipt challenge")
        challenges.add(challenge)


def check_result(case, row, attempt, seen):
    pair = row["role"] == "pair"
    require(("client" in row) == ("server" in row) == pair and ("implementation" in row) != pair
            and row.get("client", row.get("implementation")) == attempt["actor"]
            and row.get("server", "") == attempt["server"]
            and all(row[k] == attempt[k] for k in ("case", "role", "status", "reason")),
            "clean result does not match attempt")
    require((row["status"] == "PASS") == (row["reason"] == "Observed the declared acceptance criteria."),
            "clean reason contradicts status")
    observed = row.get("observed", {})
    packets = observed.get("datagrams", [])
    require(type(packets) is list and len(packets) == attempt["datagrams"], "changed datagram count")
    if packets:
        # Deterministic fixtures may share bytes. Compare both sockets and the entire ordered trace.
        trace = tuple(tuple(p[k] for k in ("local_port", "peer_port", "direction", "hex")) for p in packets)
        require(trace not in seen, "reused full exchange")
        seen.add(trace)
    loss = row["case"].endswith("-LOSS")
    if row["status"] == "PASS":
        replay_pass(case, row)
        require(attempt["loss"] == ("injected" if loss else None), "missing drop")
        return "UDP replay" if packets else "Vector replay"
    if row["status"] == "FAIL":
        replay_m_failure(case, row)
        require(attempt["loss"] == ("not reached" if loss else None)
                and not {"request_retry_ms", "dropped_request", "fault"} & observed.keys(),
                "failure preceded planned loss")
        return "Block2 failure replay"
    require(not packets and attempt["loss"] is None, "unreviewed packet outcome")
    if row["status"] == "BLOCKED":
        require(case["kind"] == "oscore-c1" and observed["vector"] == "RFC 8613 Appendix C.1"
                and type(observed["exit"]) is int and observed["exit"] == 77,
                "unrecognized blocked result")
    else:
        require(row["status"] == "NOT TESTED" and not observed, "unexpected untested result")
    return "Record only"


def verify(register, matrix_path, rebuild, load):
    """Walk only fixed filenames. Every file must agree with a previously pinned digest."""
    matrix_pin = register["sources"]["matrix"]
    matrix = load(matrix_path, matrix_pin)
    check_history(register, matrix)
    run = matrix["common"][CLEAN]
    finish = load(rebuild / "end.json", run["receipt"])
    require(same(finish, run["finish"]) and finish["results"] == matrix["links"][CLEAN]["sha256"],
            "wrong result binding")
    start = load(rebuild / "start.json", finish["start"])
    require(set(run["plan"]["manifests"]) == MANIFESTS, "wrong manifest roster")
    reports = {k: load(rebuild / (k + ".json"), run["plan"]["manifests"][k]) for k in MANIFESTS}
    clean = load(rebuild / "common-native" / "results.json", finish["results"])
    cases = checked_catalog(clean)
    check_build(run, clean, start, reports)
    expected = schedule(cases)
    require(len(expected) == 370 == len(register["rows"]) == len(clean["results"]), "wrong native schedule")
    seen = set()
    checks = []
    for entry, row in zip(register["rows"], clean["results"], strict=True):
        attempt = entry["attempts"][CLEAN]
        key = tuple(attempt[k] for k in ("case", "role", "actor", "server"))
        require(key in expected, "duplicate or unknown native position")
        expected.remove(key)
        result = check_result(cases[row["case"]], row, attempt, seen)
        raw = json.dumps(row, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
        checks.append(dict(index=attempt["index"], outcome=result, row_sha256=sha256(raw.encode()).hexdigest()))
    require(not expected, "incomplete native schedule")
    return dict(scope=SCOPE, matrix=matrix_pin, results=finish["results"], finish=run["receipt"],
                start=finish["start"], manifests=run["plan"]["manifests"], launcher=start["launcher"],
                suite=run["plan"]["suite"], core=run["plan"]["core"], package=run["plan"]["package"],
                wheel=run["wheel"], checks=checks, counts=dict(Counter(c["outcome"] for c in checks)))
