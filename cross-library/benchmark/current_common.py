"""Replay a complete, directed five-stack benchmark.py campaign on this host.

The native images are identified by hash. Only Coaptic's server also has a
matching build transcript. This view never ranks or upgrades the older runs.
"""
from collections import Counter
import json
from hashlib import sha256
import subprocess
from pathlib import Path
import re

import benchmark as b
import common_gate
import common_replay
import replay
from replay import require
from report import render
import scope_gate

SOURCES = {"coaptic": "coaptic-udp/src/main.rs", "coap-rs": "coap-rs-peer/src/main.rs",
           "aiocoap": "aiocoap_peer.py"}
ABSENT = {"go-coap": "go-coap UDP adapter has no OSCORE context",
          "libcoap": "common-libcoap has no OSCORE derivation adapter"}


def slot(row):
    if row["role"] == "pair":
        require("implementation" not in row, "mixed role")
        return row["case"], "pair", row["client"], row["server"]
    require("client" not in row and "server" not in row, "mixed role")
    return row["case"], row["role"], row["implementation"], ""


def population(rows):
    expected = {s[:4] for s in scope_gate.population() if s[-1]}
    require(len(rows) == len(expected) == 370 and {slot(r) for r in rows} == expected,
            "incomplete or duplicate five-stack schedule")


def check_row(row, rule):
    case, role, actor, server = slot(row)
    require(case == rule["id"], "wrong case")
    if row["status"] == "BLOCKED" and case == "S-OSCORE-KAT" and actor in ABSENT:
        msg = ABSENT[actor]
        obs = row["observed"]
        require(row["reason"] == "OSCORE adapter prerequisites unavailable: "+msg
                and type(obs["elapsed_ms"]) is int and 0 < obs["elapsed_ms"] <= 600000
                and obs == dict(datagrams=[], vector="RFC 8613 Appendix C.1", exit=77,
                                stdout="", stderr=msg, elapsed_ms=obs["elapsed_ms"]),
                "wrong adapter prerequisite")
    elif row["status"] == "BLOCKED" and (server or (actor if role == "server" else "")) == "aiocoap":
        require(not rule.get("pending") and
                re.fullmatch(r"\[WinError 32\] The process cannot access the file because it is being used "
                             r"by another process: '.+\\\\coap-benchmark-[a-z0-9_]{8}\\\\stdout'", row["reason"]),
                "unidentified server lock")
    else:
        if case == "S-OSCORE-KAT" and actor in ABSENT:
            require(row["status"] != "NOT TESTED", "missing external adapter trial")
        common_replay.checked(row, rule, repeat=True)
        if row["status"] == "FAIL":
            packets = row["observed"]["datagrams"]
            common_gate.plain_packets(dict(datagrams=packets[:-1]), rule["path"], role)
    obs = row.get("observed", {})
    return dict(case=case, role=role, actor=actor, server=server, status=row["status"],
                reason=row["reason"], datagrams=len(obs.get("datagrams", [])),
                loss=("injected" if "fault" in obs else "not reached") if case in common_replay.LOSS else None)


def identity(inventory, coaptic_sha):
    require(inventory.keys() == scope_gate.VERSIONS.keys(), "wrong five endpoints")
    hashes, challenges, images = set(), set(), {}
    names = {"coaptic": "coaptic-udp", "go-coap": "common-coap", "coap-rs": "coap-rs-peer",
             "libcoap": "common-libcoap"}
    for actor, version in scope_gate.VERSIONS.items():
        impl = inventory[actor]
        expected = "libcoap "+version if actor == "libcoap" else version
        require(impl["id"] == actor and impl["adapter"] == "READY" and
                impl["observed_version"] == impl["expected_version"] == expected
                and impl["bundled_adapter"] is (actor in SOURCES), "different endpoint or adapter")
        command = impl["command"]
        program = Path(command[0])
        digest = impl["executable_sha256"]
        require(program.is_absolute() and b.digest(program) == digest and
                len(command) == (2 if actor == "aiocoap" else 1), "changed executable")
        if actor in names:
            require(program.stem == names[actor], "wrong native image")
        if actor in SOURCES:
            source = b.PEERS/SOURCES[actor]
            require(impl["bundled_adapter_source_sha256"] == b.digest(source), "adapter changed")
            if actor == "aiocoap":
                require(Path(command[1]).resolve() == source.resolve() and
                        impl["python_dependencies"]["aiocoap"] == version, "wrong Python adapter")
        else:
            require(impl["adapter_artifact_sha256"] == digest, "wrong external artifact")
        images[actor] = dict(sha256=digest, version=version, configuration=impl["configuration"])
        hashes.update(b.artifact_ids(impl))
        control = impl["receipt_control"]
        replay.replay_receipt(control)
        common_gate.success(control["observed"], "client_exit")
        common_gate.plain_packets(control["observed"], "test", "client")
        challenges.add(control["observed"]["challenge"])
    require(len(hashes) == len(challenges) == 5 and images["coaptic"]["sha256"] == coaptic_sha,
            "identical adapters, replayed challenge or different Coaptic service")
    return images


def review(directory, plan, coaptic_sha):
    doc = json.loads((directory/"results.json").read_bytes())
    catalog = b.load(b.HERE/"cases.json")
    caps = b.load(b.HERE/"capabilities.json")
    inputs = [b.HERE/k for k in ("cases.json", "capabilities.json", "benchmark.py", "wire.py",
                                "discovery.py", "report.py")]
    inputs.extend([b.SUITE/"Cargo.lock", b.TOOLS/"go/go.mod", b.TOOLS/"go/go.sum",
                   b.TOOLS/"libcoap/CMakeLists.txt"])
    require(doc["schema"] == 1 and doc["profile"] == catalog["profile"] and doc["cases"] == catalog["cases"]
            and doc["standards"] == caps["standards"]
            and doc["input_sha256"] == {p.name: b.digest(p) for p in inputs}
            and doc["suite_checkout"] == dict(commit=plan["suite"], dirty=False)
            and doc["coaptic_checkout"] == dict(candidate_commit=plan["core"], dirty=False),
            "changed benchmark inputs or checkout")
    images = identity(doc["implementations"], coaptic_sha)
    population(doc["results"])
    rules = {r["id"]: r for r in catalog["cases"]}
    rows = [dict(index=i, **check_row(row, rules[row["case"]])) for i, row in enumerate(doc["results"])]
    require(render(doc) == (directory/"matrix.md").read_text(encoding="utf-8"), "common report changed")
    return dict(images=images, generated=doc["generated_utc"], rules=rules, rows=rows,
                counts=dict(Counter(r["status"] for r in rows)), dependencies=doc["implementations"]["aiocoap"]["python_dependencies"])


def binding(plan, info, prepared):
    """Separate the observer revision from the adapter it measured."""
    build = plan["suite"]
    observer = info["suite"]
    require(build == prepared and re.fullmatch("[0-9a-f]{40}", build)
            and re.fullmatch("[0-9a-f]{40}", observer), "mixed host build revisions")

    def git(*args):
        return subprocess.check_output(["git", *args], cwd=b.SUITE.parent)

    # Include whole adapter directory, not only the listed source entrypoints.
    for path in ("cross-library/Cargo.toml", "cross-library/Cargo.lock", "cross-library/peers/coaptic-udp"):
        require(git("rev-parse", "--verify", build+":"+path) ==
                git("rev-parse", "--verify", observer+":"+path), "changed adapter tree")
    for name, digest in info["sources"].items():
        content = git("show", observer+":cross-library/"+name)
        require(sha256(content.replace(b"\r\n", b"\n")).hexdigest() == digest, "wrong observer source")
    return dict(adapter=build, observer=observer)


# Related local controls. A passing local function cannot complete a pair,
# a rollout, a timed soak, or any part of the independent UDP schedule.
LOCAL = {
    "P-OBSERVE": ("Client and server lifecycles", "coaptic", (
        "app::tests::client_observe_register_notify_deregister",
        "app::tests::observe_register_notify_deregister")),
    "P-BLOCK1": ("Upload assembly and fragmentation", "block_sweep", (
        "sweep_classic_block1_incoming", "sweep_classic_block1_outgoing")),
    "P-EXT-TOKEN": ("Eight-byte refusal and wide acceptance", "extended_token_app", (
        "compact_service_refuses_long_tokens_and_recovers_at_eight_bytes",
        "wide_service_accepts_the_same_six_requests_through_thirty_two_bytes",
        "extended_client_matches_full_token_and_reclaims_cancelled_call")),
    "P-REQUEST-TAG": ("Tag ownership and missing-tag refusal", "coaptic", (
        "app::tests::active_request_tag_cannot_be_recycled_at_the_same_peer",
        "app::tests::malformed_or_missing_qblock_request_tag_is_refused_before_dispatch")),
    "P-QBLOCK": ("Windowed Block1 and Block2", "block_sweep", (
        "sweep_q_block1_incoming_windowed", "sweep_q_block1_outgoing_windowed",
        "sweep_q_block2_incoming_windowed", "sweep_q_block2_outgoing_windowed")),
    "S-OSCORE-INTEROP": ("Five sequential reads within Coaptic", "coaptic", (
        "oscore::tests::app_five_sequential_oscore_gets",)),
    "S-EDHOC": ("Protected handoff on shared storage", "coaptic", (
        "provisioning::cloud::tests::shared_listener_polls_edhoc_then_protected_application_in_the_same_rx_pool",)),
    "S-EDHOC-COAP": ("Sequential enrollment", "coaptic", (
        "provisioning::coap::tests::elective_options_complete_authenticated_sequential_bootstrap",)),
    "S-EDHOC-COMBINED": ("Coaptic implements the sequential profile only. See src/provisioning/coap.rs.",
                         None, ()),
    "S-PERSISTENCE": ("Process restart only. Physical loss of power remains open.", "persistent_replay", (
        "durable_replay_barrier_survives_restart_and_refuses_storage_errors",)),
    "R-CAPACITY": ("Fixed client refusal and recovery", "coaptic", (
        "app::capacity_tests::client_capacity_fixed_success_full_refusal_expiry_and_recovery",)),
    "R-INTERRUPTION": ("Finite reconnect. Transfer recovery comparison remains open.", "coaptic", (
        "app::lifecycle_soak::finite_blackout_reconnect_sync_and_async_unprotected",
        "app::lifecycle_soak::finite_blackout_reconnect_sync_and_async_oscore")),
    "R-SOAK": ("Bounded lifecycles only. Timed stability remains open.", "coaptic", (
        "app::lifecycle_soak::compound_lifecycle_soak_plain", "app::lifecycle_soak::compound_lifecycle_soak_oscore")),
}


def local_checks(results, campaign):
    rules = campaign["rules"]
    require(set(LOCAL) == {k for k, v in rules.items() if v.get("pending")}, "changed pending catalog")
    checks = []
    for case, (scope, target, names) in LOCAL.items():
        rows = [r for r in campaign["rows"] if r["case"] == case and "coaptic" in (r["actor"], r["server"])]
        require(rows and all(r["status"] == "NOT TESTED" for r in rows), "changed comparison coverage")
        tests = []
        for name in names:
            unit = results["units"][results["owners"][target]]
            require((unit["passed"]+unit["failed"]).count(name) == 1, "missing local control "+name)
            tests.append(dict(name=name, status="FAIL" if name in unit["failed"] else "PASS"))
        checks.append(dict(case=case, scope=scope, target=target, tests=tests, pending=rules[case]["pending"],
                           directions=len(rows), status="NOT TESTED" if tests else "NOT IMPLEMENTED"))
    return checks
