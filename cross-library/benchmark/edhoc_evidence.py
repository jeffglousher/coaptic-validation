"""Export a public method-3 summary from private captures. Never copy session records."""
import hashlib
import json
from pathlib import Path
import sys
import re


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def checksum(value):
    return digest(json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode())


I, R = "initiator", "responder"
APP = "complete-UDP-provisioning-and-protected-App"
RESTART = "one-sided-independent-peer-restart"
FIELDS = {
    "profiles": "role suite ead critical_stage",
    "options": "coaptic_role group critical_stage response_type",
    "wire": "direction code name coaptic_role",
    "udp": "name coaptic_role repetition",
    "recovery": "name coaptic_role repetition fault",
}


def inventory():
    profiles, errors = [], []
    for suite in (2, 3):
        profiles.extend((role, suite, ead, 0) for role in (I, R) for ead in (False, True))
        for stage in range(1, 5):
            profiles.extend((R if stage % 2 else I, suite, True, n) for n in (stage, 0))
    for direction, role in (("to-coaptic", I), ("from-coaptic", R)):
        for code in (1, 2, 3):
            errors.extend([(direction, code, None, None), (None, None, APP, role)])
    udp, recovery = [], []
    for n in range(5):
        for role in ((I, R) if n % 2 == 0 else (R, I)):
            udp.append((APP, role, n + 1))
            recovery.append((RESTART, role, n, None))
    for name in ("lost-M4", "duplicate-M3", "restart", "wrong-static-pin-same-kid"):
        udp.extend((name, role, None) for role in ((R,) if name == "duplicate-M3" else (I, R)))
    for role in (I, R):
        recovery.extend((RESTART, role, None, fault) for fault in ("lost-M4", "wrong-pin"))
        recovery.append(("one-sided-Coaptic-process-restart", role, None, None))
    options = [(R, "elective-request", None, 2), (R, "critical-initial", None, 2)]
    options.extend((I, "critical-response" if stage else "elective-response", stage, kind)
                   for stage in (None, 2, 4) for kind in (2, 0, 1))
    return dict(profiles=profiles, udp=udp, options=options, wire=errors, recovery=recovery)


def packet(raw):
    data = bytes.fromhex(raw["hex"])
    require(len(data) == raw["length"], "wrong packet length")
    result = {k: raw[k] for k in ("direction", "label", "length", "elapsed_ns")}
    result["sha256"] = digest(data)
    if raw["label"] in {
        "wrong-pin-message-1", "wrong-pin-message-3", "wrong-pin-candidate-M1",
        "wrong-pin-candidate-M3", "wrong-pin-initiator-error", "wrong-pin-responder-error",
        "wrong-pin-error-retry", "wrong-token-error-receipt", "wrong-pin-error-receipt",
        "independent-protected-PUT", "active-context-replay-after-wrong-pin",
    }:
        size = 4 + (data[0] & 15)
        require(4 <= size <= 12 and size <= len(data), "invalid token")
        result["header"] = data[:size].hex()
        result["remainder_sha256"] = digest(data[size:])
    return result


def refusal(packets, role, live):
    def get(label, direction):
        item, = [p for p in packets if p["label"] == label]
        require(item["direction"] == direction, "wrong direction")
        return item, bytes.fromhex(item["header"])

    def exact(item, data):
        h = bytes.fromhex(item["header"])
        require(data.startswith(h) and digest(data[len(h):]) == item["remainder_sha256"]
                and item["length"] == len(data) and item["sha256"] == digest(data), "wrong wire encoding")

    error, header = get(f"wrong-pin-{role}-error", "receive")
    prefix = "wrong-pin-candidate-M" if live else "wrong-pin-message-"
    diagnostic = b"\x01\x6cEDHOC failed"
    if role == I:
        _, m1 = get(prefix + "1", "receive")
        require(header[:2] == b"\x48\x02" and header[2:4] != m1[2:4], "wrong error POST")
        exact(error, header + b"\xbb.well-known\x05edhoc\x11A\xff" + bytes([3 if live else 1]) + diagnostic)
        if live:
            bad, _ = get("wrong-token-error-receipt", "send")
            good, _ = get("wrong-pin-error-receipt", "send")
            exact(bad, b"\x60\x44" + header[2:4])
            exact(good, b"\x68\x44" + header[2:])
            retry, _ = get("wrong-pin-error-retry", "receive")
            require(all(retry[k] == error[k] for k in ("sha256", "length", "header", "remainder_sha256")), "different retransmission")
    else:
        _, m3 = get(prefix + "3", "send")
        exact(error, b"\x68\x80" + m3[2:] + b"\xc1@\xff" + diagnostic)
    if live:
        replay, new = get("active-context-replay-after-wrong-pin", "send")
        old = next(p for p in packets if p["label"] == "independent-protected-PUT")
        original = bytes.fromhex(old["header"])
        require(old["direction"] == "send" and old["elapsed_ns"] < error["elapsed_ns"] < replay["elapsed_ns"]
                and new[:2] == b"\x56\x02" and original[:2] == b"\x48\x02" and original[2:4] != new[2:4]
                and len(original) - old["length"] == len(new) - replay["length"]
                and original[4:] != new[4:] and replay["remainder_sha256"] == old["remainder_sha256"],
                "wrong live replay")


def project(kind, raw, index):
    row = dict(id=f"EDHOC-{kind}-{index:02}", raw_sha256=checksum(raw),
               inputs={field: raw.get(field) for field in FIELDS[kind].split()},
               status={"passed": "PASS", "failed": "FAIL"}[raw["status"]],
               packets=[packet(d) for d in raw.get("datagrams", [])])
    if "wall_ns" in raw:
        row["wall_ns"] = raw["wall_ns"]
    if kind == "profiles":
        from edhoc_profiles import validate_profile
        local, native = raw["processes"]
        row["messages"] = [digest(bytes.fromhex(m["hex"])) for m in raw["messages"]]
        if row["status"] == "PASS":
            if raw["critical_stage"]:
                require(local["exit_code"] == 1 and raw.get("refusal")
                        and not any(x.get("complete") for x in local["records"]), "accepted critical EAD")
                row["refused_at"] = raw["critical_stage"]
            else:
                verified = validate_profile(local["records"][-1], native["records"][-1],
                                            raw["role"], raw["suite"], raw["ead"])
                require(verified == raw["validated"], "profile mismatch")
    row["checks"] = raw.get("validated", {}).get("checks", []) + raw.get("negative_checks", [])
    for phase in raw.get("phases", []):
        row["checks"].extend(phase.get("checks", []))
        if "after_replay" in phase:
            row["after_replay"] = {k: phase["after_replay"][k] for k in ("sessions", "candidate", "handled")}
    row["counts"] = {k: v for k, v in raw.get("stats", {}).items()
                     if k in ("handled", "responses", "handled_count", "response_count", "sessions")}
    return row


def export(kind, path):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools/interop"))
    data = path.read_bytes()
    raw = json.loads(data)
    if kind in ("udp", "recovery"):
        require(raw.get("source_check_complete") is True, "unfinished source check")
    require(raw.get("sources_after", raw["sources"]) == raw["sources"], "source changed")
    fixtures = raw.get("fixtures", raw.get("binaries"))
    result = dict(raw_sha256=digest(data), schema=raw["schema"],
                  sources={k: {f: v[f] for f in ("tree", "commit")} for k, v in raw["sources"].items()},
                  binaries={k: v["sha256"] for k, v in fixtures.items()},
                  rows=[project(kind, c, n) for n, c in enumerate(raw["cases"], 1)])
    for field in ("versions", "resource_profile", "runner_sha256", "protocol_references", "platform", "python"):
        if field in raw:
            result[field] = raw[field]
    native = raw.get("native_build", raw.get("libedhoc_build"))
    if native:
        result["native"] = {k: native[k] for k in ("source_revisions", "sha256", "python_packages")}
        result["native"]["configuration"] = {k: v for k, v in native["configuration"].items()
                                              if k.startswith(("CONFIG_", "CMAKE_BUILD_TYPE:"))}
    for status in ("passed", "failed"):
        require(raw[status] == sum(c["status"] == status for c in raw["cases"]), "wrong totals")
    result["checksum"] = checksum(result)
    return result

def sha(value):
    return isinstance(value, str) and re.fullmatch("[a-f0-9]{64}", value)


def validate_packets(packets):
    previous = 0
    for p in packets:
        require(type(p["elapsed_ns"]) is int and previous <= p["elapsed_ns"]
                and type(p["length"]) is int and 0 < p["length"] <= 65535
                and p["direction"] in ("send", "receive") and sha(p["sha256"])
                and re.fullmatch(r"[-A-Za-z0-9_./: +()]+", p["label"]), "invalid packet")
        previous = p["elapsed_ns"]
        if "header" in p:
            h = bytes.fromhex(p["header"])
            require(4 <= len(h) <= 12 and h[0] >> 6 == 1 and 4 + (h[0] & 15) == len(h)
                    and len(h) <= p["length"] and sha(p["remainder_sha256"]), "invalid header")
            if p["label"].startswith("wrong-pin-message-") or p["label"].startswith("wrong-pin-candidate-"):
                require(h[:2] == b"\x48\x02" and len(h) < p["length"], "wrong bootstrap header")


def verify_history(history, saved):
    expected = {"udp": 17, "udp-2": 17, "recovery": 16, "recovery-2": 16,
                "recovery-3": 16, "recovery-4": 16}
    require(set(history) == set(expected) and checksum(history) == saved, "changed prior attempts")
    for name, run in history.items():
        require(len(run["cases"]) == expected[name] and sha(run["raw_sha256"]), "missing prior trial")
        for status in ("passed", "failed"):
            require(type(run[status]) is int and run[status] == sum(c["status"] == status for c in run["cases"]),
                    "wrong prior total")
        require(run["passed"] + run["failed"] == expected[name], "unknown prior status")
        for row in run["cases"]:
            validate_packets(row["packets"])


def validate_public(run):
    require(all(sha(v) for v in run["binaries"].values()), "invalid executable digest")
    for name in ("core", "companion"):
        for field in ("commit", "tree"):
            require(re.fullmatch("[0-9a-f]{40}", run["sources"][name][field]), "invalid source")
    allowed = {"aiocoap", "blake3", "cryptography", "cbor2"}
    for name, version in run.get("versions", {}).items():
        require(name in allowed and re.fullmatch(r"[0-9.]+", version), "invalid dependency")
    for field, value in run.get("resource_profile", {}).items():
        if field == "app":
            require(value == "profiles::Constrained, block_wise=false", "wrong App")
        elif field == "initial_timeout_ms":
            require(value == [2000, 3000], "wrong timeout")
        else:
            require(field in {"bootstrap_bytes", "packet_bytes", "credential_bytes", "nstart",
                              "max_retransmit", "completion_or_retired_slots", "compact_connection_ids",
                              "local_mid_slots"} and type(value) is int and value > 0, "invalid profile")
    for row in run["rows"]:
        validate_packets(row["packets"])
        require(all(isinstance(c, str) and re.fullmatch("[a-zA-Z0-9_]+", c) for c in row["checks"])
                and all(type(v) is int for v in row["counts"].values()), "invalid check metadata")
        if "after_replay" in row:
            state = row["after_replay"]
            require(type(state["handled"]) is int and type(state["sessions"]) is int
                    and type(state["candidate"]) is bool, "invalid replay counters")

def verify(campaigns):
    plan = inventory()
    require(set(campaigns) == set(plan), "incomplete method-3 campaigns")
    for kind, expected in plan.items():
        run = campaigns[kind]
        validate_public(run)
        require(sha(run["raw_sha256"]), "missing capture hash")
        if kind in ("recovery", "udp"):
            require(run["resource_profile"]["packet_bytes"] == 1280 and run["resource_profile"]["nstart"] == 1
                    and {"blake3", "aiocoap"} <= run["versions"].keys(), "missing UDP provenance")
        required = {"libedhoc", "coaptic"} | ({"recovery"} if kind == "options" else set())
        require(set(run["binaries"]) == required, "missing binary")
        require(run["checksum"] == checksum({k: v for k, v in run.items() if k != "checksum"}),
                "modified summary")
        require(run["binaries"]["libedhoc"] == "96c3ca28f003d7e454dd02fca95cd1d17e0574cbbbd3c3126bed34c480ddb423",
                "different libedhoc fixture")
        for n, (row, inputs) in enumerate(zip(run["rows"], expected, strict=True), 1):
            require(row["id"] == f"EDHOC-{kind}-{n:02}"
                    and row["inputs"] == dict(zip(FIELDS[kind].split(), inputs, strict=True))
                    and row["status"] in ("PASS", "FAIL"), "wrong case")
            if row["status"] == "FAIL":
                continue
            if kind == "profiles":
                require(len(row["messages"]) == (inputs[-1] or 4)
                        and row.get("refused_at", 0) == inputs[-1], "wrong EAD stage")
                continue
            labels = [p["label"] for p in row["packets"]]
            require(labels and all(p["length"] > 0 for p in row["packets"]), "missing packets")
            if kind == "recovery":
                restart = inputs[0] != RESTART
                expected = [f"generation-{g}-M{m}" for g in (1, 1 if restart else 2) for m in range(1, 5)]
                require([v for v in labels if v.startswith("generation-")] == expected,
                        "missing generation exchange")
                handled = 2 if restart else 4 if inputs[-1] == "wrong-pin" else 3
                sessions = 1 if restart else 2
                require(row["counts"] == dict(handled=handled, sessions=sessions,
                                              responses=sessions if inputs[1] == I else 0)
                        and labels.count("independent-protected-PUT") == handled + int(restart)
                        and "old-context-ciphertext-after-handoff" in labels
                        and "old-ciphertext-routed-to-new-CID" in labels, "missing recovery controls")
            if "wrong-pin" in inputs or "wrong-static-pin-same-kid" in inputs:
                role = row["inputs"]["coaptic_role"]
                refusal(row["packets"], role, kind == "recovery")
                error = f"wrong-pin-{role}-error"
                require(labels.count(error) == 1, "missing refusal")
                if kind == "recovery":
                    pos = labels.index(error)
                    if role == I:
                        require(labels[pos + 1:pos + 3] == ["wrong-token-error-receipt", "wrong-pin-error-retry"]
                                and row["packets"][pos]["sha256"] == row["packets"][pos + 2]["sha256"],
                                "missing exact retry")
                        pos += 3
                        require(labels[pos] == "wrong-pin-error-receipt", "missing receipt")
                    require(labels[pos + 1:pos + 3] == ["active-context-replay-after-wrong-pin",
                                                       "independent-protected-PUT"]
                            and row["after_replay"] == dict(sessions=1, handled=1, candidate=False)
                            and row["counts"]["handled"] == 4 and row["counts"]["sessions"] == 2,
                            "missing live replay or handoff")


if __name__ == "__main__":
    directory = Path(sys.argv[1])
    runs = {kind: export(kind, directory / f"{kind}.json") for kind in inventory()}
    verify(runs)
    print(json.dumps(runs, allow_nan=False))
