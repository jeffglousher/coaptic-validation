"""Compare Coaptic's bounded and wide unprotected UDP server contracts.

After a clean, source-matched release build in cross-library, save Cargo's JSON
messages and retain them privately with the executable hashes and this record.
  python -B current_token_service.py NEW.json --capture RELEASE_DIR CARGO.jsonl
  python -B current_token_service.py NEW.json --build-log CARGO.jsonl
  python -B current_token_service.py --historical

Only --capture runs peers. Replay needs neither Git nor the original target.
Use --build-log to bind the original Cargo transcript. Exit 1 means a service
failure, 2 means a blocked trial. Replay checks internal consistency. Preserve the original evidence digest externally
to establish provenance. This is a service test, not a benchmark of either loop.
"""
import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import re
import sys
from urllib.parse import unquote

import benchmark as b
from replay import require
import retained_cases as retained

SCHEMA = "coaptic-token-service/1"
BUILD = ["cargo", "+stable", "build", "--locked", "--offline", "--release",
         "-p", "coaptic-udp", "--bin", "coaptic-udp", "--example", "coaptic-extended",
         "--message-format=json-render-diagnostics"]
SPECS = {
    "default": dict(case="P-EXT-TOKEN-BOUNDED-8", storage_bytes=8, target="coaptic-udp",
                    kind="bin", source="src/main.rs", profile="Constrained",
                    blockwise=True, poll="readiness", body_pool_per_direction=[1, 4096],
                    expected="2.05 at 8 before and after four permanent capacity refusals "
                             "(bare 4.00 ACK with complete token, no options or payload, within 1152 bytes)."),
    "wide": dict(case="P-EXT-TOKEN-WIDE-32", storage_bytes=32, target="coaptic-extended",
                 kind="example", source="examples/coaptic-extended.rs", profile="Wide",
                 blockwise=False, poll="1 ms sleep", body_pool_per_direction=[0, 0],
                 expected="2.05 with the complete token and qualification body on all six GETs."),
}
POLICY = dict(
    family=retained.TOKEN, profiles=SPECS, peer="coaptic", role="server",
    declared_build=BUILD, rustflags="default",
    build_limits="Cargo JSON binds observed targets, features and optimization. Full command "
                 "and default flags are the operator's declared procedure.",
    transport="unprotected IPv4 UDP loopback", command="benchmark-serve",
    datagrams_per_direction=[2, 1152], dedup=4, observe=2,
    obligation="Both recognise RFC 8974 TKL. The permanent-limit SHOULD in section 2.2.2 "
               "is required by the bounded profile. An empty RST indicates no extension support.",
    oracle="current_token_service.grade using retained_cases.token_result. Match ACK, MID, "
           "length extension and every token byte. Require on-time qualifying content or "
           "permanent refusal according to the predeclared profile.",
    limits="One sweep per server. First reply per request. A final fresh GET tests endpoint reuse. "
           "No direct storage, internal resource, throughput, timing or client claim. Polling, "
           "routes and blockwise settings differ. No ranking or all-length claim.")
TARGETS = {"coaptic": ("lib", ["oscore", "std"]), **{
    spec["target"]: (spec["kind"], []) for spec in SPECS.values()}}
PEER = b.PEERS / "coaptic-udp"
CORE = b.SUITE.parent / "coaptic-benchmark-source"
SOURCES = ("Cargo.toml", "Cargo.lock", "peers/coaptic-udp/Cargo.toml",
           *(f"peers/coaptic-udp/{s['source']}" for s in SPECS.values()),
           *("benchmark/" + p for p in ("current_token_service.py", "retained_cases.py",
                                         "benchmark.py", "wire.py", "replay.py")))


def grade(profile, trial):
    """Replay the common discovery result and judge the configured obligation separately."""
    spec = SPECS[profile]
    if "blocked" in trial:
        require(set(trial) == {"blocked"} and trial["blocked"] in ("startup", "transport"),
                "invalid incomplete trial")
        return dict(observer="BLOCKED", status="BLOCKED", reason=trial["blocked"])
    require(set(trial) == {"events", "result"}, "unexpected trial fields")
    for event in trial["events"]:
        require(set(event) == {"tx", "rx", "ns"}, "unexpected event fields")
        rx = event["rx"]
        require(rx is None or (isinstance(rx, str) and bytes.fromhex(rx).hex() == rx),
                "invalid returned datagram")
    generic = retained.token_result(trial)
    require(generic == trial["result"], "inconsistent discovery result")
    checks = []
    for i, (length, event, fact) in enumerate(zip(
            retained.TOKEN["lengths"], trial["events"], generic["observations"], strict=True)):
        if event["rx"] is not None and len(event["rx"]) > 2 * POLICY["datagrams_per_direction"][1]:
            fact = "oversized datagram"
        elif fact == "refused":
            # 4.00 diagnostics are legal in general, but not in this exact refusal fixture.
            tx = retained.packet(i)
            bare = bytes([tx[0] + 32, 128]) + tx[2:-5]
            rx = bytes.fromhex(event["rx"])
            fact = "4.00" if rx == bare else "5.03" if rx[1] == 163 else "non-bare 4.00"
        expected = "4.00" if length > spec["storage_bytes"] else "echo"
        checks.append(dict(index=i, length=length, expected=expected, actual=fact,
                           status="PASS" if fact == expected else "FAIL"))
    return dict(observer="PASS", status="PASS" if all(c["status"] == "PASS" for c in checks)
                else "FAIL", discovery=generic["status"], checks=checks)


def historical():
    """Re-evaluate pinned observations independently. Their collecting revisions differ."""
    import release_progress as archive
    result = {}
    for profile, key, group in (("default", "retained-gap-1", "tokens"),
                                ("wide", "wide-1", "servers")):
        path = archive.ROOT / (key + ".json")
        doc = archive.pinned(key, path.read_bytes())
        source = doc.get("identity", doc)
        trial = doc[group]["coaptic"]
        result[profile] = dict(
            evidence=f"{path.relative_to(b.HERE).as_posix()}#/{group}/coaptic",
            suite=doc["suite"], core=source["core"], binary=source["hashes"]["coaptic"],
            verdict=grade(profile, {k: trial[k] for k in ("events", "result")}))
    return result


RELEASE_PROFILE = dict(test=False, opt_level="3", debuginfo=0,
                       debug_assertions=False, overflow_checks=False)


def portable(path):
    """Normalize Windows verbatim and Cargo file-URI paths on either host OS."""
    value = path.replace("\\", "/").removeprefix("//?/")
    if re.match(r"^/?[a-zA-Z]:/", value):
        value = value.lstrip("/").casefold()
    else:
        require(value.startswith("/"), "expected an absolute Cargo path")
    require(not any(part in (".", "..", "") for part in value.split("/")[1:]),
            "noncanonical Cargo path")
    return value


def artifacts(raw, release=None):
    """Replay portable facts. At capture also bind each file to the exact local build."""
    targets = {}
    output_dirs = set()
    peer_dirs = set()
    finished = False
    for line in raw.decode("utf-8-sig").splitlines():
        event = json.loads(line)
        require(not finished, "trailing Cargo event")
        if event["reason"] == "build-finished":
            require(event["success"] is True, "failed build")
            finished = True
        if event["reason"] != "compiler-artifact":
            continue
        target = event["target"]
        name = target["name"]
        if name not in TARGETS:
            continue
        kind, features = TARGETS[name]
        package, version = ("coaptic", "0.0.10") if kind == "lib" else ("coaptic-udp", "0.1.0")
        uri, _, suffix = event["package_id"].partition("#")
        require(uri.startswith("path+file:///") and suffix in (version, package + "@" + version),
                "wrong or non-local package")
        directory = portable(unquote(uri.removeprefix("path+file://")))
        manifest = portable(event["manifest_path"])
        require(manifest == directory + "/Cargo.toml".lower() if re.match("^[a-z]:/", directory)
                else manifest == directory + "/Cargo.toml", "wrong package manifest")
        files = [portable(p) for p in event["filenames"]]
        if kind == "lib":
            root, relative = CORE, "src/lib.rs"
            require(event["executable"] is None and len(files) == 2, "wrong library outputs")
            match = re.fullmatch(r"(.+)/release/deps/libcoaptic-([a-f0-9]+)\.rlib", files[0])
            require(match and files[1] == files[0][:-5] + ".rmeta", "wrong library filenames")
            output_dirs.add(match[1] + "/release")
        else:
            root = PEER
            relative = next(s["source"] for s in SPECS.values() if s["target"] == name)
            require(directory.endswith("/cross-library/peers/coaptic-udp"), "wrong adapter")
            peer_dirs.add(directory)
            executable = portable(event["executable"])
            filename = name + (".exe" if executable.endswith(".exe") else "")
            tail = ("/examples/" if kind == "example" else "/") + filename
            # MSVC also lists the sibling symbol file, named for the crate.
            outputs = [executable]
            if executable.endswith(".exe") and len(files) == 2:
                outputs.append(executable.rsplit("/", 1)[0]+"/"+name.replace("-", "_")+".pdb")
            require(executable.endswith("/release" + tail) and files == outputs,
                    "wrong executable or filenames")
            output_dirs.add(executable.removesuffix(tail))
            if release is not None:
                require((release / tail[1:]).samefile(event["executable"]), "wrong release binary")
        require(name not in targets and event["fresh"] is False and target["kind"] == [kind]
                and portable(target["src_path"]) == directory + "/" + relative
                and event["features"] == features and event["profile"] == RELEASE_PROFILE,
                "wrong or stale artifact " + name)
        if release is not None:
            require((root / "Cargo.toml").samefile(event["manifest_path"])
                    and (root / relative).samefile(target["src_path"]), "wrong local build inputs")
        targets[name] = dict(kind=kind, features=features, profile=event["profile"], fresh=False)
    require(finished and targets.keys() == TARGETS.keys() and len(output_dirs) == len(peer_dirs) == 1,
            "incomplete or mixed build receipt")
    return targets


def identity(release, log, commands):
    """Capture-time checks only. Replay never silently changes the tested revision."""
    require(not os.environ.get("RUSTFLAGS") and not os.environ.get("CARGO_ENCODED_RUSTFLAGS"),
            "this profile requires the default Rust flags")
    core = CORE.resolve()
    suite = b.SUITE.parent
    require(b.git(core, "status", "--porcelain") == "" and
            b.git(b.SUITE, "status", "--porcelain", "--", *SOURCES) == "", "dirty inputs")
    raw = log.read_bytes()
    return dict(
        suite=b.git(suite, "rev-parse", "HEAD"), core=b.git(core, "rev-parse", "HEAD"),
        sources={p: sha256((b.SUITE/p).read_bytes().replace(b"\r\n", b"\n")).hexdigest()
                 for p in SOURCES},
        cargo_sha256=sha256(raw).hexdigest(), artifacts=artifacts(raw, release),
        binaries={k: b.digest(cmd[0]) for k, cmd in commands.items()},
        versions={k: b.capture([*cmd, "version"]) for k, cmd in commands.items()},
        rustc=b.capture(["rustc", "+stable", "-Vv"]), cargo=b.capture(["cargo", "+stable", "-V"]),
        os=platform.platform(), python=sys.version)


def seal(record):
    body = {k: v for k, v in record.items() if k != "sha256"}
    return sha256(json.dumps(body, sort_keys=True, allow_nan=False).encode()).hexdigest()


def verify(record, build_log=None):
    require(set(record) == {"schema", "policy", "identity", "trials", "verdicts", "finished",
                            "sha256"} and record["sha256"] == seal(record), "changed record")
    require(record["schema"] == SCHEMA and record["policy"] == POLICY, "wrong service policy")
    info = record["identity"]
    require(all(re.fullmatch("[a-f0-9]{40}", info[k]) for k in ("core", "suite"))
            and set(info["sources"]) == set(SOURCES) and info["binaries"].keys() == SPECS.keys()
            and len(set(info["binaries"].values())) == 2
            and all(re.fullmatch("[a-f0-9]{64}", h) for h in
                    [info["cargo_sha256"], *info["sources"].values(), *info["binaries"].values()])
            and info["versions"] == dict.fromkeys(SPECS, "0.0.10")
            and all(isinstance(info[k], str) and info[k] for k in ("rustc", "cargo", "os", "python")),
            "invalid source or binary identity")
    if build_log is not None:
        raw = build_log.read_bytes()
        require(sha256(raw).hexdigest() == info["cargo_sha256"], "mismatched build transcript")
        require(artifacts(raw) == info["artifacts"], "inconsistent compiler transcript")
    expected = {k: dict(kind=kind, features=features, profile=RELEASE_PROFILE, fresh=False)
                for k, (kind, features) in TARGETS.items()}
    require(info["artifacts"] == expected, "different build features or targets")
    require(record["trials"].keys() == SPECS.keys(), "missing server")
    expected = {k: grade(k, t) for k, t in record["trials"].items()}
    require(record["verdicts"] == expected, "incorrect service verdict")
    return expected


def capture(release, log):
    suffix = ".exe" if os.name == "nt" else ""
    commands = {"default": [release / ("coaptic-udp" + suffix)],
                "wide": [release / "examples" / ("coaptic-extended" + suffix)]}
    initial = identity(release, log, commands)
    trials = {}
    for profile, cmd in commands.items():
        try:
            trials[profile] = retained.token_trial(cmd)
        except b.Blocked:
            trials[profile] = dict(blocked="startup")
        except OSError:
            trials[profile] = dict(blocked="transport")
    require(initial == identity(release, log, commands), "changed build during capture")
    record = dict(schema=SCHEMA, policy=POLICY, identity=initial, trials=trials,
                  verdicts={k: grade(k, trial) for k, trial in trials.items()},
                  finished=datetime.now(timezone.utc).isoformat())
    record["sha256"] = seal(record)
    verify(record)
    return record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("record", type=Path, nargs="?")
    parser.add_argument("--capture", type=Path, nargs=2, metavar=("RELEASE", "CARGO_JSONL"))
    parser.add_argument("--build-log", type=Path, help="original Cargo JSONL for offline replay")
    parser.add_argument("--historical", action="store_true")
    args = parser.parse_args()
    if args.historical:
        require(not args.record and not args.capture and not args.build_log, "historical replay only")
        print(json.dumps(dict(scope="historical, separate revisions", profiles=historical()), indent=2))
        return
    require(args.record, "record path required")
    if args.capture:
        require(not args.build_log and not args.record.exists(), "use a new record and --capture alone")
        record = capture(*(p.resolve() for p in args.capture))
        with args.record.open("x", encoding="utf8", newline="\n") as out:
            json.dump(record, out, indent=2, allow_nan=False)
            out.write("\n")
    verdicts = verify(json.loads(args.record.read_bytes()), args.build_log)
    for profile, result in verdicts.items():
        print(SPECS[profile]["case"], "observer", result["observer"], "service", result["status"],
              "discovery", result.get("discovery", "BLOCKED"))
    statuses = {result["status"] for result in verdicts.values()}
    if "FAIL" in statuses:
        raise SystemExit(1)
    if "BLOCKED" in statuses:
        raise SystemExit(2)


if __name__ == "__main__":
    main()
