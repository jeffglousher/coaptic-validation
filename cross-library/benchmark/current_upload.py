"""Repeat the pinned atomic upload campaign on current Coaptic with the same peers.

Run capture in the registered Cargo lane. Keep the printed SHA-256 separately.
The capture contains private loopback data. Peer digests identify programs, not
source builds. The Python adapter uses the actual interpreter to avoid a
Windows launcher outliving the fixture on server shutdown.
"""
import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tempfile
from urllib.parse import unquote

import current_plug as plug
from current_token_service import portable, RELEASE_PROFILE
import release_progress as release
from replay import require
import upload_campaign as old
from upload_campaign import b, u, wire

BUILD = ["cargo", "+stable", "build", "--locked", "--offline", "--release",
         "-p", "coaptic-udp", "--example", "coaptic-upload", "--message-format=json-render-diagnostics"]
SUITE = b.SUITE.parent
INPUTS = ("cross-library/Cargo.lock", "cross-library/Cargo.toml", "cross-library/peers")
CORE = plug.prepare_current.CORE_INPUTS + ("examples",)
PYTHON = "7ca24f26d6e3f463419ee4f537ddd3acd312c38fe45e678cce08572f26a8bd1a"
BUDGET = 128*1024**2
PROFILE = dict(schema="current-atomic-upload/1", build=BUILD,
               campaign=release.PINS["upload-1"][0], python=PYTHON,
               scope="Correctness only. Fresh Coaptic build. Three pinned native peers and native Python "
                     "3.14.4 with the same adapter and aiocoap 0.4.16. Unprotected IPv4 loopback.",
               limits="One attempt per direction. The omitted final Block1 option is permitted. "
                      "An unexplained client diagnostic on success requires review. "
                      "Keep tag isolation separate from atomic signaling.")


def driver():
    return sha256(Path(__file__).read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def original():
    return release.pinned("upload-1", (release.ROOT/"upload-1.json").read_bytes())


def build_proof(raw, stage, lane):
    """Require a fresh release build in the isolated inputs and registered output lane."""
    items = [json.loads(line) for line in raw.decode("utf8").splitlines()]
    require(items and items[-1] == dict(reason="build-finished", success=True)
            and sum(item["reason"] == "build-finished" for item in items) == 1, "unfinished build")
    targets = {}
    for item in items:
        if item["reason"] != "compiler-artifact":
            continue
        target = item["target"]
        name = target["name"]
        if name not in ("coaptic", "coaptic-upload"):
            continue
        lib = name == "coaptic"
        package, version = ("coaptic", "0.0.10") if lib else ("coaptic-udp", "0.1.0")
        location = portable(stage) + ("/coaptic-benchmark-source" if lib else "/cross-library/peers/coaptic-udp")
        source = location + ("/src/lib.rs" if lib else "/examples/coaptic-upload.rs")
        uri, _, tag = item["package_id"].partition("#")
        require(name not in targets and uri.startswith("path+file:///")
                and portable(unquote(uri.removeprefix("path+file://"))) == location
                and tag in (version, package+"@"+version)
                and portable(item["manifest_path"]) == location+"/cargo.toml"
                and portable(target["src_path"]) == source and target["kind"] == ["lib" if lib else "example"]
                and item["profile"] == RELEASE_PROFILE and item["fresh"] is False
                and item["features"] == (["oscore", "std"] if lib else []), "stale or mismatched "+name)
        output = portable(lane)+"/release/"
        files = [portable(f) for f in item["filenames"]]
        if lib:
            require(item["executable"] is None and len(files) == 2
                    and re.fullmatch(re.escape(output)+r"deps/libcoaptic-[a-f0-9]+\.rlib", files[0])
                    and files[1] == files[0][:-5]+".rmeta", "library outputs")
        else:
            executable = output+"examples/coaptic-upload.exe"
            require(portable(item["executable"]) == executable and files in
                    ([executable], [executable, output+"examples/coaptic_upload.pdb"]), "example outputs")
        targets[name] = {key: item[key] for key in ("package_id", "features", "profile", "fresh")}
    require(set(targets) == {"coaptic", "coaptic-upload"}, "missing compiler target")
    return dict(targets=targets, log=sha256(raw).hexdigest())


def shape(row):
    basic = {"tx", "rx", "ns"}
    relayed = u.ORIGIN not in (row["client"], row["server"])
    for event in row["checks"]:
        require(set(event) == basic | {"at"}, "unexpected probe detail")
    for event in row["blocks"]:
        if "rejected" in event:
            require(event["rejected"] is True and set(event) == basic | {"rejected"}
                    and event["rx"] is None and row["stop"] == "invalid request"
                    and row["result"]["status"] == "FAIL", "contradictory rejected block")
        else:
            require(set(event) == (basic | {"forwarded", "returned"} if relayed else basic),
                    "unexpected block fields")
    if row["client"] != u.ORIGIN:
        r = row["receipt"]
        require(set(r) == {"exit", "stdout", "diagnostic"} and type(r["exit"]) is int
                and r["diagnostic"] in ("none", "other diagnostic", "final Block1 omitted"), "client receipt")
        if row["result"]["status"] == "PASS":
            require(r["diagnostic"] != "other diagnostic", "unreviewed client diagnostic")
            if r["diagnostic"] == "final Block1 omitted":
                reply = wire.decode(bytes.fromhex(row["blocks"][-1]["rx"]), block1_response=True)
                require(27 not in dict(reply.options), "contradictory client diagnostic")
    else:
        require(row.get("receipt") is None, "reference client receipt")


REVIEWED_SOURCE = ("a3fbaf5efed83f683f9b5eae167b95a9249fbbf7", "489c6e1a4faa947cdc32645e8c451800cd6833bf")
REVIEWED_DRIVER = "49b72a5b74deef673c6cfa9d89071e19edbce2c1e71812dd1997b594e2606755"
REVIEWED_RECEIPT = "b159706c4c2a90c0e58da8eef73a202723e7d2d41aac62c8af0fc11877be1f0a"


def acquisition_driver(data, digest):
    if (data["suite"], data["core"]) == REVIEWED_SOURCE:
        require(digest == REVIEWED_RECEIPT, "replaced reviewed upload")
        return REVIEWED_DRIVER
    return driver()


def independent_intervals(record):
    # Payloads can be deterministic. Screen long interval sequences for an
    # edited copy. This cannot authenticate arbitrary new acquisitions.
    # Repeated deterministic counters are expected. Identical timings for
    # all three reads across two endpoints need independent investigation.
    probes = set()
    for row in record["uploads"]:
        checks = tuple(e["ns"] for e in row.get("checks", ()))
        if len(checks) == 3:
            require(checks not in probes, "suspected copied intervals in counter probes")
            probes.add(checks)
    seen = []
    sequences = [r["blocks"] for r in record["uploads"]]
    sequences.extend(t["events"] for modes in record["isolation"].values() for t in modes.values())
    for events in sequences:
        times = tuple(e["ns"] for e in events)
        require(all(type(t) is int and t >= 0 for t in times), "invalid capture interval")
        if len(times) >= 8:
            for prior in seen:
                if len(times) == len(prior):
                    matches = sum(a == b for a, b in zip(times, prior))
                    require(4 * matches < 3 * len(times), "suspected copied intervals")
            seen.append(times)


def verify_wire(record):
    old.verify(record)
    independent_intervals(record)
    for row in record["uploads"]:
        shape(row)
    for trials in record["isolation"].values():
        for trial in trials.values():
            # Reuse the release controls on counter probes, optional final
            # echoes and the measured ACK-only timeout. The live collector
            # also acknowledges a separate CON reply on the B challenge.
            release.tag_control(trial["events"], allow_separate=True)


def inputs(root, rev, paths):
    require(re.fullmatch("[0-9a-f]{40}", rev), "invalid revision")
    raw = plug.prepare_current.git(root, "archive", "--format=tar", rev, "--", *paths)
    require(len(raw) < BUDGET, "oversize source")
    return raw


def check_peers(record):
    old_run = original()
    for actor in u.STACKS:
        if actor != "coaptic":
            expected = PYTHON if actor == "aiocoap" else old_run["hashes"][actor]
            require(record["hashes"][actor] == expected, "changed peer "+actor)
    require(record["source_files"] == old_run["source_files"] == old.sources(), "changed adapters")
    require(record["versions"] == u.VERSIONS, "wrong peer version")


def verify(out, core, digest):
    raw = (out/"record.json").read_bytes()
    require(sha256(raw).hexdigest() == digest, "different upload campaign")
    data = json.loads(raw)
    plan = data["plan"]
    require(plan == json.loads((out/"plan.json").read_bytes()) and plan["profile"] == PROFILE
            and plan["hashes"] == data["hashes"] and plan["versions"] == data["versions"]
            and plan["driver"] == acquisition_driver(data, digest), "different frozen plan")
    for key, root, paths in (("suite", SUITE, INPUTS), ("core", core, CORE)):
        rev = data[key]
        require(plan[key] == rev and sha256(inputs(root, rev, paths)).hexdigest() == plan[key+"_archive"],
                "mismatched build source")
    require(build_proof((out/"cargo.jsonl").read_bytes(), plan["stage"], plan["lane"]) == plan["artifacts"]
            and b.digest(out/"coaptic-upload.exe") == data["hashes"]["coaptic"], "changed build")
    for i, row in enumerate(data["uploads"]):
        require(row == json.loads((out/f"upload-{i}.json").read_bytes()), "changed trial")
    for actor in u.STACKS:
        for mode in ("rotating", "stable"):
            require(data["isolation"][actor][mode] == json.loads((out/f"{actor}-{mode}.json").read_bytes()),
                    "changed tag trial")
    check_peers(data)
    verify_wire(data)
    return data


def capture(out, core, native, rust, python):
    lane = Path(os.environ["CARGO_TARGET_DIR"]).resolve(strict=True)
    require(not out.exists() and all(not out.is_relative_to(p) for p in (core, SUITE, lane))
            and shutil.disk_usage(out.parent).free > BUDGET*2, "fresh private output required")
    head = plug.prepare_current.head
    suite, revision = head(SUITE, None), head(core, None)
    a, c = inputs(SUITE, suite, INPUTS), inputs(core, revision, CORE)
    require(len(a)+len(c) < BUDGET, "combined source budget")
    out.mkdir()
    env = plug.environment("stable")
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        tree = Path(tmp)
        plug.prepare_current.unpack(a, tree, INPUTS)
        plug.prepare_current.unpack(c, tree/"coaptic-benchmark-source", CORE)
        log = out/"cargo.jsonl"
        with log.open("xb") as stream, (out/"cargo.stderr").open("xb") as errors:
            subprocess.run(BUILD, env=env, cwd=tree/"cross-library", stdout=stream, stderr=errors, timeout=480, check=True)
        proof = build_proof(log.read_bytes(), tmp, str(lane))
        shutil.copyfile(lane/"release/examples/coaptic-upload.exe", out/"coaptic-upload.exe")
    cmds = {"coaptic": [out/"coaptic-upload.exe"], "coap-rs": [rust/"rs-upload.exe"],
            "go-coap": [native/"upload-coap.exe"], "libcoap": [native/"c/Release/upload-libcoap.exe"],
            "aiocoap": [python, b.PEERS/"upload_aiocoap.py"]}
    def identities():
        return {k: b.digest(cmd[0]) for k, cmd in cmds.items()}
    hashes = identities()
    check_peers(dict(hashes=hashes, versions=u.VERSIONS, source_files=old.sources()))
    versions = {k: b.capture([*cmd, "version"]) for k, cmd in cmds.items()}
    require(versions == u.VERSIONS, "version disagreement")
    plan = dict(profile=PROFILE, driver=driver(), stage=tmp, lane=str(lane), artifacts=proof,
                core=revision, suite=suite, core_archive=sha256(c).hexdigest(), suite_archive=sha256(a).hexdigest(),
                hashes=hashes, versions=versions, os=platform.platform(), machine=platform.machine(),
                python=b.capture([python, "-VV"]), rustc=b.capture(["rustc", "+stable", "-Vv"]),
                cargo=b.capture(["cargo", "+stable", "-Vv"]), started=datetime.now(timezone.utc).isoformat())
    plug.save(out/"plan.json", plan)
    data = dict(plan=plan, core=revision, suite=suite, policy=u.POLICY, tags=old.TAG, uploads=[],
                isolation={}, hashes=hashes, versions=versions, source_files=old.sources())
    for i, (client, server) in enumerate(u.plan()):
        row = u.live(client, server, cmds)
        row["binaries"] = old.pair_hashes(row, hashes)
        plug.save(out/f"upload-{i}.json", row)
        data["uploads"].append(row)
        print(i, client, server, row["result"]["status"], flush=True)
    for actor in u.STACKS:
        trials = data["isolation"][actor] = {}
        for mode in ("rotating", "stable"):
            trial = trials[mode] = old.tag_live(cmds[actor], mode == "stable")
            trial["binary"] = hashes[actor]
            plug.save(out/f"{actor}-{mode}.json", trial)
            print(actor, mode, trial["result"]["status"], flush=True)
    data["finished"] = datetime.now(timezone.utc).isoformat()
    require(identities() == hashes and head(SUITE, suite) == suite and head(core, revision) == revision,
            "changed candidate")
    plug.save(out/"record.json", data)
    digest = b.digest(out/"record.json")
    print("Receipt", digest, flush=True)
    return digest


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("folder", type=Path)
    cli.add_argument("--core", type=Path, required=True)
    group = cli.add_mutually_exclusive_group(required=True)
    group.add_argument("--capture", type=Path, nargs=3, metavar=("NATIVE", "RUST", "PYTHON"))
    group.add_argument("--verify", metavar="RECEIPT")
    args = cli.parse_args()
    folder, core = args.folder.resolve(), args.core.resolve(strict=True)
    receipt = args.verify or capture(folder, core, *[p.resolve(strict=True) for p in args.capture])
    data = verify(folder, core, receipt)
    print("Verified", len(data["uploads"]), "uploads and", sum(map(len, data["isolation"].values())), "tag trials")
