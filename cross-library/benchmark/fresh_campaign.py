"""Single-use campaign launcher and independent fresh-build replay."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
from time import monotonic_ns

import fresh_build as build
import fresh_provenance as proof_reader
import fresh_sources as src
from fresh_sources import digest, read, run, save
from replay import require

NAMES = {"coaptic": "coaptic-udp", "coap-rs": "coap-rs-peer", "go-coap": "common-coap",
         "libcoap": "common-libcoap"}
VERSIONS = {"coaptic": "0.0.10", "coap-rs": "0.29.0", "go-coap": "3.6.0",
            "libcoap": "libcoap 4.3.5", "aiocoap": "0.4.16"}


def overrides(stage):
    options = {"libcoap": "Stock libcoap, UDP single body, 64 byte block limit, OSCORE and DTLS off.",
               "go-coap": "Stock plgd/go-coap v3, UDP with native blockwise exchanges."}
    result = {}
    for actor, text in options.items():
        image = str(stage/"bin"/(NAMES[actor]+".exe"))
        result[actor] = dict(artifact=image, argv=[image], configuration=text, version=VERSIONS[actor])
    return result


def artifacts(stage, exe):
    rust = read(stage/"rust.json")
    go = read(stage/"go.json")
    c = read(stage/"libcoap.json")
    aio = read(stage/"aiocoap.json")
    proof_reader.rust_settings(stage, rust, [json.loads(s) for s in
                               (stage/"cargo.jsonl").read_text(encoding="utf8").splitlines()])
    proof_reader.go_settings(stage, go, read(stage/"plan.json")["suite"])
    require(digest(stage/"cargo.jsonl") == rust["log"] and digest(stage/"cmake.log") == c["log"]
            and digest(stage/"cbuild/libcoap/Release/coap-3.lib") == c["library"]
            and digest(stage/"cbuild/Release/common-libcoap.exe") == c["sha256"],
            "missing or changed build evidence")
    (wheel,) = (stage/"wheel").glob("aiocoap-0.4.16-*.whl")
    proof_reader.other_settings(stage, c, aio, wheel)
    require(digest(wheel) == aio["sha256"] and build.package_hash(stage/"site/aiocoap")
            == build.package_hash(stage/"aiocoap/aiocoap") == aio["package"] == src.AIOSHA,
            "changed Python package")
    build.verify_go(go["modules"], (stage/"suite/tools/benchmark/peers/go/go.sum").read_text())
    images = {actor: digest(stage/"bin"/(name+".exe")) for actor, name in NAMES.items()}
    require(images == {"coaptic": rust["records"]["coaptic-udp"]["sha256"],
                       "coap-rs": rust["records"]["coap-rs-peer"]["sha256"],
                       "go-coap": go["sha256"], "libcoap": c["sha256"]}, "image mismatch")
    images["aiocoap"] = digest(exe)
    require(len(set(images.values())) == 5, "duplicate image")
    return images


def context(stage):
    p = build.plan(stage)
    root = stage/"suite/cross-library/benchmark"
    exe = Path(sys._base_executable).resolve()
    sites = [stage/"site", Path(sys.prefix)/"Lib/site-packages", stage/"suite/tools/interop"]
    env = dict(os.environ, PYTHONPATH=os.pathsep.join(map(str, sites)), PYTHONDONTWRITEBYTECODE="1",
               PYTHONNOUSERSITE="1", PYTHONUTF8="1")
    probe = ("import aiocoap,current_common as c; from aiocoap import oscore; "
             "print(aiocoap.__file__); print(sum(1 for s in c.scope_gate.population() if s[-1]))")
    module, size = run(root, exe, "-B", "-c", probe, env=env).splitlines()
    require(Path(module).samefile(stage/"site/aiocoap/__init__.py") and int(size) == p["policy"]["trials"],
            "wrong aiocoap import or schedule")
    images = artifacts(stage, exe)
    for actor, version in VERSIONS.items():
        cmd = [stage/"bin"/(NAMES[actor]+".exe")] if actor in NAMES else [exe, root.parent/"peers/aiocoap_peer.py"]
        require(run(root, *cmd, "version", env=env) == version, f"wrong {actor} probe")
    manifests = {k: digest(stage/(k+".json")) for k in ("plan", "rust", "go", "libcoap", "aiocoap")}
    return root, exe, env, dict(images=images, manifests=manifests, versions=VERSIONS,
                                suite=p["suite"], core=p["core"], package=src.AIOSHA)


def command(stage, exe):
    cmd = [str(exe), "-B", "benchmark.py", "--strict", "--bin-dir", str(stage/"bin"),
           "--out", str(stage/"common-native"), "--adapters", str(stage/"common-adapters.json")]
    for actor in VERSIONS:
        cmd.extend(["--implementation", actor])
    return cmd


def checked_start(stage, exe, before, expected):
    start = read(stage/"start.json")
    if expected == proof_reader.RECEIPT:
        require(before["suite"] == proof_reader.SOURCE, "changed reviewed suite revision")
        launcher = proof_reader.ORIGINAL
    else:
        launcher = proof_reader.code_hash(Path(__file__))
        check_builders(stage)
    require(start == dict(command=command(stage, exe), before=before, launcher=launcher),
            "changed inputs, launcher or command")


def check_builders(stage):
    builder = proof_reader.code_hash(Path(build.__file__))
    for key in ("rust", "go", "libcoap", "aiocoap"):
        require(read(stage/(key+".json")).get("builder") == builder, "changed build driver")


def collect(stage):
    run(stage/"suite", "git", "sparse-checkout", "add", "/tools/**/*.py")
    root, exe, env, before = context(stage)
    output = stage/"common-native"
    require(not output.exists(), "prior evidence exists")
    adapters = stage/"common-adapters.json"
    save(adapters, overrides(stage))
    check_builders(stage)
    cmd = command(stage, exe)
    save(stage/"start.json", dict(command=cmd, before=before, launcher=proof_reader.code_hash(Path(__file__))))
    start = monotonic_ns()
    proc = subprocess.run(cmd, cwd=root, env=env, timeout=src.POLICY["seconds"])
    elapsed = monotonic_ns() - start
    require(proc.returncode in (0, 1) and context(stage)[3] == before, "campaign execution mismatch")
    record = output/"results.json"
    require(record.stat().st_size <= src.POLICY["max_result_bytes"], "result budget exceeded")
    save(stage/"end.json", dict(start=digest(stage/"start.json"), results=digest(record),
                                 exit=proc.returncode, elapsed_ns=elapsed))
    print("Retain separately", digest(stage/"end.json"), flush=True)
    return proc.returncode


def verify(stage, expected):
    require(digest(stage/"end.json") == expected, "changed campaign receipt")
    end = read(stage/"end.json")
    require(digest(stage/"start.json") == end["start"] and read(stage/"common-adapters.json") == overrides(stage)
            and 0 < end["elapsed_ns"] <= src.POLICY["seconds"]*10**9, "changed run parameters")
    root, exe, env, proof = context(stage)
    checked_start(stage, exe, proof, expected)
    code = ("import current_common as c,json,sys; from pathlib import Path; "
            "d=Path(sys.argv[1]); p=json.loads((d/'plan.json').read_bytes()); "
            "print(json.dumps(c.review(d/'common-native',p,sys.argv[2],sys.argv[3])))")
    result = json.loads(run(root, exe, "-B", "-c", code, stage, proof["images"]["coaptic"],
                            end["results"], env=env))
    require({k: v["sha256"] for k, v in result["images"].items()} == proof["images"]
            and end["exit"] == int(bool(set(result["counts"]) & {"FAIL", "BLOCKED"})),
            "wrong campaign image or strict exit")
    return dict(result=result, proof=proof, end=end, receipt=expected)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", type=Path)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--capture", action="store_true")
    action.add_argument("--verify", metavar="END_SHA256")
    args = parser.parse_args()
    if args.capture:
        sys.exit(collect(args.stage.resolve()))
    print(verify(args.stage.resolve(), args.verify)["result"]["counts"])
