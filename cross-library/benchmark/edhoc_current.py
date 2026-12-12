"""Redact the December method-3 run. Never export a transcript or a session key."""
from hashlib import sha256
import json
from pathlib import Path

import edhoc_evidence as evidence
from replay import require

CORE = "e07fcaddd5ba6526990d974eeef7570d9b73759a"
SUITE = "f912b2b103f212ea030227c6731211d482e458b3"
PEER = "0363bd3af02265e919e888b60ccffb4606b68f16"
LOCK = "e739dd4b7ea7588113c074e08209ff91f2ef46cb118f8279f52db0d06ec8687f"
LOG = "2eeeb332ed45f8ac8ae1069b25359b9a5fcd44a7c670101c7e708d3728233769"
EXAMPLES = dict(profiles="edhoc_peer", udp="edhoc_udp_peer", options="edhoc_udp_peer",
                wire="edhoc_udp_peer", recovery="edhoc_recovery_peer")
FEATURES = ["default", "edhoc", "oscore", "std"]


# Exactly the reviewed projection. Check before writing any bytes because
# upstream platform strings and CONFIG values may contain identifying data.
BUILD = "ba598bca79662d6ba7d1d1755dacdcbc1be219672819ccbd7adf8778fcd64945"
CAMPAIGNS = {
    "profiles": "d138b127efac63f7e4b73cce74430e0a2a77e514aa45e62812bcab92e99ebddd",
    "udp": "c777cf1549b3dc9048f7d232d2b6f3879a60584a02e5061356861bea1f4ecd87",
    "options": "da0fe117b1e5c7c5f0e874f6387900d702f7215cb71589fa0cf85029a5c64c06",
    "wire": "2896d253dcce097bcbbc7649c3a2dd1371a05136706b2c4f690d589061809a5b",
    "recovery": "7ff72a48c3e27b8737b10f427cf2bae951506439ce85145d0e2134d79d76d6de",
}


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def collect(raw, stage, lock):
    # This receipt describes this specific clean build. Other builds need their own
    # toolchain and input records, even when Cargo emits the same program names.
    build = stage / "build.log"
    require(digest(build) == LOG and digest(lock) == LOCK, "different build inputs")
    units = {}
    for line in build.read_text(encoding="utf8").splitlines():
        if not line.startswith("{"):
            continue
        item = json.loads(line)
        if item["reason"] != "compiler-artifact":
            continue
        name = item["target"]["name"]
        if name not in {"coaptic", *EXAMPLES.values()}:
            continue
        require(name not in units, "ambiguous build")
        units[name] = {k:item[k] for k in ("fresh", "profile", "features")}
        if item["executable"]:
            require(Path(item["executable"]).name == name + ".exe", "unexpected binary")
            units[name]["sha256"] = digest(stage / (name + ".exe"))
    runs = {key:evidence.export(key,raw/(key+".json")) for key in EXAMPLES}
    receipt = dict(schema="edhoc-current/1", suite=SUITE, core=CORE, lock_sha256=LOCK,
                   build_sha256=LOG, rustc="1.99.0 b940084d7", cargo="1.99.0",
                   target="x86_64-pc-windows-msvc", dev_coaptic_codegen_units=15,
                   units=units, campaigns=runs)
    verify(receipt)
    return receipt


def verify(doc):
    require(doc["schema"] == "edhoc-current/1" and doc["suite"] == SUITE
            and doc["core"] == CORE and doc["build_sha256"] == LOG
            and doc["lock_sha256"] == LOCK and doc["dev_coaptic_codegen_units"] == 15,
            "wrong method-3 source or build")
    require(evidence.checksum({k:v for k,v in doc.items() if k != "campaigns"}) == BUILD,
            "unreviewed build record")
    units = doc["units"]
    require(set(units) == {"coaptic", *EXAMPLES.values()}, "missing build unit")
    for unit in units.values():
        require(unit["fresh"] is False and unit["features"] == FEATURES
                and unit["profile"] == dict(opt_level="0", debuginfo=2, debug_assertions=True,
                                            overflow_checks=True, test=False), "stale or different build")
    runs = doc["campaigns"]
    evidence.verify(runs)
    require({k:v["checksum"] for k,v in runs.items()} == CAMPAIGNS,
            "unreviewed method-3 projection")
    for kind, run in runs.items():
        require(run["sources"]["core"]["commit"] == CORE
                and run["sources"]["companion"]["commit"] == SUITE
                and run["sources"] == runs["profiles"]["sources"], "mixed campaign sources")
        if "native" in run:
            require(run["native"]["source_revisions"]["libedhoc"] == PEER, "wrong peer source")
        require(run["binaries"]["coaptic"] == units[EXAMPLES[kind]]["sha256"],
                "wrong method-3 fixture")
        if kind == "options":
            require(run["binaries"]["recovery"] == units[EXAMPLES["recovery"]]["sha256"],
                    "wrong recovery fixture")
    require(runs["profiles"]["native"]["source_revisions"]["libedhoc"] == PEER,
            "missing independent source record")


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("raw", "stage", "lock", "output"):
        parser.add_argument(arg, type=Path)
    a = parser.parse_args()
    record = collect(a.raw, a.stage, a.lock)
    with a.output.open("x", encoding="utf8", newline="\n") as stream:
        json.dump(record, stream, indent=2, allow_nan=False)
        stream.write("\n")
    print(digest(a.output))
