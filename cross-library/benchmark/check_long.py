"""Bind the second R-SERVER-1800 campaign to the rebuilt candidate and replay locally."""
import base64
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import sys

from check_soak import alias, reject
from replay import require
from soak_audit import COUNT, PEERS, PERIOD, POLICY, grade, source_hashes, unpack

RUNNER = "51d74b30f9d97229b51622523e9fd1c60c2ab935"
BUILD = "e074b504b86b38beed4323993f4ebdb1a90405a0"
CORE = "09e83572a908938a4053e76baca90761962c8c9f"
COMMON = "bf70a4e521410af6e6222d455ea4648ae112c1948d22da62ec77e3f5953afabd"
SOURCES = "481472857d28768488b0a141a757828611ca7b7b6fca61cee7a8d1cc64540e3c"
PLAN = "e2cb708927e6de8fa72f3f5005ded65a599d3b7740fa741f35b8807a5ce21cf5"
# Captured before completion. Replacing the data with the older successful
# run must fail even when both campaigns used exactly the same policy.
FIRST = "d0f4180a4ebd740a29fb9bc94734e7aac3272178ef11991e19db1247b1eb5a41"


def digest(value):
    return sha256(json.dumps(value, sort_keys=True, allow_nan=False).encode()).hexdigest()


def unique(items):
    result = dict(items)
    require(len(items) == len(result), "duplicate receipt field")
    return result


def collect(root):
    root = Path(root)
    files = [root / f"{i:02}.json.gz" for i in range(COUNT)]
    require(not (root / "failure.json").exists() and (root / "finish.json").is_file()
            and (root / "plan.json").is_file(), "interrupted trial")
    require(sorted(root.glob("*.json.gz")) == files and all(p.is_file() for p in files),
            "incomplete or unexpected epochs")
    require(all(p.stat().st_size <= 196608 for p in files), "oversize epoch file")
    return dict(plan=json.loads((root / "plan.json").read_bytes(), object_pairs_hook=unique),
                finish=json.loads((root / "finish.json").read_bytes(), object_pairs_hook=unique),
                sources=source_hashes(), epochs=[base64.b64encode(p.read_bytes()).decode() for p in files])


def preflight(plan, common, sources):
    require(digest(common) == COMMON, "wrong common preflight")
    require(digest(sources) == SOURCES and sources == source_hashes(), "changed source")
    require(digest(plan) == PLAN and plan["source"] == RUNNER and plan["policy"] == POLICY,
            "changed runner or comparison policy")
    require(plan["core"] == common["coaptic_checkout"] == dict(candidate_commit=CORE, dirty=False)
            and plan["suite"] == common["suite_checkout"] == dict(commit=BUILD, dirty=False),
            "changed build or Coaptic revision")
    peers = common["implementations"]
    build = common["bundled_build"]
    require(build["verified_clean_checkout"] is True and build["exit"] == 0
            and "--locked" in build["command"] and peers["coaptic"]["built_checkout_commit"] == CORE,
            "wrong build receipt")
    hashes = {k: peers[k]["executable_sha256"] for k in PEERS}
    require(plan["hashes"] == hashes and len(set(hashes.values())) == len(PEERS)
            and peers["aiocoap"]["bundled_adapter_source_sha256"] == plan["adapter"],
            "wrong adapter or binary")
    for key, target in (("coaptic", "coaptic-udp"), ("coap-rs", "coap-rs-peer")):
        require(build["artifacts"][target] == dict(sha256=hashes[key], fresh=False),
                "missing Rust rebuild")
    for key in PEERS:
        require(peers[key]["adapter"] == "READY", "server unavailable")
        for case in ("P-GET", "P-BLOCK2"):
            matches = [r for r in common["results"] if r["case"] == case and r["role"] == "server"
                       and r["implementation"] == key]
            require(len(matches) == 1 and matches[0]["status"] == "PASS", "missing server preflight")


def verify_interruption(section, common):
    require(section["status"] == "PARTIAL" and len(section["epochs"]) == 43
            and section["plan"]["source"] == "75af47bc672efe7200c851cd189854da4699b8da",
            "wrong interrupted campaign")
    preflight(dict(section["plan"], source=RUNNER), common, section["sources"])
    grade([unpack(data) for data in section["epochs"]], 44*PERIOD, interrupted_epochs=43)


def verify(section, common):
    require({"plan", "sources", "finish", "epochs"} <= section.keys()
            and "failure" not in section, "missing terminal receipt or recorded failure")
    plan, finish, epochs = section["plan"], section["finish"], section["epochs"]
    preflight(plan, common, section["sources"])
    require(set(finish) == {"adapter", "duration_ns", "hashes", "alive"}
            and finish["adapter"] == plan["adapter"] and finish["hashes"] == plan["hashes"],
            "changed executable or adapter at end")
    require(set(finish["alive"]) == set(PEERS) and all(v is True for v in finish["alive"].values()),
            "server exited")
    duration = finish["duration_ns"]
    require(type(duration) is int and duration >= COUNT * PERIOD and type(epochs) is list
            and len(epochs) == COUNT, "incomplete trial")
    require(isinstance(epochs[0], str) and len(epochs[0]) <= 262144
            and sha256(base64.b64decode(epochs[0], validate=True)).hexdigest() == FIRST,
            "wrong candidate epochs")
    decoded = [unpack(data) for data in epochs]
    result = grade(decoded, duration)
    for epoch in decoded:
        for peer in PEERS:
            reads = epoch[peer]["reads"]
            require(reads[0]["datagrams"][0]["local_port"] != reads[-1]["datagrams"][0]["local_port"],
                    "archive no longer demonstrates a changed client port")
    return result


def alias_recovery(section):
    import gzip
    epoch = unpack(section["epochs"][1])
    reads = epoch["coaptic"]["reads"]
    for read in reads[-2:]:
        for packet in read["datagrams"]:
            packet["local_port"] = reads[0]["datagrams"][0]["local_port"]
    section["epochs"][1] = base64.b64encode(gzip.compress(json.dumps(epoch).encode())).decode()


def controls(section, common):
    result = verify(section, common)
    mutations = (
        alias_recovery,
        lambda s: s.pop("finish"),
        lambda s: s.update(failure=True),
        lambda s: s["plan"].update(source=BUILD),
        lambda s: s["plan"]["policy"].update(service_ns=999_999_999),
        lambda s: s["sources"].update({"wire.py": "0"*64}),
        lambda s: s["finish"]["alive"].update(coaptic=1),
        lambda s: s["finish"]["hashes"].update(coaptic="0"*64),
        lambda s: s["finish"].update(adapter="0"*64),
        lambda s: s["finish"].update(duration_ns=COUNT*PERIOD - 1),
        lambda s: s["epochs"].pop(),
        lambda s: s["epochs"].reverse(),
        lambda s: s["epochs"].__setitem__(1, "invalid%"),
    )
    for mutate in mutations:
        altered = deepcopy(section)
        mutate(altered)
        reject(verify, altered, common)
    reject(verify, section, dict(common, coaptic_checkout=dict(candidate_commit=BUILD, dirty=False)))
    epochs = [unpack(data) for data in section["epochs"]]
    duration = section["finish"]["duration_ns"]
    changed = deepcopy(epochs[0])
    alias(changed)
    reject(grade, [changed, *epochs[1:]], duration)
    reject(grade, [epochs[0], epochs[0], *epochs[2:]], duration)
    # A real over-budget sample fails the affected peer without penalizing
    # other servers or discarding a complete campaign.
    changed = deepcopy(epochs[1])
    changed["coaptic"]["after"]["private"] = (
        epochs[0]["coaptic"]["after"]["private"] + POLICY["growth_bytes"] + 1)
    failed = grade([epochs[0], changed, *epochs[2:]], duration)
    require(failed["coaptic"]["status"] == "FAIL" and
            all(failed[k] == result[k] for k in PEERS if k != "coaptic"), "growth isolation")
    print(f"Rejected {len(mutations)+3} inconsistencies and isolated excessive growth.")
    return result


if __name__ == "__main__":
    record = json.loads(Path(sys.argv[1]).read_bytes())
    print(json.dumps(controls(record["candidate_soak"], record["candidate_common"]), indent=2))
