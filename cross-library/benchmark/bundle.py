"""Join the host diagnostics with a complete common run without assigning qualification.

Use the cases.json and capabilities.json from the recorded suite_checkout.commit.
For older runs, use a checkout with those catalogs and a compatible replay schema.
"""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys

from report import render
from replay import replay_pass, replay_receipt

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools/benchmark"))
from host_control import regrade


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def verify_catalog(common):
    # The recorded case list is evidence, not its own acceptance policy.
    here = Path(__file__).resolve().parent
    # These frozen runs predate the discovery fixture. Never turn their
    # untested rows into measured results using a newer case definition.
    original = common["suite_checkout"]["commit"] in (
        "bfa243bbf25edfaeb3de768701f49bea256f6dc8", "ec173dd6d39c8a850f7b07efe7476821f24ca3d8",
    )
    catalog_file = here / ("evidence/windows-20261211/cases-original.json" if original else "cases.json")
    policy = {"cases.json": catalog_file, "capabilities.json": here / "capabilities.json"}
    if not original:
        policy["discovery.py"] = here / "discovery.py"
    for name, path in policy.items():
        lf = path.read_bytes().replace(b"\r\n", b"\n")
        if common["input_sha256"].get(name) not in {
            sha256(lf).hexdigest(), sha256(lf.replace(b"\n", b"\r\n")).hexdigest(),
        }:
            raise ValueError(f"unmatched benchmark input {name}")
    catalog = load(catalog_file)
    inventory = load(here / "capabilities.json")
    if any(common.get(k) != catalog[k] for k in ("schema", "profile", "cases")):
        raise ValueError("case catalog mismatch: use the recorded suite revision")
    peers = common["implementations"]
    if (common["standards"] != inventory["standards"]
            or set(peers) != {entry["id"] for entry in inventory["implementations"]}):
        raise ValueError("capability inventory mismatch")
    for entry in inventory["implementations"]:
        impl = peers[entry["id"]]
        if any(impl.get(k) != v for k, v in entry.items()):
            raise ValueError("changed capability declaration")
        control = impl.get("receipt_control")
        if control and control["status"] == "PASS":
            replay_receipt(control)
    return {case["id"]: case for case in catalog["cases"]}


def verified_artifact(common, key, retained=None):
    impl = common["implementations"][key]
    if (impl["adapter"] != "READY" or not impl.get("observed_version")
            or impl.get("observed_version") != impl.get("expected_version")):
        raise ValueError("PASS without ready, version-matched adapter")
    if not impl.get("bundled_adapter"):
        return impl.get("adapter_artifact_sha256")
    if impl["observed_version"].removeprefix("libcoap ") != impl["version"]:
        raise ValueError("bundled implementation version differs from catalog")
    if key == "aiocoap":
        return impl.get("bundled_adapter_source_sha256")
    rust = {"coaptic": "coaptic-udp", "coap-rs": "coap-rs-peer", "coap-lite": "coap-lite-peer"}
    if key in rust:
        build = common["bundled_build"]
        if build.get("exit") != 0 or build.get("verified_clean_checkout") is not True:
            raise ValueError("unverified bundled Rust build")
        artifact = build["artifacts"][rust[key]]
    elif retained is not None and key in ("go-coap", "libcoap"):
        expected = verified_artifact(retained, key)
        if (not expected or impl.get("executable_sha256") != expected
                or impl.get("built_in_run") or key in common["peer_builds"]):
            raise ValueError("different retained control")
        return expected
    else:
        artifact = common["peer_builds"][key]
    if ("error" in artifact or impl.get("built_in_run") is not True
            or artifact.get("sha256") != impl.get("executable_sha256")):
        raise ValueError("executed artifact differs from build")
    return impl.get("executable_sha256")


def combine(common, host):
    verify_common(common)
    if host["build"]["sources"]["core"]["commit"] != common["coaptic_checkout"]["candidate_commit"]:
        raise ValueError("host and common candidate differ")
    if host["comparison"] != regrade(host):
        raise ValueError("host summary does not agree with raw evidence")
    if common["environment"]["platform"] != host["platform"]:
        raise ValueError("different host platforms")
    return dict(common, host_control=host, suite_readiness="PARTIAL", coaptic_qualification="NOT TESTED")


def verify_common(common, retained=None):
    cases = verify_catalog(common)
    core = common["coaptic_checkout"]["candidate_commit"]
    if (not isinstance(core, str) or len(core) != 40
            or common["implementations"]["coaptic"].get("built_checkout_commit") != core
            or common["suite_checkout"]["dirty"] is not False
            or common["coaptic_checkout"]["dirty"] is not False):
        raise ValueError("candidate identity mismatch or dirty common source")
    receipt = common if retained is None else retained
    if receipt["peer_builds"]["libcoap"].get("commit") != "851533c3cf63d16984d370ce39d586ecb3694971":
        raise ValueError("missing stock C build")
    expected = set()
    for case in common["cases"]:
        for key in common["implementations"]:
            if case["role"] == "pair":
                expected.update((case["id"], "pair", key, other)
                                for other in common["implementations"] if other != key)
            else:
                roles = ("client", "server") if case["role"] == "both" else (case["role"],)
                expected.update((case["id"], role, key, None) for role in roles)
    for row in common["results"]:
        if row["role"] == "pair":
            if "implementation" in row or not row.get("client") or not row.get("server"):
                raise ValueError("invalid pair identity")
            key = row["client"]
        else:
            if "client" in row or "server" in row:
                raise ValueError("invalid single endpoint identity")
            key = row["implementation"]
        identity = (row["case"], row["role"], key, row.get("server"))
        if identity not in expected:
            raise ValueError("unexpected or repeated common cell")
        expected.remove(identity)
        if (row["case"] == "P-DISCOVERY" and key == "coap-lite"
                and cases[row["case"]].get("kind") == "discovery"
                and common["implementations"][key].get("bundled_adapter")
                and row["status"] != "NOT APPLICABLE"):
            raise ValueError("bundled codec has no discovery directory")
        if row["status"] not in ("PASS", "FAIL", "BLOCKED", "PARTIAL", "NOT TESTED",
                                 "NOT IMPLEMENTED", "NOT APPLICABLE"):
            raise ValueError("unknown common status")
        if (row["status"] == "PASS") != (row.get("reason") == "Observed the declared acceptance criteria."):
            raise ValueError("verdict contradicts acceptance summary")
        if row["status"].startswith("NOT ") and "observed" in row:
            raise ValueError("unmeasured verdict with observations")
        if row["status"] == "PASS":
            case = cases[row["case"]]
            artifact = verified_artifact(common, key, retained)
            if not artifact:
                raise ValueError("missing adapter identity")
            if row["role"] == "pair":
                server = verified_artifact(common, row["server"], retained)
                if not server or artifact == server:
                    raise ValueError("missing or identical pair artifacts")
            if row["role"] in ("client", "pair") and case.get("kind") != "oscore-c1":
                if common["implementations"][key].get("receipt_control", {}).get("status") != "PASS":
                    raise ValueError("missing client receipt control")
            replay_pass(case, row)
    if expected:
        raise ValueError("missing common cells")


def compare_recheck(common, repeat):
    """Report changes by cell, keeping source identities and host controls separate."""
    verify_common(repeat)
    def identities(record):
        return {(r["case"], r["role"], r.get("implementation", r.get("client")), r.get("server")):
                r["status"] for r in record["results"]}
    old, new = identities(common), identities(repeat)
    if old.keys() != new.keys():
        raise ValueError("different common case inventory")
    return [(key, old[key], value) for key, value in new.items() if old[key] != value]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("common", type=Path)
    parser.add_argument("host", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    result = combine(load(args.common), load(args.host))
    args.output.mkdir(parents=True, exist_ok=False)
    path = args.output / "results.json"
    path.write_text(json.dumps(result, indent=2, allow_nan=False), encoding="utf-8")
    (args.output / "matrix.md").write_text(render(load(path)), encoding="utf-8")


if __name__ == "__main__":
    main()
