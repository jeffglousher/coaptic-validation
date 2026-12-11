"""Join the host diagnostics with a complete common run without assigning qualification."""
import argparse
import json
from pathlib import Path
import sys

from report import render

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools/benchmark"))
from host_control import regrade


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def combine(common, host):
    core = host["build"]["sources"]["core"]["commit"]
    if (common["implementations"]["coaptic"].get("built_checkout_commit") != core
            or common["suite_checkout"]["dirty"] is not False
            or common["coaptic_checkout"] != {"candidate_commit": core, "dirty": False}):
        raise ValueError("candidate identity mismatch or dirty common source")
    if host["comparison"] != regrade(host):
        raise ValueError("host summary does not agree with raw evidence")
    if common["environment"]["platform"] != host["platform"]:
        raise ValueError("different host platforms")
    if common["peer_builds"]["libcoap"].get("commit") != "851533c3cf63d16984d370ce39d586ecb3694971":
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
        key = row.get("implementation", row.get("client"))
        identity = (row["case"], row["role"], key, row.get("server"))
        if identity not in expected:
            raise ValueError("unexpected or repeated common cell")
        expected.remove(identity)
        if row["status"] == "PASS":
            if row["case"] == "S-OSCORE-KAT":
                case = next(c for c in common["cases"] if c["id"] == row["case"])
                if row["observed"]["stdout"].split() != ["OSCORE-C1", *case["expected_" + row["role"]]]:
                    raise ValueError("wrong vector output")
            elif not row.get("observed", {}).get("datagrams"):
                raise ValueError("measured UDP pass without datagrams")
    if expected:
        raise ValueError("missing common cells")
    return dict(common, host_control=host, suite_readiness="PARTIAL", coaptic_qualification="NOT TESTED")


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
