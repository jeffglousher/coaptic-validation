"""Recheck the current common matrix with explicitly retained C and Go binaries."""
from collections import Counter
from copy import deepcopy
import json
from pathlib import Path
import sys

from release_inventory import CODEC_ONLY, STACKS, audit, inventory
from replay import require


def expected_gap(case, actors, implementations):
    """Account for non-execution in this specific bundled run, independently of the verdict."""
    if case.get("pending"):
        return "NOT TESTED", case["pending"]
    cid = case["id"]
    if actors[0] == "coap-lite" and cid in CODEC_ONLY:
        return "NOT APPLICABLE", CODEC_ONLY[cid]
    for key in actors:
        if key not in (*STACKS, "coap-lite"):
            return "NOT TESTED", implementations[key]["name"] + ": No benchmark adapter configured."
    if cid == "S-OSCORE-KAT" and actors[0] in ("libcoap", "go-coap", "coap-rs"):
        return "NOT TESTED", "The bundled UDP adapter does not expose OSCORE derivation."
    if "coap-lite" in actors and cid in ("P-BLOCK2", "R-BLOCK2-LOSS", "I-BLOCK2", "I-BLOCK2-LOSS"):
        return "NOT TESTED", "The bundled coap-lite fixture does not wire its block-wise API."
    return None


def check_dispositions(common):
    # This capture used six ready adapters and three catalog entries only.
    # Never assume the same prerequisites for a different build.
    impls = common["implementations"]
    for key, impl in impls.items():
        if key in (*STACKS, "coap-lite"):
            require(impl["adapter"] == "READY" and impl.get("bundled_adapter") is True,
                    "changed bundled adapter scope")
        else:
            require(impl["adapter"] == "NOT TESTED" and impl.get("reason") == "No benchmark adapter configured.",
                    "changed catalog-only scope")
    cases = {c["id"]: c for c in common["cases"]}
    for row in common["results"]:
        actors = (row["client"], row["server"]) if row["role"] == "pair" else (row["implementation"],)
        # replay_m_failure ends at the offending request. No drop or
        # successful recovery can have happened in this trace.
        if row["status"] == "FAIL":
            fields = {"datagrams", "elapsed_ms"}
            if row["role"] == "client":
                fields.add("blocks")
            require(set(row["observed"]) == fields, "unexpected observations before the offending follow-up")
        gap = expected_gap(cases[row["case"]], actors, impls)
        if gap is None:
            require(row["status"] in ("PASS", "FAIL"), "missing measured outcome")
        else:
            require((row["status"], row["reason"]) == gap, "unsupported disposition or reason")


def verify(record):
    latest = record["candidate_common"]
    earlier = record["discovery_run"]
    require(latest["suite_checkout"] == dict(commit="e074b504b86b38beed4323993f4ebdb1a90405a0", dirty=False)
            and latest["coaptic_checkout"]["candidate_commit"] == record["candidate_process"]["capture"]["source"],
            "unexpected common revision")
    artifacts = latest["bundled_build"]["artifacts"]
    require(artifacts["coaptic-udp"]["fresh"] is False and
            artifacts["coaptic-udp"]["sha256"] != earlier["bundled_build"]["artifacts"]["coaptic-udp"]["sha256"],
            "missing candidate rebuild")
    rows = inventory(latest, retained=earlier)
    check_dispositions(latest)

    def cells(run):
        return {(r["case"], r["role"], r.get("implementation", r.get("client")), r.get("server")):
                r["status"] for r in run["results"]}
    current, old = cells(latest), cells(earlier)
    require(current.keys() == old.keys(), "different comparison cells")
    return rows, Counter(current.values()), [(key, old[key], v) for key, v in current.items() if old[key] != v]


if __name__ == "__main__":
    record = json.loads(Path(sys.argv[1]).read_bytes())
    audit(record)
    rows, counts, changes = verify(record)
    for mutation in (
        lambda x: x["implementations"]["go-coap"].update(executable_sha256="0"*64),
        lambda x: x["implementations"]["libcoap"].update(built_in_run=True),
        lambda x: x["bundled_build"]["artifacts"]["coaptic-udp"].update(fresh=True),
        lambda x: x["results"].pop(),
        lambda x: x["cases"][0].pop("body"),
        lambda x: next(r for r in x["results"] if r["status"] == "FAIL").update(reason="unrelated"),
    ):
        altered = deepcopy(record["candidate_common"])
        mutation(altered)
        try:
            verify({**record, "candidate_common": altered})
        except ValueError:
            continue
        raise AssertionError("accepted altered common run")
    print(f"Replayed {sum(counts.values())} candidate cells. Rejected six alterations.")
