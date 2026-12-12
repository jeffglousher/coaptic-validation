"""Recheck the current common matrix with explicitly retained C and Go binaries."""
from collections import Counter
from copy import deepcopy
import json
from pathlib import Path
import sys

from release_inventory import audit, inventory
from replay import require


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
