"""Negative controls for the five-stack accounting and observed failure prefix."""
from copy import deepcopy
import json
from pathlib import Path
import sys

from release_inventory import audit, inventory


def check(r):
    audit(r)
    for name in ("remove", "exclude", "artifact", "peer", "bit", "mid", "port",
                 "token", "fragment", "direction", "extra", "failure", "ready", "qualified",
                 "drop_peer", "wrong_source", "total"):
        latest = deepcopy(r["discovery_run"])
        plan = deepcopy(r["release_inventory"])
        record = dict(r, discovery_run=latest, release_inventory=plan)
        rows = latest["results"]
        row = next(x for x in rows if x["role"] == "pair" and x["status"] == "FAIL")
        packets = row["observed"]["datagrams"]
        if name == "remove":
            rows.remove(row)
        elif name == "exclude":
            row.pop("observed")
            row.update(status="NOT APPLICABLE", reason="missing prerequisite")
        elif name == "artifact":
            latest["implementations"][row["client"]]["adapter"] = "BLOCKED"
        elif name == "peer":
            row["server"] = row["client"]
        elif name == "bit":
            packets[-1]["hex"] = packets[-1]["hex"][:-2] + "12"
        elif name == "mid":
            packets[-1]["hex"] = packets[0]["hex"][:8] + packets[-1]["hex"][8:]
        elif name == "port":
            packets[-1]["peer_port"] = 0
        elif name == "token":
            packets[-1]["hex"] = packets[-1]["hex"][:8] + "0000000000000000" + packets[-1]["hex"][24:]
        elif name == "fragment":
            for packet in packets[2:4]:
                packet["hex"] = packet["hex"][:-2] + "00"
        elif name == "direction":
            packets[-1]["direction"] = "relay-to-server"
        elif name == "extra":
            packets.append(packets[-1])
        elif name == "failure":
            row["reason"] = "server timeout"
        elif name == "ready":
            record["suite_readiness"] = "PASS"
        elif name == "qualified":
            record["coaptic_qualification"] = "PASS"
        elif name == "drop_peer":
            plan["stacks"].pop()
        elif name == "wrong_source":
            plan["source"] = "common_recheck"
        else:
            plan["rows"][0][2] -= 1
        try:
            if name in ("ready", "qualified", "drop_peer", "wrong_source", "total"):
                audit(record)
            else:
                inventory(latest)
        except ValueError:
            continue
        raise AssertionError("accepted inventory alteration " + name)
    for field in ("core", "suite", "adapter", "integer"):
        run = deepcopy(r["discovery_run"])
        plan = deepcopy(r["release_inventory"])
        if field == "core":
            plan["core"] = run["coaptic_checkout"]["candidate_commit"] = "0" * 40
            run["implementations"]["coaptic"]["built_checkout_commit"] = plan["core"]
        elif field == "suite":
            plan["suite"] = run["suite_checkout"]["commit"] = "1" * 40
        elif field == "adapter":
            run["implementations"]["aiocoap"]["bundled_adapter_source_sha256"] = "0" * 64
        else:
            plan["rows"][0][2] = float(plan["rows"][0][2])
        try:
            audit(dict(r, discovery_run=run, release_inventory=plan))
        except ValueError:
            continue
        raise AssertionError("accepted synchronized mutation " + field)
    print("Rejected 21 release inventory alterations")


if __name__ == "__main__":
    check(json.loads(Path(sys.argv[1]).read_bytes()))

