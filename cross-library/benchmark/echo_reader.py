"""Require the complete private Echo roster and all individual receipts."""
import argparse
from collections import Counter
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path

import echo_campaign as live
import echo_replay as replay
import fresh_sources as src
from replay import require


def canonical(value):
    return (json.dumps(value,indent=2,sort_keys=True,allow_nan=False)+"\n").encode()


def digest(value):
    return sha256(canonical(value)).hexdigest()


def review(raw, observer, receipt, plan_digest):
    require(digest(raw) == receipt, "different Echo capture")
    plan = raw["plan"]
    require(digest(plan) == plan_digest and plan["observer"] == observer
            and plan["collector"] == live.client.pins.code_hash(Path(live.__file__))
            and plan["policy"] == live.POLICY and plan["schedule"] == live.schedule(),
            "changed Echo observer, policy or schedule")
    proof = plan["inputs"]
    require(proof["source"]["suite"] == live.location.SUITE and proof["source"]["core"] == src.CANDIDATE
            and proof["source"]["libcoap"] == src.LIBCOAP and proof["source"]["aiocoap"] == src.AIOCOAP
            and proof["build"] == live.location.BUILD and proof["source"]["common"] == live.client.pins.RECEIPT
            and set(proof["images"]) == set(live.ACTORS), "incorrect POST builds")
    require(datetime.fromisoformat(raw["finished"]).tzinfo == timezone.utc, "missing UTC completion time")
    return replay.grades(raw["rows"])


def load(stage, directory, observer, receipt, plan_digest):
    path = directory/"record.json"
    names = {"plan.json","record.json"} | {f"{slot:03}.json" for slot in range(80)}
    require({p.name for p in directory.iterdir()} == names and path.stat().st_size <= 2*1024**2,
            "incorrect Echo receipt inventory")
    require(src.digest(path) == receipt and src.digest(directory/"plan.json") == plan_digest,
            "incorrect Echo source digests")
    raw = src.read(path)
    rows = review(raw, observer, receipt, plan_digest)
    for slot,row in enumerate(raw["rows"]):
        require((directory/f"{slot:03}.json").read_bytes() == canonical(row),
                f"Echo receipt changed at slot {slot}")
    require(raw["plan"]["inputs"] == live.inputs(stage)[2], "different native POST binaries or package")
    return dict(raw=raw,rows=rows)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage",type=Path)
    parser.add_argument("directory",type=Path)
    parser.add_argument("observer")
    parser.add_argument("receipt")
    parser.add_argument("plan")
    args = parser.parse_args()
    rows = load(args.stage.resolve(),args.directory.resolve(),args.observer,args.receipt,args.plan)["rows"]
    print("Attempted",len(rows),"of",len(live.schedule()),"scheduled")
    for actor in live.ACTORS:
        print(actor,Counter((r["case"],r["status"],r["retries"],r["application"])
                            for r in rows if r["actor"] == actor))
    raise SystemExit(int(any(r["status"] != "PASS" for r in rows)))
