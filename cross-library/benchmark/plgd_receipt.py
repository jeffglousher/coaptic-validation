"""Repeat only native wire flows with the same Go and C binaries as the prior Q repair."""
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import sys

from plgd_report import RUNS, documents, fixture, check_go_blocks, p, require

CORE = "1e43e5129076c8dc650d0ac5868d9eacc092ea2b"
IMAGE = "0efbc116a8a3a3fee95f35141d032ff8a3d99b12c6664d9e31a35c16862afa57"
RECEIPT = "e816eb911ca83fe1f2a112d57e092aa6a9c5b0f6837a388176f201b93e491746"
BINS = dict(p.RECHECK["binaries"], coaptic=IMAGE)
ORDER = [(c,s,f) for c,s in p.DIRECTIONS for f in p.STEPS]
POLICY = dict({k:v for k,v in p.RECHECK.items() if k != "vectors"},
              schema="plgd-wire/1", binaries=BINS, rust=CORE, order=ORDER,
              control=RUNS[-1][-1], oracle="plgd_native.check_row and plgd_report.fixture",
              coverage="Twelve wire operations only. No new upstream package or Python peer run. "
                       "Use the same protocol criteria as the dc685f9 recheck. Only Coaptic changes. "
                       "Keep failed and incomplete observations separate. No timing rank.")


def inputs(stage):
    core = p.q.ROOT/"coaptic"
    require(not p.b.git(p.q.ROOT,"status","--porcelain") and not p.b.git(core,"status","--porcelain")
            and p.b.git(core,"rev-parse","HEAD") == CORE, "different checkout")
    folder = stage/"q-1e43e51"
    images = dict(p.paths(stage),coaptic=folder/"peer-coaptic.exe")
    require({k:p.b.digest(path) for k,path in images.items()} == BINS and
            p.b.digest(folder/"rust.json") == RECEIPT, "different wire peers")
    proof = json.loads((folder/"rust.json").read_bytes())
    require(p.b.digest(folder/"rust-build.jsonl") == proof["log"], "changed build log")
    old = documents()[-1]["inputs"]
    require(old["python"] == p.platform.python_version() and old["platform"] == p.platform.platform()
            and old["arch"] == p.platform.machine() and old["sources"] == p.sources(),
            "changed observation environment")
    return images, dict(suite=p.b.git(p.q.ROOT,"rev-parse","HEAD"), rust=proof,
                        collector=sha256(Path(__file__).read_bytes().replace(b"\r\n",b"\n")).hexdigest(),
                        control=RUNS[-1][-1], images=BINS)


def regrade(runs):
    previous = 0
    verdicts = []
    require(set(runs) == {f"{c}->{s}/{flow}" for c,s,flow in ORDER}, "wrong population")
    for client, server, flow in ORDER:
        key = f"{client}->{server}/{flow}"
        row = runs[key]
        status, reason = "PASS", ""
        if "incomplete" in row:
            status, reason = "BLOCKED", row["incomplete"]
        else:
            try:
                p.check_row(row,client,server,flow,previous)
                fixture(row,client)
                if client == p.GO and flow == "upload":
                    check_go_blocks(row,False)
            except (ValueError, RuntimeError, AssertionError, p.q.wire.Mismatch) as exc:
                status, reason = "FAIL", type(exc).__name__
            previous = row["steps"][-1]["finish"]
        verdicts.append(dict(id=key, client=client, server=server, flow=flow, status=status,
                             reason=reason, datagrams=sum(len(st["trace"]) for st in row.get("steps",[]))))
    return verdicts


def capture(stage, dest):
    require(not dest.exists() and not dest.is_relative_to(p.q.ROOT), "fresh private file")
    images, info = inputs(stage)
    results = dict(policy=POLICY, inputs=info, started=datetime.now(timezone.utc).isoformat(), runs={})
    for c,s,flow in ORDER:
        key = f"{c}->{s}/{flow}"
        peers = dict(images)
        peers[p.GO] = images["protected" if flow == "oscore" else "qmatch"]
        try:
            results["runs"][key] = p.observe(peers,c,s,flow)
        except Exception as exc:
            results["runs"][key] = dict(incomplete=type(exc).__name__)
    results["finished"] = datetime.now(timezone.utc).isoformat()
    require(inputs(stage) == (images,info), "changed inputs")
    results["summary"] = regrade(results["runs"])
    raw = p.encoded(results)
    require(len(raw) <= 512*1024, "capture budget")
    with dest.open("xb") as stream:
        stream.write(raw)
    print(sha256(raw).hexdigest(), len(raw))
    for row in results["summary"]:
        print(row["id"], row["status"], row["datagrams"])


if __name__ == "__main__":
    capture(*(Path(p).resolve() for p in sys.argv[1:]))
