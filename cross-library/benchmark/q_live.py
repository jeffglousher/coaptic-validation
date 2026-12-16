"""Run a serial, bounded RFC 9177 diagnostic on the retained native-pair build."""
from hashlib import sha256
import json
from pathlib import Path
import platform
import subprocess
import sys
import time

import plgd_ack_view as ack
import plgd_meta as build
import plgd_meta_view as historical
import plgd_report
import qblock_verified as q

ROOT = Path(__file__).resolve().parents[2]
STACKS = ("coaptic", "libcoap")
CASES = (
    [("reference", server, method, True) for server in STACKS for method in ("gap", "continue")]
    + [(c, s, "plain", False) for c in STACKS for s in STACKS]
    + [(c, s, method, c == "coaptic" and (s == "libcoap" or method == "window"))
       for method in ("reorder", "window", "repair")
       for c, s in (("coaptic", "coaptic"), ("coaptic", "libcoap"), ("libcoap", "coaptic"))]
    + [("coaptic", s, "permanent", True) for s in STACKS]
)
IMAGES = {name:build.BINS[name] for name in STACKS}
POLICY = dict(
    profile=q.PROFILE, core=build.CORE, images=IMAGES, historic_build=historical.SHA,
    order=[list(t) for t in CASES],
    scope="Unprotected IPv4 loopback. One fresh server per case. One request stream at a time. "
          "No throughput, security, timer or current-build qualification.",
    seed="i modulo 251. Short 40 or 168 byte Q-Block1. Download 2000 bytes. Native tokens and MIDs retained.",
    short="Direct reference client. All NON. NUM 1 gap or ten-block Continue, 0:0 before final send. "
          "Expect 4.00 for the short body and 0:1 accepted:calls. Six seconds per response.",
    response="One relay, exact application bytes, ACKs, ETag and Size2. Plain accepts either response "
             "train for both servers. Reorder holds 0 until 1. Window rewrites SZX to 3 and expects "
             "Continue at 10. Repair and permanent rewrite SZX to 4 and drop block 1. Require a selective "
             "request. Permanent requires a client protocol timeout without a complete body.",
    deadline="12 s plain/reorder, 20 s window/repair, 6 s permanent. Process guard adds 4 s.",
    eligibility="Both servers and all CON initial GETs for plain. The C client lacks explicit NON "
                "selection, the C server normally uses ACK/CON for CON. Their remaining combination "
                "requires a separate CON workload. No case silently excluded.",
    evaluation="Exact profile only. Preserve every mismatch or missing receipt. No substitutions or retries. "
               "Reuse of request tokens limits attribution. No cross-revision credit.")


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def encoded(doc):
    return (json.dumps(doc, sort_keys=True, separators=(",", ":"), allow_nan=False)+"\n").encode()


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT, text=True).strip()


def inputs(stage):
    rust = stage/("q-"+build.CORE[:7])
    receipt = json.loads((rust/"rust.json").read_bytes())
    files = dict(coaptic=rust/"peer-coaptic.exe", libcoap=ack.p.paths(stage)["libcoap"])
    q.require({name:digest(path) for name,path in files.items()} == IMAGES, "changed native binary")
    q.require(digest(rust/"rust.json") == build.RECEIPT and digest(rust/"rust-build.jsonl") == receipt["log"]
              and receipt["core"] == build.CORE and receipt["binary"] == IMAGES["coaptic"], "Rust receipt")
    q.require(not git("status", "--porcelain"), "dirty suite")
    sources = {t.__name__:sha256(Path(t.__file__).read_bytes().replace(b"\r\n", b"\n")).hexdigest()
               for t in (q, q.run, sys.modules[__name__])}
    return files, dict(suite=git("rev-parse", "HEAD"), sources=sources,
                       platform=platform.platform(), python=platform.python_version(), rust=receipt)


def save(path, doc):
    raw = encoded(doc)
    with path.open("xb") as stream:
        stream.write(raw)
    return sha256(raw).hexdigest()


def capture(stage, output):
    historical.load(plgd_report.ROOT)
    images, identity = inputs(stage)
    output.mkdir()
    seal = save(output/"plan.json", dict(policy=POLICY, inputs=identity))
    print("Plan", seal, flush=True)
    trials = []
    for i, (client, server, method, non) in enumerate(CASES):
        row = dict(index=i, start=time.monotonic_ns())
        try:
            if client == "reference":
                evidence = q.upload(images[server], method == "continue")
            else:
                evidence = q.download(images[client], images[server], method, non)
            row.update(evidence=evidence, outcome="matched")
        except q.run.QBlockConGradeError as error:
            row.update(evidence=error.evidence, outcome="mismatch", reason=str(error)[:512])
        except Exception as error:
            row.update(evidence={}, outcome="incomplete", reason=str(error)[:512])
        row["stop"] = time.monotonic_ns()
        trials.append(save(output/f"{i:02}.json", row))
        print(i, client, server, method, row["outcome"], row.get("reason", "")[:90], flush=True)
    q.require(inputs(stage)[1] == identity, "changed inputs")
    print("Record", save(output/"record.json", dict(plan=seal, trials=trials)), flush=True)


if __name__ == "__main__":
    capture(*(Path(arg).resolve() for arg in sys.argv[1:]))
