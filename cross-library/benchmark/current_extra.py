"""Run the remaining durable, vendor transport and application checks from run_existing."""

import argparse
from collections import Counter
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time

import candidate_host as host
import current_plug as plug
import existing
from existing import need
import release_progress as release
import run_existing as run

NAMES = ("durable", "final-flight", "record-policy", "dogfood", "dogfood-oscore")
ORIGINAL = "5a174ba87a96c186a76f0796dd4f456112af5061ea02c9f43333ba3b0d482702"
BUDGET = 1024**3


def commands(out):
    for name, cwd, args in run.plan(plug.SUITE):
        if name not in NAMES:
            continue
        cmd = ["cargo", "+stable", args[1], "--offline", *args[2:]]
        if name == "durable":
            cmd.insert(cmd.index("--")+1, "--include-ignored")
        if name.startswith("dogfood"):
            cmd[-1] = str(out/(name+".json"))
        yield name, dict(cwd=cwd, command=cmd)


def reference():
    key = host.KEY
    return release.pinned(key, (release.ROOT/(key+".json")).read_bytes())["receipt"]["jobs"]


FLOORS = ("observe_notify", "observe_register", "observe_cancel", "block1_assemble", "block2_assemble")
CEILINGS = ("rx_error", "tx_fail", "give_up", "saturated", "nstart_reject")
INFO = ("rx_accepted", "tx_ok", "progress", "con_retransmit", "empty_ack", "empty_rst")
ORIGINAL_SOURCES = ["96a02f4338a542ee2e93dd975dc89258d903fec8", "489c6e1a4faa947cdc32645e8c451800cd6833bf"]


def counters(doc):
    """Recompute the baseline columns printed by coaptic-plugtest/src/dogfood.rs."""
    for key in ("observe_collected", "observe_notify"):
        yield key, doc[key]
    mixed = [p["metrics"] for p in doc["pairs"] if p["name"] in ("coap-rs → coaptic", "coaptic → coap-rs")]
    need(len(mixed) == 2, "missing mixed directions")
    totals = [sum(m[k] for m in mixed) for k in FLOORS[-2:]]
    yield "sum(block1_assemble)", totals[0]
    yield "sum(block2_assemble)", totals[1]
    yield "sum(block1)+sum(block2)", sum(totals)
    for pair in doc["pairs"]:
        yield "pair "+pair["name"], None
        for key in FLOORS+CEILINGS+INFO:
            yield key, pair["metrics"][key]
        if "collected" in pair:
            yield "collected", pair["collected"]
        for row in pair["series"]:
            yield "series "+row["label"]+" n", row["n"]
        if "oscore" in pair:
            data = pair["oscore"]
            need(data["fail_closed_plain_get"] == "4.01", "unexpected plain GET")
            for key in ("observe_collected", "protected_on_wire", "client_sender_seq", "server_sender_seq",
                        "inject_dropped"):
                yield "oscore."+key, data[key]
            yield "oscore.server_metrics", None
            for key in FLOORS+CEILINGS+INFO:
                yield key, data["server_metrics"][key]


def check_counters(name, doc, text, success):
    base = json.loads((existing.SUITE/run.HARNESS/"baselines"/(name+".json")).read_bytes())
    need(doc["timeout_ms"] == base["timeout_ms"] and doc["block_timeout_ms"] == base["block_timeout_ms"],
         "changed deadlines")
    expected = []
    regression = False
    for (label, value), (key, old) in zip(counters(doc), counters(base), strict=True):
        need(label == key and type(old) is type(value), "wrong counter identity")
        if value is None:
            expected.append(key)
            continue
        need(value >= 0, "negative counter")
        if key not in INFO:
            regression |= value > old if key in CEILINGS else value < old
        line = f"{key} {json.dumps(old)} → {json.dumps(value)}"
        expected.append(line+("  (informational)" if key in INFO else ""))
    lines = [line.strip() for line in text.splitlines()]
    observed = [re.sub(r"\s+(?=(?:\d+|true|false) → )", " ", line) for line in lines
                if line.startswith("pair ") or line == "oscore.server_metrics"
                or re.fullmatch(r"(?!REGRESSION ).+?\s+(?:\d+|true|false) → (?:\d+|true|false)(?:  \(informational\))?", line)]
    need(observed == expected, "counter report and transcript disagree")
    need(regression != success and regression == any(x.startswith("REGRESSION ") for x in lines),
         "counter floor contradicts status")


def check_runtime(doc, text):
    """The harness prints live endpoint metrics before the baseline comparison."""
    pairs = doc["pairs"]
    expected = [("", p["metrics"]) for p in pairs[:3]] + [("client ", None)]
    lines = [" ".join(line.split()) for line in text.splitlines()]
    observed = [line for line in lines if line.startswith(("oscore ", "observe collected=", "mixed "))]
    controls = []
    if doc["oscore"]:
        arm = pairs[-1]
        protected = arm["oscore"]
        server = protected["server_metrics"]
        expected += [("", server), ("client ", arm["metrics"])]
        client_seq, server_seq = protected["client_sender_seq"], protected["server_sender_seq"]
        count, collected = protected["protected_on_wire"], protected["observe_collected"]
        status = "dropped" if protected["inject_dropped"] else "accepted"
        controls += [f"oscore client sender_seq={client_seq} server sender_seq={server_seq} "
                     f"protected_on_wire={count} observe_collected={collected} "
                     f"server observe_notify={server['observe_notify']} plain GET=4.01 inject={status}"]
    controls += [f"observe collected={doc['observe_collected']} server observe_notify={doc['observe_notify']}"]
    for index, role in enumerate(("server", "client")):
        m = pairs[index]["metrics"]
        controls.append(f"mixed {pairs[index]['name'].replace(' ', '')} observe_register={m['observe_register']} "
                        f"observe_cancel={m['observe_cancel']} block{index+1}_assemble={m[FLOORS[index+3]]} ({role})")
    if doc["oscore"]:
        controls.append(f"oscore protected_on_wire={count} client sender_seq={client_seq} "
                        f"observe_collected={collected} fail-closed plain GET=4.01 inject {status}")
    need(observed == controls, "different runtime summary")
    rows = [line for line in lines if line.startswith(("app.metrics() ", "client app.metrics() "))]
    need(len(rows) == len(expected), "missing live metrics")
    for line, (role, metrics) in zip(rows, expected):
        prefix = role+"app.metrics() "
        need(line.startswith(prefix), "wrong metrics role")
        fields = line[len(prefix):].split()
        parsed = dict(field.split("=") for field in fields)
        need(len(parsed) == len(fields), "duplicate live counter")
        if metrics is not None:
            need(all(parsed[key] == str(value) for key, value in metrics.items()), "different live counters")


def check_origin(plan, digest, driver, prior):
    if plan["source"] == ORIGINAL_SOURCES:
        need(digest == ORIGINAL and plan["driver"] == plug.digest(prior), "different prior receipt")
    else:
        need(plan["driver"] == driver, "different collector")


def parse(out, name, item, ref):
    path = out/(name+".log")
    raw = path.read_bytes()
    need(item["sha256"] == sha256(raw).hexdigest() and type(item["exit"]) is int
         and type(item["elapsed_ns"]) is int and item["elapsed_ns"] > 0, "invalid job receipt")
    result = existing.parse_log(name, raw, item["exit"])
    if name.startswith("dogfood"):
        metrics = (out/(name+".json")).read_bytes()
        result["report_sha256"] = sha256(metrics).hexdigest()
        result["metrics"] = existing.dogfood(name, json.loads(metrics))
        text = raw.decode("utf8")
        check_runtime(result["metrics"], text)
        existing.check_timings(result["metrics"], existing.timing_lines(text))
        check_counters(name, result["metrics"], text, item["exit"] == 0)
        need(0 < result["metrics"]["wall_s"] < item["elapsed_ns"]/1e9, "wrong elapsed time")
    else:
        need(not result["skipped"] and Counter(result["passed"]+result["failed"]) == Counter(ref[name]["passed"]),
             name+" roster mismatch")
        if name == "durable":
            need(not re.search(rb" [1-9]\d* filtered out;", raw), "filtered durable")
    need((item["exit"] == 0) == (not result["failed"]), "contradictory exit")
    if not name.startswith("dogfood"):
        need(item["exit"] in (0, 101), "unexpected Rust status")
    return result


def check_sources(plan, out, core):
    """Match the retained durable sources against the commits exported with LF endings."""
    suite_rev, core_rev = plan["source"]
    need(all(re.fullmatch("[a-f0-9]{40}", v) for v in plan["source"]), "wrong source id")
    data = plan["inputs"]
    suite = plug.SUITE
    need(plug.git(suite, "rev-parse", suite_rev+":vendor/webrtc-dtls") == data["backend"],
         "different vendor source")

    def git_bytes(root, *args):
        return subprocess.check_output(["git", "-c", "core.autocrlf=false", "-C", root, *args], timeout=60)

    need(sha256(git_bytes(core, "show", core_rev+":Cargo.lock")).hexdigest() == data["core_lock"],
         "different core lock")
    for name, base, inputs in (
        ("suite", suite, ("tools/durable-host", "tools/esphome/rust", "crates/qualification-no-std")),
        ("core", core, plug.prepare_current.CORE_INPUTS+
         ("examples", "tests", "tools/coaptic-async-host", "tools/coaptic-receipts")),
    ):
        entry = plan["durable"][name]
        need(entry["inputs"] == list(inputs), "different durable inputs")
        raw = git_bytes(base, "archive", "--format=tar", entry["commit"], "--", *inputs)
        need(sha256(raw).hexdigest() == entry["archive_sha256"], "changed durable source")
        path = out/"durable-input"
        if name == "core":
            path /= "coaptic"
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
            for item in archive:
                if item.isdir() or item.name in ("tools/durable-host/Cargo.lock", "tools/durable-host/Cargo.toml"):
                    continue
                need(item.isfile() and archive.extractfile(item).read() == (path/item.name).read_bytes(),
                     "changed staged file "+item.name)


def verify(out, core=None):
    out = out.resolve(strict=True)
    raw = (out/"record.json").read_bytes()
    record = json.loads(raw)
    plan, jobs = record["plan"], record["jobs"]
    need(list(jobs) == list(NAMES) and plan == json.loads((out/"plan.json").read_bytes())
         and plan["orders"] == dict(commands(out)) and plan["settings"] == run.SETTINGS, "wrong job plan")
    check_origin(plan, sha256(raw).hexdigest(), plug.digest(Path(__file__)), out.parent/"run_extra.py")
    need(set(plan["toolchain"]) == {"cargo", "rustc"} and all(
        v.startswith(k+" ") for k, v in plan["toolchain"].items()), "missing toolchain")
    proof = plan["inputs"]["proof"]
    durable = plan["durable"]
    selected = proof["suite"]["prepared_checkpoint"]
    original = json.loads((out/"prepared.json").read_bytes())
    # prepare.py projects the state after selecting the eight locks in the clean clone.
    change = original["macro_lock_selection"]
    locks = dict(original["suite_locks"])
    for row in change["locks"]:
        key, value = row["path"], row["final_sha256"]
        need(locks.setdefault(key, value) == value, "conflicting selected lock")
    need(original["dirty"] is False and original["suite_dirty"] is True
         and len(locks) == selected["verification"]["prepared_files"] == 8
         and locks == selected["locks"] and plan["inputs"]["fixtures"] == existing.fixture_hashes()
         and [change["suite_revision"], change["core_revision"]] == plan["source"]
         and original["library_revision"] == plan["source"][1]
         and [original["suite_source"], original["source"]] == plan["source"]
         and selected["locks"]["Cargo.lock"] == plug.prepare_current.SELECTED
         and [selected["verification"][k] for k in ("suite", "core")] == plan["source"],
         "wrong lock selection or source")
    need(plan["source"] == [proof[k]["revision"] for k in ("suite", "core")]
         == [durable[k]["commit"] for k in ("suite", "core")]
         and proof["core"]["dirty"] is False and proof["suite"]["dirty"] is True
         and proof["suite"]["prepared_checkpoint"]["report_sha256"] == plug.digest(out/"prepared.json"),
         "different prepared source")
    folder = out/"durable-input/tools/durable-host"
    need(durable["lock"] == plug.digest(folder/"Cargo.lock") ==
         "3427f40960b43bc9ac65a9bc1df33cc6bc2da2001c800b444732898a47cf0f80"
         and durable["manifest"] == plug.digest(folder/"Cargo.toml") ==
         "4905b507beb74de39b6266e412dc216ab0615bba654525329c04a7cbfe856c37", "wrong durable build")
    check_sources(plan, out, core or plug.SUITE/"coaptic")
    ref = reference()
    for name, item in jobs.items():
        need(item == json.loads((out/(name+".receipt.json")).read_bytes())
             and parse(out, name, item, ref) == item["result"], "changed "+name+" verdict")
    return record


def capture(out, core):
    suite = plug.SUITE
    lane = Path(os.environ.get("CARGO_TARGET_DIR", ""))
    need(lane.is_absolute() and not out.exists() and shutil.disk_usage(out.parent).free > 2*BUDGET
         and all(not out.is_relative_to(base.resolve()) for base in (suite, core, lane)), "private output required")
    env = plug.environment("stable")

    def heads():
        return [plug.prepare_current.head(root, None) for root in (suite, core)]

    bound = heads()
    need(bound != ORIGINAL_SOURCES, "use the original collector for the pinned historical run")
    size = sum(int(line.split()[3]) for root, rev in zip((suite, core), bound)
               for line in plug.git(root, "ls-tree", "-rl", rev).splitlines() if " blob " in line)
    need(size < BUDGET, "source budget")
    out.mkdir()
    ref = reference()
    with tempfile.TemporaryDirectory(dir=out, prefix="src-") as tmp:
        tree = Path(tmp)/"v"
        plug.clone(suite, bound[0], tree)
        plug.clone(core, bound[1], tree/"coaptic")
        manifest = out/"prepared.json"
        subprocess.run([sys.executable, "-B", "tools/prepare.py", "--select-macro-locks",
                        "--expected-revision", bound[1], "--output", str(manifest)],
                       cwd=tree, env=env, check=True, stdout=subprocess.DEVNULL, timeout=240)
        env.update(COAPTIC_PREPARED_CAPTURE_REPORT=str(manifest), COAPTIC_PREPARED_CAPTURE_CORE=bound[1],
                   COAPTIC_PREPARED_CAPTURE_SUITE=bound[0])
        tools = {t: subprocess.check_output([t, "+stable", "-Vv"], env=env, text=True).strip()
                 for t in ("cargo", "rustc")}
        plan = dict(source=bound, settings=run.SETTINGS, orders=dict(commands(out)), driver=plug.digest(Path(__file__)),
                    toolchain=tools, durable=run.stage_durable(tree, out, bound[1], bound[0]),
                    inputs=plug.identity(tree, manifest, env))
        plug.save(out/"plan.json", plan)
        rows = {}
        for name in NAMES:
            print(plug.plug_current.now(), name, flush=True)
            order = plan["orders"][name]
            work = (out/"durable-input" if name == "durable" else tree)/order["cwd"]
            path = out/(name+".log")
            start = time.monotonic_ns()
            with path.open("xb") as stream:
                proc = subprocess.run(order["command"], cwd=work, env=env, stdout=stream,
                                      stderr=subprocess.STDOUT, timeout=420)
            item = rows[name] = dict(exit=proc.returncode, elapsed_ns=time.monotonic_ns()-start,
                                     sha256=plug.digest(path))
            try:
                item["result"] = parse(out, name, item, ref)
            except (ValueError, KeyError, OSError, TypeError, RuntimeError, AssertionError) as error:
                item["unverified"] = str(error)
            plug.save(out/(name+".receipt.json"), item)
        need(heads() == bound and plug.identity(tree, manifest, env) == plan["inputs"], "different source")
        plug.save(out/"record.json", dict(plan=plan, jobs=rows))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("action", choices=("capture", "verify"))
    cli.add_argument("directory", type=Path)
    cli.add_argument("--core", type=Path)
    args = cli.parse_args()
    output = args.directory.resolve()
    if args.action == "capture":
        if not args.core:
            cli.error("capture requires --core")
        capture(output, args.core.resolve(strict=True))
    data = verify(output, args.core)
    print("Verified", output/"record.json")
    sys.exit(int(any(item["exit"] for item in data["jobs"].values())))
