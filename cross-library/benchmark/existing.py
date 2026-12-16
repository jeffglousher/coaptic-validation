"""Import existing CoAP suites. Test functions, TDs and timings are different units."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

import run_existing
import rust_results

HERE = Path(__file__).resolve().parent
SUITE = HERE.parents[1]
FIXTURES = SUITE / "tests/plugtest/td-coap4"
PAIRS = ["coap-rs→coaptic", "coaptic→coap-rs", "coaptic→coaptic"]
GROUPS = {"CORE": 24, "BLOCK": 6, "OBS": 13, "LINK": 9, "DTLS": 7, "6LoWPAN": 29}
PASS, FAIL, SKIP = "PASS", "FAIL", "NOT TESTED"


def need(condition, label):
    if not condition:
        raise ValueError("Existing suites: "+label)


def fixtures():
    """Read only the same top-level TD keys as the Rust catalogs, plus display metadata.

    Some source documents redefine YAML anchors. Do not reserialize or reinterpret
    the sequence. References retain the original fixture terminology.
    """
    rows = {}
    for path in sorted(FIXTURES.glob("*.yml")):
        src = path.read_text(encoding="utf8")
        keys = list(re.finditer(r"^(TD_\w+):$", src, re.M))
        for i, match in enumerate(keys):
            name = match[1]
            part = src[match.end():keys[i+1].start() if i+1 < len(keys) else None]
            def field(label):
                m = re.search(r"^  "+label+r":([^\n]*(?:\n    [^\n]*)*)", part, re.M)
                if not m:
                    return ""
                return " ".join(m[1].split()).replace('&OBS_BASIC ', '').replace(
                    '*OBS_BASIC', '[OBSERVE] 1.2, 3, 4').replace('"', '')
            group = name.split("_")[2] if name.startswith("TD_COAP_") else "6LoWPAN"
            need(name not in rows and field("obj"), name+" missing or repeated")
            rows[name] = dict(group=group, objective=field("obj"), reference=field("ref"),
                              path=path.name, line=1+src.count("\n", 0, match.start()))
    need(Counter(x["group"] for x in rows.values()) == GROUPS, "vendored TD inventory")
    return rows


def skip_allowed(case, pair):
    if case.startswith("TD_COAP_OBS_"):
        return pair == PAIRS[1] or (pair == PAIRS[0] and not case.endswith(("_01", "_02", "_09")))
    if case.startswith("TD_COAP_DTLS_"):
        return not case.endswith(("_01", "_03")) or (case.endswith("_03") and pair == PAIRS[1])
    return False


def app_function(group):
    return "td_core_01_pcap_green" if group == "CORE_01" else "td_coap_"+group.lower()


def read_app(text):
    pairs = []

    def collect(owner, line):
        # Inventory output lists TDs without an executed pair.
        if not re.match(r"^\s*(PASS|SKIP|FAIL)\s", line):
            return
        if "→" not in line and not (owner or "").startswith("td_"):
            return
        match = re.fullmatch(r"(PASS|SKIP|FAIL)\s+(\w+) (TD_\w+) (\S+→\S+)(?:  (.+))?", line)
        need(match, "unrecognized App pair row")
        status, group, case, pair, reason = match.groups()
        need(owner == app_function(group), "App stdout disagrees with TD group")
        pairs.append([group, case, pair, status, reason or ""])

    tests, _ = rust_results.parse(text, on_output=collect)
    return dict(tests, pairs=pairs)


def test_lists(text, python):
    if python:
        hits = list(re.finditer(r"^\S+ \(([\w.]+)\) \.\.\. ", text, re.M))
        rows = []
        for i, hit in enumerate(hits):
            end = hits[i+1].start() if i+1 < len(hits) else len(text)
            value = re.split(r"^[-=]{20,}", text[hit.end():end], flags=re.M)[0].strip()
            if value.endswith("\nok"):
                value = "ok"
            need(value in ("ok", "FAIL", "ERROR") or value.startswith("skipped "), "Python status "+hit[1])
            rows.append((hit[1], value))
        ran = re.findall(r"^Ran (\d+) tests? in ", text, re.M)
        need(len(ran) == 1 and len(rows) == int(ran[0]), "Python result census")
        skipped = [k for k, s in rows if s.startswith("skipped ")]
        failed = [k for k, s in rows if s in ("FAIL", "ERROR")]
        need(len(set(k for k, s in rows)) == len(rows), "duplicate Python test name")
        if not failed:
            need(re.search(r"^OK(?: \(skipped=\d+\))?\s*\Z", text, re.M), "Python completion")
        need(len(skipped) == int((re.findall(r"skipped=(\d+)", text.splitlines()[-1]) or [0])[0]),
             "Python skipped count")
        return dict(passed=[k for k, s in rows if k not in failed+skipped], failed=failed, skipped=skipped)
    return rust_results.parse(text)[0]


CARGO_BLOCKED = "Cargo failed before any test ran"


def blocked(name, job):
    """Accept only a failed setup receipt with no test or measurement fields."""
    if "blocked" not in job:
        return False
    reason = job["blocked"]
    cargo = reason == CARGO_BLOCKED and not name.startswith(("dogfood", "python-"))
    preparation = (name in ("durable", "python-esphome") and job["exit"] == 2
                   and isinstance(reason, str) and reason.startswith(name+" preparation failed (")
                   and reason.endswith(")"))
    need(set(job) == {"cwd", "command", "elapsed_ns", "log_sha256", "exit", "blocked"}
         and type(job["exit"]) is int and job["exit"] != 0 and (cargo or preparation),
         name+" invalid blocked receipt")
    return True


def check_engine(engine, defs):
    need(set(engine["passed"]) >= {"inventory", "catalog_matches_vendored_yaml",
         "deferred_dtls_skipped", "backlog_6lowpan_skipped"}, "Engine catalog checks")
    inventory = engine["inventory"]
    plan = {k for k, x in defs.items() if x["group"] not in ("DTLS", "6LoWPAN")}
    need(len(inventory) == len(plan) and set(inventory) == plan, "Engine run inventory")
    need(set(engine["passed"] + engine["failed"]) >= {
         "sweep_classic_block1_incoming", "sweep_classic_block1_outgoing",
         "sweep_classic_block2_incoming", "sweep_classic_block2_outgoing",
         "sweep_q_block1_incoming_windowed", "sweep_q_block1_outgoing_windowed",
         "sweep_q_block2_incoming_windowed", "sweep_q_block2_outgoing_windowed",
         "sweep_axes_are_dynamic", "overflow_beyond_sweep_capacity_fails_loudly",
         "bert_three_blocks_one_datagram", "request_tag_mismatch_is_a_new_body"}, "missing block sweep")


def app_observations(app, defs):
    need(set(app["passed"]) >= {"inventory", "catalog_matches_vendored_yaml",
         "golden_catalog_parses_and_covers_tds", "out_of_scope_6lowpan_scenarios_are_explicitly_skipped",
         "unqualified_scenarios_cannot_report_pass"}, "App catalog checks")
    need(app["pairs"], "missing App observations")
    observed = {}
    for group, case, pair, status, reason in app["pairs"]:
        need(case in defs and pair in PAIRS and status in ("PASS", "SKIP", "FAIL"), "unknown TD result")
        need(group == defs[case]["group"] or (group == "CORE_01" and case == "TD_COAP_CORE_01"),
             "wrong family")
        key = (group, case, pair)
        need(key not in observed, "duplicate pair")
        need((status == "SKIP") == skip_allowed(case, pair), "unexpected skip or unsupported pass")
        need(isinstance(reason, str) and ((status == PASS and not reason)
             or (status == FAIL and reason.strip())
             or (status == "SKIP" and reason.startswith("(SKIP: ") and reason.endswith(")")
                 and reason[7:-1].strip())), "TD reason")
        observed[key] = (status, reason)
    expected = {(item["group"], case, pair) for case, item in defs.items()
                if item["group"] != "6LoWPAN" for pair in PAIRS}
    expected.update(("CORE_01", "TD_COAP_CORE_01", pair) for pair in PAIRS)
    need(set(observed) == expected, "177 App cells plus three smoke controls required")
    # The smoke function performs another real exchange. Check each invocation
    # against its own outcomes. A disagreement is useful evidence of instability.
    for group in {key[0] for key in expected}:
        fn = app_function(group)
        failed = any(k[0] == group and v[0] == FAIL for k, v in observed.items())
        need(fn in app["failed" if failed else "passed"] and
             sum(app[k].count(fn) for k in ("passed", "failed", "skipped")) == 1,
             "App "+fn+" disagrees with TDs")
    return observed


def td_matrix(section):
    jobs = section["jobs"]
    engine, app = jobs["engine"], jobs["app"]
    defs = fixtures()
    rows = {k: dict(id=k, **item, cells=[]) for k, item in defs.items()}
    engine_blocked = blocked("engine", engine)
    if not engine_blocked:
        check_engine(engine, defs)
    observed = None if blocked("app", app) else app_observations(app, defs)
    for case, row in rows.items():
        group = row["group"]
        if group == "6LoWPAN":
            row["cells"] = [[SKIP, "6LoWPAN transport is outside these harnesses."]]*4
            continue
        if group == "DTLS":
            row["cells"].append(["NOT APPLICABLE", "Engine uses memory only. No DTLS transport."])
        elif engine_blocked:
            row["cells"].append(["BLOCKED", engine["blocked"]])
        else:
            fn = "td_coap_"+group.lower()+"_all"
            need(fn in engine["passed"]+engine["failed"], "missing Engine group "+fn)
            row["cells"].append([PASS if fn in engine["passed"] else "PARTIAL",
                                 "Grouped Engine assertion in "+fn+". No independent socket peer."])
        for pair in PAIRS:
            if observed is None:
                row["cells"].append(["BLOCKED", app["blocked"]])
                continue
            status, reason = observed[group, case, pair]
            if case == "TD_COAP_CORE_01":
                smoke, detail = observed["CORE_01", case, pair]
                if FAIL in (status, smoke):
                    reason = f"CORE {status} {reason}".rstrip() + f". Smoke {smoke} {detail}".rstrip()
                    status = FAIL
            row["cells"].append([SKIP if status == "SKIP" else status,
                                 reason or "App loopback exchange accepted by the fixture grader."])
    return sorted(rows.values(), key=lambda x: (list(GROUPS).index(x["group"]), x["id"]))


def timing_lines(text):
    return [list(m.groups()) for m in re.finditer(
        r"^  (.+?)\s+n=(\d+)\s+wall ms  min=([\d.]+) mean=([\d.]+) p50=([\d.]+) p99=([\d.]+) max=([\d.]+)", text, re.M)]


def check_timings(doc, lines):
    actual = [x for p in doc["pairs"] for x in p["series"]]
    need(len(actual) == len(lines), "missing timed series")
    for item, (label, count, *times) in zip(actual, lines):
        need(item["label"] == label and item["n"] == int(count), "wrong timing identity")
        for key, value in zip(("min", "mean", "p50", "p99", "max"), times, strict=True):
            need(abs(item["wall_ms"][key]-float(value)) <= 0.000501, "timing disagrees with logged ms")


def validate_job(name, job, folder, argv):
    need(job["command"] == argv and job["cwd"] == folder, name+" command")
    need(type(job["exit"]) is int and type(job["elapsed_ns"]) is int and job["elapsed_ns"] > 0
         and re.fullmatch("[a-f0-9]{64}", job["log_sha256"]), name+" receipt")
    if blocked(name, job):
        return
    fields = [job[k] for k in ("passed", "failed", "skipped")]
    need(all(isinstance(items, list) and all(isinstance(t, str) and t for t in items) for items in fields),
         name+" invalid test names")
    need(job["passed"] or job["failed"], name+" empty result")
    need((job["exit"] == 0) == (not job["failed"]), name+" exit versus test results")
    if name in ("app", "engine"):
        flat = sum(fields, [])
        need(len(set(flat)) == len(flat), "duplicate "+name+" test verdict")
    if name.startswith("dogfood") and not job["exit"]:
        check_timings(dogfood(name, job["timings"]), job["lines"])
    if name == "idle":
        need([k for k, n in job["ns"]] == ["idle Engine::progress", "pending CON progress", "idle App::poll"]
             and all(float(n)>0 for k, n in job["ns"]), "idle diagnostics")


def validate_recheck(section, attempt):
    first = section["jobs"]["app"]
    app = attempt["app"]
    name = "dtls::loss::dtls03_final_flight_loss_recovers_same_connection"
    need("blocked" not in first and "blocked" not in app and first["failed"] == [name],
         "prior control failure")
    need(attempt["source"]["core"] == section["source"]["core"] and
         attempt["source"]["suite"]["prepared_checkpoint"]["locks"] ==
         section["source"]["suite"]["prepared_checkpoint"]["locks"], "recheck inputs")
    need(attempt["source"]["suite"]["revision"] == "d61f223d7c587df6c08028793d3ed666d4a88bc9"
         and section["source"]["suite"]["revision"] == "d4388149d4742fb9ddf45ceb1d31a680a62d05d7",
         "recheck suite")
    need(attempt["settings"] == section["settings"], "recheck settings")
    validate_job("app", app, first["cwd"], first["command"])
    need(set(first["passed"]+first["failed"]) == set(app["passed"]+app["failed"]),
         "different App test inventory")
    need(len(attempt["before"]) == len(attempt["attempts"]) == 5, "focused repeats")
    args = first["command"].copy()
    i = args.index("--")
    args[i:i] = ["--lib", name]
    for job in attempt["attempts"]:
        validate_job("focused", job, ".", args+["--exact"])
        need(job["passed"]+job["failed"] == [name], "filtered test")
    for job in attempt["before"]:
        need(type(job["exit"]) is int and job["exit"] in (0, 101) and
             (job["exit"] == 0) == (job["stage"] == "completed"), "before result")
    return td_matrix({"jobs": {**section["jobs"], "app": app}})


def recheck(root):
    fixed = root/"fixed-results"
    corrected = json.loads((fixed/"receipt.json").read_bytes())
    before = json.loads((root/"control/checks.json").read_bytes())
    corrected.update(before=before["attempts"], before_binary=before["exe_sha256"])
    for i, row in enumerate(corrected["before"]):
        raw = (root/f"control/{i}.log").read_bytes()
        need(sha256(raw).hexdigest() == row["log_sha256"], "before hash")
        result = test_lists(raw.decode(), False)
        need(result["passed"]+result["failed"] == [before["test"]], "original control test")
        row["stage"] = "completed" if result["passed"] else "intact" if b"loss.rs:807:10" in raw else "loss"
        if row["exit"]:
            need(b"os error 10054" in raw and (row["stage"] == "intact" or b"loss.rs:820:10" in raw),
                 "unexpected prior failure")
    for key, job in [*enumerate(corrected["attempts"]), ("app", corrected["app"])]:
        raw = (fixed/f"{key}.log").read_bytes()
        need(sha256(raw).hexdigest() == job["log_sha256"], "after hash")
        job.update(cwd=".", **parse_log(key if key == "app" else "focused", raw, job["exit"]))
    return corrected


def parse_log(name, raw, exit_code):
    text = raw.decode("utf8").replace("\r\n", "\n")
    if name.startswith("dogfood"):
        # The CLI writes JSON and prints "dogfood ok" *before* evaluating its baseline.
        compared = "compare  ok  (Metrics floors held; wall timings informational)" in text
        need(compared == (exit_code == 0), "counter floor/exit disagreement")
        key = name+" baseline"
        return dict(passed=[key] if compared else [], failed=[] if compared else [key], skipped=[])
    if name == "app":
        return read_app(text)
    tests = test_lists(text, name.startswith("python-"))
    if name == "engine":
        tests["inventory"] = re.findall(r"^RUN\s+\w+ (TD_\w+)$", text, re.M)
        need("SKIP  6LOWPAN 29 TDs" in text and len(re.findall("^SKIP  DTLS ", text, re.M)) == 7,
             "Engine skipped inventory")
    if name == "idle":
        tests["ns"] = re.findall(r"^(idle Engine::progress|pending CON progress|idle App::poll)\s+([\d.]+) ns/op",
                                 text, re.M)
    return tests


def dogfood(name, value):
    baseline = SUITE / run_existing.HARNESS / "baselines" / (name+".json")
    old = json.loads(baseline.read_bytes())
    need(value["schema"] == old["schema"] and value["oscore"] is old["oscore"]
         and value["iterations"] == 2 and value["host"] is None, "dogfood profile")
    def inventory(doc):
        return [(p["name"], [(x["label"], x["n"]) for x in p["series"]]) for p in doc["pairs"]]
    need(inventory(value) == inventory(old), "dogfood workload changed")
    for p in value["pairs"]:
        for item in p["series"]:
            times = item["wall_ms"]
            need(all(type(times[k]) in (int, float) and 0 <= times[k] < 1e6
                     for k in ("min", "p50", "p99", "max", "mean"))
                 and times["min"] <= times["p50"] <= times["p99"] <= times["max"]
                 and times["min"] <= times["mean"] <= times["max"], "invalid dogfood timings")
    return value


def load_job(entry, name, path):
    raw = path.read_bytes()
    need(sha256(raw).hexdigest() == entry["log_sha256"], name+" changed log")
    # An interrupted test or a truncated libtest transcript is not a setup failure.
    # A pre-filled marker must not bypass parsing a log with evidence of test work.
    if "blocked" in entry or (entry["exit"] and not name.startswith(("dogfood", "python-"))):
        started = re.search(rb"^(?:running \d+ tests?\b|test (?:result:|.+ \.\.\. )|(?:RUN|PASS|FAIL|SKIP)\s+)",
                            raw, re.M)
        if "blocked" in entry:
            need(blocked(name, entry) and not started
                 and (entry["blocked"] == CARGO_BLOCKED or not raw), name+" blocked log")
            return
        if not started:
            entry["blocked"] = CARGO_BLOCKED
            return
    entry.update(parse_log(name, raw, entry["exit"]))


def collect(directory, prepared):
    receipt = json.loads((directory/"receipt.json").read_bytes())
    for name, entry in receipt["jobs"].items():
        path = directory/(name+".log")
        load_job(entry, name, path)
        if name.startswith("dogfood") and not entry["exit"]:
            data = (directory/(name+".json")).read_bytes()
            entry["lines"] = timing_lines(path.read_text(encoding="utf8"))
            if receipt["schema"] == 2:
                need(sha256(data).hexdigest() == entry["output_sha256"], "dogfood output changed")
            entry["timings"] = dogfood(name, json.loads(data))
    data = prepared.read_bytes()
    checkpoint = receipt["source"]["suite"]["prepared_checkpoint"]
    need(checkpoint["report_sha256"] == sha256(data).hexdigest(), "prepared report digest")
    report = json.loads(data)
    receipt["fixtures"] = prepared_fixtures(report["fixtures"])
    verify(receipt)
    return receipt


def prepared_fixtures(report):
    """Match prepare.py's raw checkout hashes before normalizing for offline replay."""
    reported = {k.replace("\\", "/"): v for k, v in report.items()}
    paths = list(FIXTURES.glob("*.yml"))
    need(len(reported) == len(report) == len(paths), "prepared fixture census")
    result = {}
    for path in paths:
        lf = path.read_bytes().replace(b"\r\n", b"\n")
        expected = reported.get(path.relative_to(SUITE).as_posix())
        need(expected in (sha256(lf).hexdigest(), sha256(lf.replace(b"\n", b"\r\n")).hexdigest()),
             "unexpected prepared fixture bytes "+path.name)
        result[path.name] = sha256(lf).hexdigest()
    return result


def fixture_hashes():
    return {p.name: sha256(p.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
            for p in sorted(FIXTURES.glob("*.yml"))}


# Both immutable captures ran these same 23 modules. Compare the recorded
# command with its original digest and require that every module still exists.
# Fresh plans and the portable audit discover the full current inventory.
INTEROP_COMMAND = "4ba6732f3dedbf2d871766d3293c2e18702b952980f6b1cb720ea836ebd06b85"


INTEROP_RESULTS = "ccccca1633e6ef61cf72c971f1218ef8a49f61d326efa0a0ec8c3cd5b9b1ab5b"
INTEROP_LOGS = {
    "d4388149d4742fb9ddf45ceb1d31a680a62d05d7": "a197be2e34fbdfa55f641755a4ea216f4ab07f15954d6375b60d5f29f90d22cc",
    "893cde4e460d78a56877b32be5e095f3bea44602": "1291340ee444a0921f8a00679f98cddaa261c9e50e4aaee17ef7418a4333e835",
}


def historical_interop(job, revision):
    need(job["exit"] == 0 and not job.get("blocked") and not job["failed"] and not job["skipped"]
         and job["log_sha256"] == INTEROP_LOGS[revision], "unexpected interop receipt")
    names = json.dumps(sorted(job["passed"]), separators=(",", ":")).encode()
    need(sha256(names).hexdigest() == INTEROP_RESULTS, "changed historical interop results")


def interop_command(archived, current):
    need(sha256(json.dumps(archived,separators=(",",":")).encode()).hexdigest() == INTEROP_COMMAND,
         "python-interop command changed")
    need(archived[:5] == current[:5] and set(archived[5:]) <= set(current[5:]),
         "missing historical interop modules")
    return archived


def verify(section):
    source = section["source"]
    for side in ("core", "suite"):
        need(re.fullmatch("[0-9a-f]{40}", source[side]["revision"]), "expected full "+side+" revision")
    need(source["core"]["dirty"] is False and section["schema"] in (1, 2) and section["finished"],
         "unverified source")
    need(section["settings"] == run_existing.SETTINGS, "build settings")
    need(section["source"]["suite"]["dirty"] is True, "expected prepared locks")
    checkpoint = source["suite"]["prepared_checkpoint"]
    need(all(source[k]["revision"] == checkpoint["verification"][k] for k in ("core", "suite")),
         "prepared revision mismatch")
    if section["schema"] == 1:
        need(source["core"]["revision"] == "72ef786a9b5ef310c33806b33c8f20236cb66834"
             and source["suite"]["revision"] == "d4388149d4742fb9ddf45ceb1d31a680a62d05d7"
             and section["collector"] == "f1737f4ce69945d64a673939bf73770c6004fb44a4f63798b33672d0e7ae1354",
             "unexpected legacy capture")
    else:
        need(section["collector"] == sha256(Path(run_existing.__file__).read_bytes().replace(
             b"\r\n", b"\n")).hexdigest(), "unexpected collector")
    locks = checkpoint["locks"]
    need(locks["Cargo.lock"] == "fd1fd2e52adbb36a9423fa40a0dea4c4cecbd71c43bd1e415933a1988dcc854b",
         "candidate lock")
    need(section["fixtures"] == fixture_hashes(), "fixture hash mismatch")
    jobs = section["jobs"]
    commands = list(run_existing.plan(SUITE, preparation=section["schema"] == 2))
    need(set(jobs) == {k for k, _, _ in commands}, "job inventory differs")
    for name, folder, argv in commands:
        if section["schema"] == 1 and name == "python-benchmark":
            # This fixed d438814 command predates the readiness tests.
            # Fresh runs always use every discovered module.
            argv = [arg for arg in argv if arg != "test_udp_readiness"]
        if name == "python-interop" and source["suite"]["revision"] in INTEROP_LOGS:
            historical_interop(jobs[name], source["suite"]["revision"])
            argv = interop_command(jobs[name]["command"], argv)
        validate_job(name, jobs[name], folder, argv)
    if "durable_recheck" in section:
        retry = section["durable_recheck"]
        need(retry["input"]["core"]["commit"] == source["core"]["revision"]
             and retry["input"]["suite"]["commit"] == source["suite"]["revision"]
             and retry["input"]["lock"] == section["durable"]["lock"]
             and retry["input"]["manifest"] == section["durable"]["manifest"]
             and "examples" in retry["input"]["core"]["inputs"]
             and "tests" in retry["input"]["core"]["inputs"], "durable export")
        validate_job("durable", retry, jobs["durable"]["cwd"], jobs["durable"]["command"])
    if "esphome_recheck" in section:
        retry = section["esphome_recheck"]
        first = jobs["python-esphome"]
        need(retry["source"] == source and retry["versions"] == "3.13.15 2026.9.1 0.4.16"
             and first["failed"] == ["unittest.loader._FailedTest.test_read_ack_wire"]
             and set(first["passed"]) <= set(retry["passed"])
             and any(t.startswith("test_read_ack_wire.") for t in retry["passed"]), "ESPHome recheck inputs")
        validate_job("python-esphome", retry, first["cwd"], first["command"])
    rows = td_matrix(section)
    if "app_recheck" in section:
        newer = validate_recheck(section, section["app_recheck"])
        need(newer == rows, "App recheck changed a TD result. Report separately.")
    return rows


def summary(section):
    rows = verify(section)
    jobs = []
    items = dict(section["jobs"])
    if "durable_recheck" in section:
        items["durable-recheck"] = section["durable_recheck"]
    if "app_recheck" in section:
        items["app-recheck"] = section["app_recheck"]["app"]
    if "esphome_recheck" in section:
        items["esphome-recheck"] = section["esphome_recheck"]
    for key, job in items.items():
        jobs.append(dict(name=key, passed=len(job.get("passed", [])), failed=job.get("failed", []),
                        skipped=job.get("skipped", []), blocked=job.get("blocked"), exit=job["exit"],
                        command=" ".join(job["command"]), elapsed=job["elapsed_ns"]/1e9,
                        log=job["log_sha256"], cwd=job["cwd"]))
    counts = {}
    for group in GROUPS:
        group_rows = [r for r in rows if r["group"] == group]
        counts[group] = [dict(Counter(r["cells"][i][0] for r in group_rows)) for i in range(4)]
    trials = []
    for key in ("dogfood", "dogfood-oscore"):
        for pair in section["jobs"][key].get("timings", {}).get("pairs", []):
            for x in pair["series"]:
                trials.append([key, pair["name"], x["label"], x["n"], x["wall_ms"]])
    return dict(rows=rows, counts=counts, jobs=jobs, pairs=PAIRS, trials=trials,
                idle=section["jobs"]["idle"].get("ns", []), source=section["source"],
                notes=section.get("notes", []))


def markdown(section, lines, table):
    report = summary(section)
    lines.extend(["## Existing CoAP tests", "",
        "CoAP#4 fixture results. The Engine column uses grouped in-memory tests. App columns are "
        "loopback tests with Coaptic and coap-rs 0.28.1. Coaptic to itself is a control. "
        "DTLS uses the harness bridge. A skipped scenario stays open. Repeated CORE_01 checks "
        "are excluded. These results do not fill the common UDP matrix or grade other libraries.", ""])
    for note in report["notes"]:
        lines.extend([note, ""])
    table(lines, ["Family", "IDs", "Engine", *PAIRS],
          ([k, GROUPS[k], *(", ".join(f"{n} {flag}" for flag, n in c.items()) for c in counts)]
           for k, counts in report["counts"].items()))
    table(lines, ["Job", "Passed", "Failed", "Ignored / skipped", "Process exit"],
          ([x["name"], x["passed"], len(x["failed"]), len(x["skipped"]), x["exit"]] for x in report["jobs"]))
    for x in report["jobs"]:
        for failure in x["failed"]:
            lines.append(f"- {x['name']} failed \u00b7 {failure}")
        if x["blocked"]:
            lines.append(f"- {x['name']} BLOCKED \u00b7 {x['blocked']}")
    lines.extend(["", "Test counts include harness checks, feature repeats and controls. "
        "See existing.jobs in results.json for exact invocations, test names and log hashes. "
        "Fixture references are the original labels. Some reference older drafts.", ""])
    def verdict(v):
        return v[0] if v[0] in (PASS, "NOT APPLICABLE") else v[0]+" "+v[1]
    table(lines, ["Fixture", "Objective", "Reference", "Engine", *PAIRS],
          ([f"[{x['id']}](../../../../tests/plugtest/td-coap4/{x['path']}#L{x['line']})",
            x["objective"], x["reference"], *(verdict(v) for v in x["cells"])] for x in report["rows"]))
    lines.extend(["### Regression timing controls", "",
                  "Two iterations. Metric floors gate these runs. Wall times are diagnostics. "
                  "Only the self-pair OSCORE rows are protected. Idle measurements use NullIo.", ""])
    table(lines, ["Run", "Pair", "Operation", "n", "Min ms", "Mean ms", "Max ms"],
          ([name, pair, label, n, wall["min"], wall["mean"], wall["max"]]
           for name, pair, label, n, wall in report["trials"]))
    table(lines, ["Idle control", "ns/op"], report["idle"])


def live(record, report_path, output, esphome):
    """Run the supplemental campaign and regenerate a separate private comparison."""
    import comparisons
    import report
    code = run_existing.run(SUITE, report_path.resolve(), output.resolve(), esphome.absolute())
    section = collect(output, report_path)
    section["notes"] = [
        "Fresh existing-test campaign. All other sections retain their original, separately dated captures.",
        "Execution on " + section["started"] + " with Coaptic " + section["source"]["core"]["revision"] +
        " and validation " + section["source"]["suite"]["revision"] + ".",
    ]
    fresh = dict(record, existing=section, suite_readiness="PARTIAL", coaptic_qualification="NOT TESTED")
    run_existing.save(output/"results.json", fresh)
    (output/"matrix.md").write_text(report.render(fresh), encoding="utf8", newline="\n")
    (output/"comparison.html").write_text(comparisons.render_html(fresh), encoding="utf8", newline="\n")
    return code


if __name__ == "__main__":
    data = json.loads(Path(sys.argv[1]).read_bytes())["existing"]
    result = summary(data)
    print("Checked", len(result["rows"]), "Plugtest fixtures and", len(result["jobs"]), "host jobs.")
