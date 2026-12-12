"""One comparison model for the offline browser and Markdown release views."""
import json
import shutil
import subprocess
from pathlib import Path
from statistics import median
import sys

import audit_five
import check_candidate
import check_dispatch
import check_ethernet
import check_lan_client
import check_link
import check_long
import check_scale
import check_udp_replay
import check_replay_plug
import check_paired_host
import check_performance
import check_reverse
import common_gate
import five
import existing
from replay import require

HERE = Path(__file__).resolve().parent
NAMES = ["Coaptic", "libcoap", "Go", "coap-rs", "aiocoap"]
LABELS = dict(control="GET /test", nested="Nested GET", missing="4.04 reply",
              directory="Discovery", duplicate="Duplicate", burst="GET burst",
              download="Block2", parallel="Block2 pair")
NOTES = dict(control="13-byte representation. Content-Format varies.",
             nested="Two path segments and a 6-byte body.",
             missing="4.04 required. Error formats and diagnostic bodies vary.",
             directory="Three required links. Directory construction and metadata vary.",
             duplicate="Two identical requests and matching replies count once. No proof of handler suppression.",
             burst="Four client sockets per group. The server may process them serially.",
             download="One complete 1 KiB body. 16 sequential 64-byte blocks.",
             parallel="Two 1 KiB bodies per group. A barrier separates successive block numbers.")
METRICS = dict(planned="Scheduled p95 · µs", slip="Dispatch delay p95 · µs", worst="Scheduled max · µs",
               p95="Service p95 · µs", p50="Service median · µs", p99="Service p99 · µs",
               scheduled="Scheduled p99 · µs", group_p99="Group p99 · µs",
               jitter="Service p99 minus median · µs", server_cycles="Server cycles / completion",
               server_cpu="Server CPU µs / completion", zeros="Zero server CPU windows / 5",
               driver_cycles="Driver cycles / completion", driver_cpu="Driver CPU µs / completion",
               hz="Useful completions / s", n="Verified completions", misses="Late finishes",
               group_misses="Late groups", late="Late starts", wire="Reply bytes / completion",
               private="Server private memory · MiB", rss="Server peak working set · MiB",
               idle="Idle server CPU · ms/s")
# Screening rule only. The minimum across windows matters even if the median is high.
CPU_KEYS = {"server_cpu": "server_ticks", "driver_cpu": "driver_ticks", "idle": "idle_ticks"}
MIN_TICKS = 20
TOTAL = {"n", "late", "misses", "group_misses", "zeros"}


def short(series):
    return [median(series), min(series), max(series)]


def aggregate(windows):
    result = {}
    result["ticks"] = {k: [w[field] for w in windows] for k, field in CPU_KEYS.items()}
    for key in METRICS:
        series = [int(w["server_cpu"] == 0) if key == "zeros" else w[key] for w in windows]
        result[key] = [sum(series)] if key in TOTAL else short(series)
    return result


def compact(value):
    if isinstance(value, float):
        return round(value, 4)
    if isinstance(value, dict):
        return {k: compact(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [compact(v) for v in value]
    return value


def profile_groups(record):
    groups = audit_five.verify(record)
    rows = []
    for key, (case, width, rate) in five.CASES.items():
        windows = [groups[key][p] for p in five.PEERS]
        rows.append(dict(key=key, name=LABELS[key], case=case, width=width, rate=rate,
                         note=NOTES[key], cells=[aggregate(w) for w in windows], windows=windows))
    return rows


def native(record):
    grades = check_candidate.verify(record)
    pc = record["candidate_process"]["capture"]
    timing = {x["pair"]: x for x in pc["benchmarks"]}
    cases = {x["id"]: x for x in record["process_campaign"]["manifest"]["cases"]}
    require(set(cases) == set(grades) and timing.keys() <= cases.keys(), "unmatched process cases")
    rows = []
    for i, item in enumerate(pc["cases"]):
        name = item["name"]
        profile = cases[name]
        sample = timing.get(name)
        rows.append(dict(index=i, name=name, client=profile["client"], server=profile["server"],
                         protocol=profile["transport"], security=profile["security"],
                         family=profile["address_family"], features=profile["features"],
                         proof=profile["positive_proof"], failure=profile["failure_proof"],
                         status=grades[name], timing=sample["samples_ns"] if sample else None,
                         failures=sample["sample_failures"] if sample else []))
    return rows


def model(record):
    common = record["candidate_common"]
    passed = common_gate.verify(record)
    peers = [*five.PEERS, "coap-lite", "californium", "riot", "zephyr"]
    require(set(peers) == set(common["implementations"]), "unexpected inventory")
    claims = {k: {key: common["implementations"][k].get(key) for key in
              ("name", "version", "observed_version", "coverage", "configuration", "adapter", "source")}
              for k in peers}
    cases = common["cases"]
    observations = []
    for i, row in enumerate(common["results"]):
        observed = row.get("observed", {})
        observations.append([row["case"], row["role"], row.get("implementation", row.get("client")),
                             row.get("server"), row["status"], row.get("reason", ""),
                             len(observed.get("datagrams", [])), i])
    require(len(set(tuple(x[:4]) for x in observations)) == len(observations)
            and sum(x[4] == "PASS" for x in observations) == passed, "common cells")
    _, blocks = check_link.verify(record)
    schedule = record["link_schedule"]
    faults = [[x["case"], x["client"], x["server"], x["outcome"]["status"],
               x["outcome"]["fault_reached"], x["outcome"]["recovery"], i]
              for i, x in enumerate(schedule["rows"])]
    soak = check_long.verify(record["candidate_soak"], common)
    perf = check_performance.unpack(record["current_performance"]["payload"])
    storage = check_performance.verify(perf, record["c_mode_control"])
    host, margin = check_paired_host.tables(perf["paired_host"])
    dispatch = list(check_dispatch.rows(perf["dispatch_control"]))
    challenge = check_reverse.verify(record["reverse_tokens"], record)
    old = record["ethernet_trial"]["capture"]
    ethernet = list(check_ethernet.metrics(check_ethernet.verify(old)))
    ops, probes = check_lan_client.verify(record["lan_client"], old["events"][3][2]["run_id"])
    lan = []
    for path in ("identity", "test", "large"):
        samples = [x["elapsed_ns"]/1e6 for x in ops if x["path"] == path]
        lan.append([path, len(samples), median(samples), audit_five.pct(samples, 95), max(samples)])
    edhoc = [[k, x["id"], x["inputs"], x["status"], x.get("wall_ns"), len(x["packets"])]
             for k, v in record["edhoc"].items() for x in v["rows"]]
    extras = []
    for k, v in record["selected_observe"]["fixed"]["rows"].items():
        extras.append(["Observe selection", k, "PASS" if v["passed"] else "FAIL", "selected_observe.fixed"])
    for key in ("aiocoap_state", "aiocoap_client_state"):
        for k, status in record[key]["verdict"].items():
            pair = k+" → aiocoap" if key == "aiocoap_state" else "aiocoap → "+k
            extras.append(["OSCORE state", pair, status, key])
    extras.append(["Extended tokens", "C ↔ Coaptic", record["process_tokens"]["status"], "process_tokens"])
    return compact(dict(combined=check_udp_replay.verify(record['udp_features'], record['five_server']['inputs'], combined=True),
                matched=check_udp_replay.verify(record["udp_matched"], record["five_server"]["inputs"], matched=True),
                udp=check_udp_replay.verify(record["udp_replay"], record["five_server"]["inputs"]),
                rerun=check_replay_plug.verify(record), scale=check_scale.verify(record['replay_scale']), existing=existing.summary(record["existing"]), peers=peers, names=NAMES, claims=claims, cases=cases, common=observations,
                standards=common["standards"], native=native(record), faults=faults, faultPolicy=schedule["policy"],
                blocks=blocks, soak=soak, host=host, dispatch=dispatch, margins=margin, storage=storage,
                extras=extras, reverse=challenge, lan=lan, ethernet=ethernet, probes=probes, edhoc=edhoc,
                metrics=METRICS, minTicks=MIN_TICKS, workloads=profile_groups(record), inputs=record["five_server"]["inputs"],
                digest=record["five_server"]["sha256"], readiness=record["suite_readiness"],
                qualification=record["coaptic_qualification"]))


def render_html(record):
    data = json.dumps(model(record), ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    template = (HERE/"comparison.html.in").read_text(encoding="utf8")
    require(template.count("__EVIDENCE__") == 1, "template insertion")
    # A byte-for-byte reproduction can still have a broken interaction script.
    if node := shutil.which("node"):
        script = template.split("<script>", 1)[1].split("</script>", 1)[0]
        subprocess.run([node, "--check", "-"], input=script.encode("utf8"), check=True, timeout=10)
    return template.replace("__EVIDENCE__", data.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026"))


def markdown(record, lines, table):
    if "existing" in record:
        existing.markdown(record["existing"], lines, table)
    if "replay_plug" in record:
        check_replay_plug.markdown(record, lines, table)
    if "udp_replay" in record:
        check_udp_replay.markdown(record, lines, table)
    if "replay_scale" in record:
        check_scale.markdown(record["replay_scale"], lines, table)
    rows = profile_groups(record)
    lines.extend(["## Five-server comparison", "",
                  "[Open the interactive capability, endpoint, performance and audit matrices](comparison.html). "
                  "Windows loopback, unprotected CON. Five separate one-second windows per server and workload. "
                  "Times run from request submission through independent Python validation. "
                  "Group barriers include time waiting for other replies. Width counts sockets. "
                  "The rate is offered groups per second. Duplicate requests count once. "
                  "Only verified completions enter cost calculations. No ranking or saturation inference.", "",
                  "Coaptic 72ef786, suite 6527df9. Optimized Rust, stock MSVC Release C, optimized Go and "
                  "CPython. See `five_server.inputs`, `discovery_run.peer_builds` and `audit_five.load`. "
                  "Different option bytes, runtime services and retention guarantees remain. "
                  "Totals are summed across windows. Other values are medians [minimum, maximum].", "",
                  "Scheduled time starts at the intended send. Service time starts at submission. "
                  "Dispatch delay is measured separately. Percentiles use nearest rank per window. "
                  "Below 100 samples per window p99 equals the maximum, including 40 completions per "
                  "Block2 window. These ranges are observations, not confidence intervals.", "",
                  f"CPU is unresolved if any window has fewer than {MIN_TICKS} ticks (one tick exceeds "
                  "5% of the counted time). Brackets on unresolved cells list raw ticks by turn. "
                  "This retrospective reporting screen does not qualify any comparison."])
    for key in METRICS:
        def fmt(cell):
            if key in CPU_KEYS and min(cell["ticks"][key]) < MIN_TICKS:
                return "Unresolved " + str(cell["ticks"][key])
            xs = cell[key]
            if len(xs) == 1:
                return str(xs[0])
            return f"{xs[0]:.2f} [{xs[1]:.2f}, {xs[2]:.2f}]"
        lines.append("### "+METRICS[key])
        table(lines, ["Workload", "Sockets", "Groups/s", *NAMES],
              ([x["name"], x["width"], x["rate"], *(fmt(cell) for cell in x["cells"])] for x in rows))
    lines.extend(["The CPU tick is 15.625 ms. Zero ticks leave CPU cost unresolved. Process cycles are "
                  "a separate diagnostic. Process memory includes runtime and allocator costs. See the "
                  "interactive audit for the timing controls, evidence locations and excluded comparisons.", ""])


if __name__ == "__main__":
    source = Path(sys.argv[1])
    html = render_html(json.loads(source.read_bytes()))
    if "--check" in sys.argv:
        require(source.with_name("comparison.html").read_text(encoding="utf8") == html,
                "comparison dashboard differs from verified data")
    else:
        source.with_name("comparison.html").write_text(html, encoding="utf8", newline="\n")
