"""Fail closed on an incomplete first-PUT run. Do not reclassify native aiocoap."""
from hashlib import sha256
import json
import re
from statistics import median

import first_put as run
from first_put import CORE, OLD, I, R, require, rs
from q_clock import check_births
from rs_direct_view import check_owners, check_window, same

FILE = "first-put-1.json"
SHA = "25c70e6cf8a1a15aac478072a4b8be4a86f778773b655c36c0f2b31e79ad2339"
INPUT = "e95f27e519e829c282c2ff2b8646536cc7a3e64c88ca976299a196acd976feb6"
SUITE = "758e75288f57c8dd7e4f63c9f96437b61f19a703"
CHECKS = ["message4", "both_full_credentials", "both_connection_ids",
          "sender_key", "recipient_key", "common_iv", "full_principal"]
SPANS = ("setup", "put", "verified")


def bind(root, info):
    old = json.loads((root/"edhoc-current.json").read_bytes())
    run.direct.build.edhoc_current.verify(old)
    latest = json.loads((root/"rs-direct-2.json").read_bytes())["inputs"]["coaptic"]
    require(sha256(rs.encode(latest)).hexdigest() == run.direct.BUILD and latest["core"] == CORE,
            "missing independent build receipt")
    same(info["images"], {CORE: latest["image"], OLD: old["units"]["edhoc_udp_peer"]["sha256"],
                         "libedhoc": old["campaigns"]["udp"]["binaries"]["libedhoc"]}, "changed images")
    same(info["files"], run.sources(), "changed source files")
    require(info["source"]["suite"]["commit"] == SUITE and info["source"]["core"]["commit"] == CORE
            and info["native"]["libedhoc"] == run.NATIVE and sha256(rs.encode(info)).hexdigest() == INPUT,
            "different inputs")


def grade(row, images):
    require(set(row) == {"case", "events", "owners", "checks", "start", "ready", "end", "issue",
                         "stats", "context_at", "verified_at", "stops"}, "unexpected fields")
    check_owners(row["owners"])
    _, role, core, _ = row["case"]
    require(row["issue"] is None and role in (I, R) and core in (CORE, OLD), "incomplete trial")
    same(row["checks"], CHECKS, "missing protocol check")
    same(row["stats"], [dict(complete=True, handled_count=int(role == R), response_count=int(role == I))],
         "wrong authenticated work count")
    same(row["stops"], [dict(exit=0, diagnostic=False, cleanup=False)]*2, "unclean stop")
    require(set(row["owners"]) == {"coaptic", "libedhoc"}, "owner set")
    for name, owner in row["owners"].items():
        require(owner["image"] == images[core if name == "coaptic" else name]
                and owner["role"] == (role if name == "coaptic" else R if role == I else I),
                "different process")
    events = row["events"]
    require(len(events) == 6, "missing or extra datagram")
    at = [e["at"] for e in events]
    require(all(type(n) is int and n > 0 for n in [*at, *(row[k] for k in
            ("start", "ready", "context_at", "verified_at", "end"))]), "invalid sample")
    require(0 < row["ready"]-row["start"] < at[0] < at[1] < at[2] < at[3] < row["context_at"]
            < at[4] < at[5] < row["verified_at"] <= run.POLICY["budget_s"]*10**9 and
            row["verified_at"] < row["end"]-row["start"], "observation boundaries")
    for i, event in enumerate(events):
        for k in ("exchange", "mid", "sha256"):
            require(re.fullmatch("[0-9a-f]{64}", event[k]), "correlation digest")
        request = i % 2 == 0
        sending = request == (role == R)
        opts = [9] if i >= 4 else [11, 11, 12] if request else [12]
        expected = dict(at=at[i], direction="send" if sending else "receive",
                        size=[71, 60, 53, 24, 68, 54][i], tkl=8, kind=0 if request else 2,
                        code=2 if request else 68, opts=opts, exchange=event["exchange"],
                        mid=event["mid"], sha256=event["sha256"])
        same(event, expected, "CoAP envelope")
        require(event["mid"] != event["exchange"], "missing token")
        if not request:
            require(all(event[k] == events[i-1][k] for k in ("mid", "exchange")), "uncorrelated ACK")
    require(len({e["mid"] for e in events}) == 3 and len({e["exchange"] for e in events}) == 3,
            "reused exchange")
    return dict(status="PASS", setup=at[3]-at[0], put=at[5]-at[4], verified=row["verified_at"]-at[0])


def summarize(rows):
    overview = []
    for core in (CORE, OLD):
        for role in (I, R):
            group = [r for r in rows if r["core"] == core and r["role"] == role]
            require(len(group) == 8, "unbalanced cohort")
            summary = dict(core=core, role=role, count=len(group))
            for field in SPANS:
                values = [r[field] for r in group]
                gaps = [abs(b-a) for a, b in zip(values[::2], values[1::2], strict=True)]
                summary[field] = [median(values), min(values), max(values), max(gaps)]
            overview.append(summary)
    return overview


def replay(data, root):
    require(set(data) == {"started", "finished", "policy", "inputs", "rows"}, "capture fields")
    same(data["policy"], run.POLICY, "different campaign")
    bind(root, data["inputs"])
    same([row["case"] for row in data["rows"]], run.ORDER, "roles, rotation or repetitions")
    first, last = (t.timestamp() for t in check_window(data))
    prior = 0
    births, seen, packets, rows = [], set(), set(), []
    for i, row in enumerate(data["rows"]):
        values = grade(row, data["inputs"]["images"])
        require(prior < row["start"], "overlap")
        prior = row["end"]
        for owner in row["owners"].values():
            key = owner["pid"], owner["birth_us"]
            require(key not in seen and first-0.020 <= key[1]/1e6 <= last+0.020, "process reuse")
            seen.add(key)
            births.append((row, owner))
        for event in row["events"]:
            require(event["sha256"] not in packets, "duplicate observation")
            packets.add(event["sha256"])
        n, role, core, repeat = row["case"]
        rows.append(dict(**values, round=n+1, role=role, core=core, repeat=repeat,
                         evidence=f"{FILE}#/rows/{i}"))
    check_births(births)
    boundary = """Only the two native children restarted on each attempt. A single Python
driver created fresh OSCORE contexts throughout. The observer recorded six
datagrams per attempt. Trailing traffic after the final observation was
outside the measurement. The initiator's PUT can queue during context
validation. The responder's observed PUT begins after request protection.
The retained record binds checks, roles, bytes, counts and timestamps.
Rechecking the application contents and exporter freshness requires a
fresh live run. No context or credential bytes are retained."""
    policy = dict(run.POLICY, procedure=run.POLICY["procedure"].replace(
        "Every process is fresh. ", ""))
    return dict(policy=policy, suite=SUITE, native=run.NATIVE, boundary=boundary,
                rows=rows, overview=summarize(rows))


def load(root):
    raw = (root/FILE).read_bytes().replace(b"\r\n", b"\n")
    require(len(raw) == 91001 and sha256(raw).hexdigest() == SHA, "first PUT seal")
    data = json.loads(raw)
    require(rs.encode(data) == raw, "noncanonical receipt")
    return replay(data, root)


def markdown(view):
    p = view["policy"]
    lines = ["## Independent EDHOC and first protected PUT", "", p["profile"], "",
             p["procedure"], "", view["boundary"], "", p["expected"], "", p["timing"], "", p["limits"], "",
             "Observed milliseconds as median [min, max] and largest same-build repeat gap.", "",
             "| Coaptic | Role | Verified | M1–M4 | PUT–ACK | M1–application verified |",
             "|---|---|---:|---:|---:|---:|"]
    for r in view["overview"]:
        cells = []
        for field in SPANS:
            m, lo, hi, gap = [v/1e6 for v in r[field]]
            cells.append(f"{m:.3f} [{lo:.3f}, {hi:.3f}] Δ {gap:.3f}")
        lines.append(f"| {r['core'][:12]} | {r['role']} | {r['count']} | " + " | ".join(cells) + " |")
    return lines + ["", f"[All 32 observations]({FILE}) at validation {SUITE} with libedhoc {run.NATIVE}.", ""]
