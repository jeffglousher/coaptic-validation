"""Evaluate coverage of this dated plan independently of product verdicts."""
from collections import Counter
from itertools import permutations
from hashlib import sha256
import json
from pathlib import Path
from replay import require


# Independent deliverables outside the 370-cell schedule. This release has
# no approved exclusions. Require an evidence verifier before closing an axis.
AXES = (
    ("Sources", "PARTIAL", "Build and rerun all applicable campaigns from one candidate. "
     "Resolve version, feature and errata changes, additional peers and clean dependency preparation."),
    ("Protocol", "PARTIAL", "Complete applicable Plugtest directions, native directory parsing, "
     "option/error boundaries, state-changing effects, Observe loss and re-registration."),
    ("Security", "PARTIAL", "Resolve independent peer support for OSCORE and EDHOC, including combined "
     "requests. Check setup, authenticated failures, replay and recovery for each applicable build."),
    ("Reliability", "PARTIAL", "Confirm capacity ceilings across comparable builds, "
     "reconnect, pool reuse and duplicate/reorder schedules across roles."),
    ("Performance", "PARTIAL", "Match control, Block1 and Block2 in both roles with one and concurrent "
     "peers. Separate setup from established protection. Measure idle through saturation and recovery."),
    ("Memory", "PARTIAL", "Match retained bodies, blocks, exchanges and security state. Attribute "
     "static, stack, heap, transport and total memory without overlap on each target."),
    ("Endurance", "PARTIAL", "Exercise sustained admission pressure, concurrent transfers, "
     "protected operation and longer outages. Single-flight 30-minute campaigns are limited screens."),
    ("Physical", "PARTIAL", "Local PC to ESP32 records include three proxy monitors. Reconfirm custody, "
     "test candidate firmware and obtain physical persistence evidence before claiming power recovery."),
    ("Routed and cloud", "BLOCKED", "PC on the same LAN was authorized. No routed or off-site cloud "
     "endpoint was provided. No public exposure or paid service."),
)


def summarize(trials):
    states = {t["status"] for t in trials} - {"NOT TESTED"}
    if not states:
        return "NOT TESTED"
    if "FAIL" in states:
        return "FAIL"
    if len(states) == 1:
        return states.pop()
    return "PARTIAL"


VERSIONS = {"coaptic":"0.0.10", "libcoap":"4.3.5", "go-coap":"3.6.0",
            "coap-rs":"0.29.0", "aiocoap":"0.4.16"}
WIDE_TOKEN = ("coaptic","libcoap")
OTHER_ENDPOINTS = ("go-coap","coap-rs","aiocoap")
ADDITIONAL = {
    "R-PUT-RETRY": ("server", VERSIONS),
    "R-BLOCK1-RETRY": ("server", VERSIONS),
    "I-DISCOVERY": ("pair", VERSIONS),
    "I-DISCOVERY-QUERY": ("pair", VERSIONS),
    "P-DISCOVERY-FILTER": ("server", VERSIONS),
    "P-OBSERVE-RESET": ("client", ("coaptic",*OTHER_ENDPOINTS)),
    "S-OSCORE-REPLAY": ("pair", (*WIDE_TOKEN,"aiocoap")),
    "P-TOKEN-CONTROL": ("client", OTHER_ENDPOINTS),
    "P-EXT-TOKEN-ADAPTED": ("client", ("aiocoap",)),
    "Q1-SERVER-512": ("server", OTHER_ENDPOINTS),
    "Q1-SERVER-64": ("server", ("go-coap",)),
    "Q2-REQUEST-SERVER": ("server", VERSIONS),
    "Q1-INCOMPLETE-EFFECT": ("server", OTHER_ENDPOINTS),
    "Q2-UNSOLICITED-PREFIX": ("client", OTHER_ENDPOINTS),
    "I-BLOCK1": ("pair", VERSIONS),
    "P-EXT-TOKEN-SUFFIX": ("client", WIDE_TOKEN),
    "I-EXT-TOKEN": ("pair", WIDE_TOKEN),
    "P-BLOCK1-FINAL-ECHO": ("client", VERSIONS),
}


def population():
    """Reconstruct each directed obligation independently of supplied results."""
    cases=json.loads(Path(__file__).with_name("cases.json").read_bytes())["cases"]
    require(len(cases)==len({r["id"] for r in cases})==30, "catalog drift")

    def expand(case,role,stacks,scheduled):
        if role=="pair":
            for client,server in permutations(stacks,2):
                yield case,role,client,server,scheduled
        else:
            require(role in ("client","server","both"),"unknown case role")
            for side in (("client","server") if role=="both" else (role,)):
                for actor in stacks:
                    yield case,side,actor,"",scheduled

    for case in cases:
        yield from expand(case["id"],case["role"],VERSIONS,True)
    for case,(role,stacks) in ADDITIONAL.items():
        yield from expand(case,role,stacks,False)


# External seals for this dated replay only. Recompute after independent review
# of a new release projection, never from the document under evaluation.
TRIALS="61a9a8dd7f65b228bf5acb3ba39f68773d6d3d3a02dc4faf34146615da648334"
SCREEN="a1d8b2cfb0add92b179a3e9af3b3be78f25b3c704a6f5e93bfd88db95e8ad9b3"
LOSS={"R-FIRST-LOSS","I-FIRST-LOSS","I-BLOCK2-LOSS","R-BLOCK2-LOSS"}


def seal(data):
    encoded=json.dumps(data,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
    return sha256(encoded).hexdigest()


def provenance(doc):
    # Seal sources of the scheduled and supplemental trial rows. Other
    # campaigns have dedicated verifiers in the overall release replay.
    names={t["evidence"].split("#")[0] for row in doc["rows"] for t in row["trials"]}
    files={k:doc.get("files",{}).get(k) for k in names if k!=doc.get("archive")}
    return {k:doc.get(k) for k in ("archive","archive_suite","archive_core","open")}|dict(files=files)


def reached(row):
    measured=False
    for trial in row["trials"]:
        injected=trial.get("loss_injected")=="yes"
        require(trial["status"]!="PASS" or injected,"pass without the scheduled drop")
        if trial["evidence"].startswith("go-loss-1.json#"):
            work=trial["metrics"]
            require(row["actor"]=="go-coap" and injected and type(work["drop"]) is int
                    and work["drop"]==1 and work["status"]==trial["status"],"inconsistent Go retry")
        measured |= injected and trial["status"] in ("PASS","FAIL")
    return measured


def evaluate(doc):
    require(doc["versions"]==VERSIONS,"wrong endpoint versions")
    for row in doc["rows"]:
        require(type(row["scheduled"]) is bool and row["trials"] and
                all(t.get("evidence") and t["status"] in
                    ("PASS","FAIL","PARTIAL","NOT TESTED","NOT IMPLEMENTED","BLOCKED")
                    for t in row["trials"]) and row["status"]==summarize(row["trials"]),
                "missing trial, unsupported verdict or changed aggregate")
    actual=Counter((r["case"],r["role"],r["actor"],r["server"],r["scheduled"])
                   for r in doc["rows"])
    require(actual==Counter(population()),"missing or substituted directed obligation")
    original = [r for r in doc["rows"] if r["scheduled"]]
    keys = {(r["case"], r["role"], r["actor"], r["server"]) for r in original}
    require(len(keys)==len(original)==370 and Counter(r["actor"] for r in original)==
            {name:74 for name in doc["versions"]}, "changed release population")
    counts = Counter(r["status"] for r in original)
    require(set(counts) <= {"PASS","FAIL","PARTIAL","NOT TESTED","NOT IMPLEMENTED","BLOCKED"}, "unapproved classification")
    unmeasured = Counter(r["case"] for r in original if r["status"]=="NOT TESTED")
    require(len(doc["open"])==len(unmeasured) and
            all(type(row["count"]) is int and row["reason"] for row in doc["open"]) and
            unmeasured == {row["case"]:row["count"] for row in doc["open"]},
            "inconsistent open cases")
    extra = [r for r in doc["rows"] if not r["scheduled"]]
    missed = [r for r in original if r["case"] in LOSS and not reached(r)]
    require(seal(doc["rows"])==TRIALS,"changed trial assignment or provenance")
    require(seal(provenance(doc))=="d2de7f3c0592c4996c133e2ba7f95066c0e55e1c221e2b3fb64c5f6a51ce99a3",
            "changed source manifest or gap explanation")
    controls=doc["servers"]
    windows=[w for profile in controls["rows"] for w in profile["windows"]]
    require(sorted(w["index"] for w in windows)==list(range(200)) and controls["minimum_ticks"]==20,
            "wrong CPU population or screen")
    for w in windows:
        require(all(type(w[k]) is int and w[k]>=0 for k in
                    ("index","n","misses","server_ticks","driver_ticks","idle_ticks"))
                and 0 < w["n"] and w["misses"]<=w["n"],"invalid screening counters")
    require(seal(controls)==SCREEN,"changed workload or measurements")
    ticks = {role:sum(w[role+"_ticks"]>=controls["minimum_ticks"] for w in windows)
             for role in ("server","driver")}
    axes = [dict(name=name,status=status,remaining=reason) for name,status,reason in AXES]
    unresolved = len(missed)+sum(counts[k] for k in ("NOT TESTED","PARTIAL","NOT IMPLEMENTED","BLOCKED"))
    incomplete = unresolved or any(r["status"] not in ("PASS","FAIL") for r in extra) or any(
        axis["status"]!="PASS" for axis in axes)
    return dict(schema="windows-release/1", status="PARTIAL" if incomplete else "PASS",
                scheduled=dict(counts), additional=dict(Counter(r["status"] for r in extra)),
                approved_exclusions=[], unreached_faults=[dict(case=r["case"], client=r["actor"],
                server=r["server"]) for r in missed], axes=axes,
                screening=dict(windows=len(windows), ticks_required=controls["minimum_ticks"],
                               at_floor=ticks, verified=sum(w["n"] for w in windows),
                               late=sum(w["misses"] for w in windows)))


def lines(gate):
    screen = gate["screening"]
    return ["## Release requirements outside the original schedule", "",
            "A measured failure counts as evidence. A fault that never occurred stays open. "
            f"{len(gate['unreached_faults'])} planned request drops remain unreached. "
            "NOT IMPLEMENTED stays open for applicability review. No exclusions have been approved.", "",
            f"The earlier {screen['windows']} server windows include {screen['verified']:,} verified "
            f"completions and {screen['late']} late finishes. At least {screen['ticks_required']} CPU "
            f"ticks were observed in {screen['at_floor']['server']} server windows and "
            f"{screen['at_floor']['driver']} driver windows. No CPU ranking is supported.", "",
            "| Requirement | Coverage | What remains |","|---|---|---|",
            *[f"| {row['name']} | {row['status']} | {row['remaining']} |" for row in gate["axes"]], ""]
