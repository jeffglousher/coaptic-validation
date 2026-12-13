"""Evaluate coverage of this dated plan independently of product verdicts."""
from collections import Counter
from replay import require


# Independent deliverables outside the 370-cell schedule. This release has
# no approved exclusions. Require an evidence verifier before closing an axis.
AXES = (
    ("Sources", "PARTIAL", "Build and rerun all applicable campaigns from one candidate. "
     "Resolve version, feature and errata changes, additional peers and clean dependency preparation."),
    ("Protocol", "PARTIAL", "Complete applicable Plugtest directions, discovery client and queries, "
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


def evaluate(doc):
    original = [r for r in doc["rows"] if r["scheduled"]]
    keys = {(r["case"], r["role"], r["actor"], r["server"]) for r in original}
    require(len(keys)==len(original)==370 and Counter(r["actor"] for r in original)==
            {name:74 for name in doc["versions"]}, "changed release population")
    counts = Counter(r["status"] for r in original)
    require(set(counts) <= {"PASS","FAIL","PARTIAL","NOT TESTED","NOT IMPLEMENTED","BLOCKED"}, "unapproved classification")
    unmeasured = Counter(r["case"] for r in original if r["status"]=="NOT TESTED")
    require(unmeasured == {row["case"]:row["count"] for row in doc["open"]},
            "inconsistent open cases")
    extra = [r for r in doc["rows"] if not r["scheduled"]]
    missed = [r for r in original if r["case"] in ("I-BLOCK2-LOSS","R-BLOCK2-LOSS") and
              r["status"]=="FAIL" and not any(t.get("loss_injected")=="yes" for t in r["trials"])]
    controls=doc["servers"]
    windows=[w for profile in controls["rows"] for w in profile["windows"]]
    require(sorted(w["index"] for w in windows)==list(range(200)) and controls["minimum_ticks"]==20,
            "wrong CPU population or screen")
    ticks = {role:sum(w[role+"_ticks"]>=controls["minimum_ticks"] for w in windows)
             for role in ("server","driver")}
    axes = [dict(name=name,status=status,remaining=reason) for name,status,reason in AXES]
    unresolved = len(missed)+sum(counts[k] for k in ("NOT TESTED","PARTIAL","NOT IMPLEMENTED","BLOCKED"))
    incomplete = unresolved or any(r["status"]=="PARTIAL" for r in extra) or any(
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
            f"{len(gate['unreached_faults'])} planned Block2 losses remain unreached. "
            "NOT IMPLEMENTED stays open for applicability review. No exclusions have been approved.", "",
            f"The earlier {screen['windows']} server windows include {screen['verified']:,} verified "
            f"completions and {screen['late']} late finishes. At least {screen['ticks_required']} CPU "
            f"ticks were observed in {screen['at_floor']['server']} server windows and "
            f"{screen['at_floor']['driver']} driver windows. No CPU ranking is supported.", "",
            "| Requirement | Coverage | What remains |","|---|---|---|",
            *[f"| {row['name']} | {row['status']} | {row['remaining']} |" for row in gate["axes"]], ""]
