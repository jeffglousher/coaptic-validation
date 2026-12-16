"""HTML for an already verified upload_campaign record, separate from common UDP."""
from collections import Counter

import upload_campaign as campaign
import upload_matrix as u
from replay import require
import wire


def totals(items):
    counts = Counter(item["result"]["status"] for item in items)
    return " · ".join(f"{counts[key]} {key}" for key in ("PASS", "FAIL", "PARTIAL") if counts[key])


def counters(values):
    return ",".join(raw.decode() if raw.isdigit() else "0x"+raw.hex() for raw in values) or "—"


def effects(row):
    if row["server"] == u.ORIGIN:
        return "No effect probe"
    values = []
    for i, event in enumerate(row["checks"]):
        try:
            msg = u.reply(event, u.probe(i))
            if msg.code != 69:
                return "Unverified probe"
            values.append(msg.body)
        except wire.Mismatch:
            return "Unverified probe"
    return counters(values)


def signals(indices, txt):
    if not indices:
        return "—"
    return (f"<details><summary>{len(indices)} mismatches</summary>"
            + txt(", ".join(map(str, indices))) + "</details>")


def render(record, txt, verdict, table):
    """Consume the original atomic profile. Keep each verdict attached to its JSON index."""
    policy, tag = u.POLICY, campaign.TAG
    uploads, isolation = record["uploads"], record["isolation"]
    require(record["policy"] == policy and record["tags"] == tag and record["versions"] == u.VERSIONS,
            "wrong upload profile")
    require([(r["client"], r["server"]) for r in uploads] == list(u.plan())
            and set(isolation) == set(u.STACKS)
            and all(set(v) == {"stable", "rotating"} for v in isolation.values()),
            "incomplete upload or isolation roster")

    def label(name):
        if name == u.ORIGIN:
            return "Wire fixture"
        version = record["versions"][name].removeprefix(name+" ")
        return txt(name+" "+version)

    directions = []
    for i, row in enumerate(uploads):
        a, b, result = row["client"], row["server"], row["result"]
        role = u.role(a, b)
        case = "I-BLOCK1" if role == "pair" else "P-BLOCK1"
        reason = result["reason"]
        # The grader checks the complete final response and server probes before the client receipt.
        if reason == "client completion" and role == "pair":
            reason += f' failed (exit {row["receipt"]["exit"]}) after 2.04 and one verified server effect.'
        detail = f'{reason}\n{result["checked_prefix"]} B checked · {len(row["blocks"])} exchanges\n#/uploads/{i}'
        diagnostic = (row.get("receipt") or {}).get("diagnostic", "—")
        directions.append([txt(case)+f"<small>{txt(role)}</small>", label(a), label(b),
                           verdict(result["status"], detail), txt(reason) if result["status"] != "PASS" else "—",
                           txt(effects(row)), txt(diagnostic), signals(result["invalid_continue"], txt)])

    controls = []
    for actor in u.STACKS:
        for mode in ("stable", "rotating"):
            result = isolation[actor][mode]["result"]
            code = result["wrong_tag_response"]
            reply = "No verified reply" if code is None else f"{code >> 5}.{code & 31:02d}"
            counts = counters(bytes.fromhex(x) for x in result["counts_hex"])
            reason = " · ".join(f"{n} {stage} {why}" for n, stage, why in result["issues"])
            if not reason:
                reason = ("Capacity refusal. Isolation remains inconclusive." if code == 163 else
                          "B had no effect. A and C each applied once.")
            path = f"#/isolation/{actor}/{mode}"
            controls.append([label(actor), mode, verdict(result["status"], reason+"\n"+path), txt(reply),
                             txt(counts), txt(reason), signals(result["atomic_signal_mismatches"], txt)])

    return "".join([
        '<section id="uploads"><h2>Atomic Block1 uploads · unprotected loopback</h2>',
        f'<p>Core {txt(record["core"])} · validation {txt(record["suite"])}. '
        'Earlier campaign without a closing observation window or measured receipt order. The four prebuilt peers have version and executable '
        'digest evidence, plus the adapter script digest for Python. No general performance ranking.</p>',
        f'<p>{txt(policy["requirement"])} {txt(policy["topology"])} {txt(policy["obligation"])} '
        f'{txt(policy["expected"])} {policy["deadline_ms"]} ms per reply, '
        f'{policy["client_deadline_ms"]} ms per trial. {txt(policy["limits"])}</p>',
        '<p>P-BLOCK1 client rows check the application receipt against fixture ACKs. Server rows use '
        'a fixture sender and probe effects before, just before completion and after upload. '
        'I-BLOCK1 also requires exit 0 and RESULT 68 73746f726564. A pair failure alone cannot assign fault. '
        'Expand a grade for the record index. Continue mismatches list zero-based block indices.</p>',
        f'<p>RFC {txt(", ".join(policy["rfc"]))} · {len(uploads)} directions · {txt(totals(uploads))}</p>',
        table(["Profile", "Client", "Server", "Result", "Failure", "Effects", "Client diagnostic", "Atomic Continue"], directions),
        '<h3>P-REQUEST-TAG · server isolation</h3>',
        f'<p>{txt(tag["procedure"])} {txt(tag["expected"])} {txt(tag["limits"])}</p>',
        '<p>A missing B reply alone cannot establish cross-tag assembly. Atomic Continue mismatches '
        'are separate diagnostics indexed by event and do not determine tag isolation.</p>',
        f'<p>RFC {txt(", ".join(tag["rfc"]))} · {len(controls)} controls · '
        f'{txt(totals(trial for actor in isolation.values() for trial in actor.values()))}</p>',
        table(["Server", "PUT token", "Result", "B response", "Effects", "Observation", "Atomic Continue"],
              controls),
        '</section>',
    ])
