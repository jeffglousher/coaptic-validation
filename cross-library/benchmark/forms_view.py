"""Verified, separate views of native client behavior with ACK and NON responses."""
from collections import Counter
from hashlib import sha256
from html import escape
import json

import forms_replay as replay
import fresh_sources as src
import location_view as con
from replay import require
import source_view

LABEL = "Location ACK and NON"
PIN = "c999b8937cd4535cbd5fe38b82b0bda2eb6f2567a1ba6aa4d4f6a80c57f86c11"
OBSERVER = "db919cc970e706092fa30557377bbe8bba9a0720"
TYPES = {"ACK": "Piggybacked ACK", "NON": "Separate NON"}
SUMMARY = ("All five clients delivered each of the 12 reserved-option probes in both response forms. "
           "That gives 60 failures per form. All 45 valid controls per form passed. These results "
           "apply only to the five configured clients on unprotected loopback. "
           "Silence means no reply on the wire. Delivered means the application returned the exact challenge.")
CRITICAL = ("For critical option 65001, Go, coap-rs and aiocoap delivered both challenges. "
            "Only libcoap returned an Empty Reset to NON without delivery. Coaptic returned no result "
            "for either form and libcoap returned no result for ACK. Those three silent outcomes "
            "remain partial because timeout and local error cannot be ruled out.")


def check(data, separate):
    record = data["raw"]
    raw = (json.dumps(record, indent=2, sort_keys=True, allow_nan=False)+"\n").encode()
    plan = record["plan"]
    require(sha256(raw).hexdigest() == PIN and plan == replay.live.plan(separate["raw"]["plan"]["inputs"], OBSERVER)
            and plan["inputs"]["build"] == con.BUILD, "changed response evidence, driver or images")
    challenges = [r["challenge"] for campaign in (record, separate["raw"]) for r in campaign["rows"]]
    require(len(challenges) == len(set(challenges)) == 330, "missing or shared response challenges")
    require(data["rows"] == replay.grades(record["rows"]), "changed client disposition")
    for actor in replay.live.con.ACTORS:
        for form in TYPES:
            rows = [r for r in data["rows"] if (r["actor"], r["form"]) == (actor, form)]
            critical = (("PASS", "RST", "no result") if (actor, form) == ("libcoap", "NON") else
                        ("PARTIAL", "silence", "no result") if actor in ("libcoap", "coaptic") else
                        ("FAIL", "silence", "delivered"))
            require(Counter((r["group"], r["status"], r["wire"], r["application"]) for r in rows)
                    == {("accept", "PASS", "silence", "delivered"): 9,
                        ("EID 4949", "FAIL", "silence", "delivered"): 12,
                        ("critical", *critical): 1}, "unexpected reviewed response pattern")


def load(stage, folder, separate):
    data = replay.review(stage, folder, con.BUILD, folder/"forms-1", PIN)
    check(data, separate)
    return data


def expected(row):
    if row["group"] == "accept":
        return "Deliver the exact 2.01 challenge without a reply."
    reason = "EID 4949" if row["group"] == "EID 4949" else "Unrecognized critical option"
    return reason+(" · ignore ACK silently without delivery." if row["form"] == "ACK" else
                   " · reject NON without delivery. Empty Reset is optional.")


def oracle(policy, row):
    if row["group"] == "accept":
        return policy["accept"]+" Require a clean exit, exact receipt and a completed receive interval."
    return policy["oracle"]


def detail(data, row):
    raw = data["raw"]["rows"][row["slot"]]
    empty = "\nEmpty ACK "+raw["empty"] if raw["empty"] else ""
    return (f'{TYPES[row["form"]]} · {con.shape(row)} · wire {row["wire"]} · application {row["application"]}. {row["reason"]}\n'
            f'POST {raw["request"]}{empty}\nCreated {raw["response"]}\n'
            f'Client {", ".join(p["data"] for p in raw["rx"]) or "no reply"}\n'
            f'Application {raw["stdout"].rstrip()}\nChallenge {raw["challenge"]}')


def trials(data, entry):
    plan = data["raw"]["plan"]
    policy = plan["policy"]
    for row in data["rows"]:
        actor, i = row["actor"], row["slot"]
        yield entry(LABEL, con.CASES[row["group"]], "client", actor, "", TYPES[row["form"]]+" · "+con.shape(row),
                    row["status"], detail(data, row), f"#/forms/rows/{i}", suite=con.SUITE, core=src.CANDIDATE,
                    refs=[source_view.cite(s) for s in policy["references"]], obligation=policy["eligibility"]+" · "+policy["seed"],
                    expected=expected(row), oracle=oracle(policy, row), limits=policy["limits"],
                    evidence=f"{LABEL} · #/forms/raw/rows/{i}",
                    images={actor: con.identity(plan["inputs"], actor, OBSERVER)})


def markdown(data):
    lines = ["", "## Piggybacked ACK and separate NON responses", "", SUMMARY, "", CRITICAL, "",
             "| Client | Response | Valid controls | EID 4949 | Critical 65001 |", "|---|---|---|---|---|"]
    for actor in replay.live.con.ACTORS:
        for form, label in TYPES.items():
            rows = [r for r in data["rows"] if (r["actor"], r["form"]) == (actor, form)]
            critical = next(r for r in rows if r["group"] == "critical")
            lines.append(f'| {actor} | {label} | 9 PASS | 12 FAIL | {critical["status"]} · {critical["wire"]}'
                         f' · {critical["application"]} |')
    return lines+["", "[220 exchanges and application receipts](index.html#forms)"]


def render(data, basis, table, grade):
    plan = data["raw"]["plan"]
    policy = plan["policy"]
    out = ['<section id="forms"><h2>Location options · ACK and NON responses</h2>',
           '<p>'+SUMMARY+'</p><p>'+CRITICAL+'</p><p><strong>Rejection probes</strong> '+policy["oracle"]+'</p>',
           '<p>Reviewed sections for all three Location response forms. '+
           source_view.links(basis, policy["references"])+'</p>']
    actors = replay.live.con.ACTORS
    for form, title in TYPES.items():
        grid = {}
        for row in data["rows"]:
            if row["form"] != form:
                continue
            group, actor, shape = row["group"], row["actor"], con.shape(row)
            fields = [expected(row), detail(data, row), policy["eligibility"], oracle(policy, row), policy["seed"],
                      policy["limits"], con.identity(plan["inputs"], actor, OBSERVER), "Suite "+con.SUITE]
            if actor == "coaptic":
                fields.append("Coaptic "+src.CANDIDATE)
            fields.append(f'#/forms/raw/rows/{row["slot"]}')
            grid.setdefault((group, shape), {})[actor] = grade(
                row["status"], "\n".join(fields), context=f"{actor} client · {title} · {group} · {shape}")
        out.append(table(["Response shape", *[k+" "+con.common.VERSIONS[k] for k in actors]],
                         [[escape(shape)+"<small>"+escape(group)+"</small>", *[cells[k] for k in actors]]
                          for (group, shape), cells in grid.items()], title+" · client results"))
    return "".join(out)+"</section>"
