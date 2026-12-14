"""Bind the Q-Block build to the two original jobs and all directed CoAP#4 outcomes."""
from hashlib import sha256
import json

import plug_q_check as check
import plug_recovery_view as prior
from plug_recovery_view import existing, runner, source, require

COLLECTOR = "12a673ad56f4f3e3773c285935676125b93a3900"
FILE = "plug-1e43e51.json"
SHA = "867ff5b932b692a32a615bddac61366583c63109b3ba437b84fa928b812bd6c4"
INPUTS = dict(prior.INPUTS, core="e08b40e8314093ae7092bc0e20ae92fc944511741ca1d84cb8531f92ea89b997", report="41fbc4356a338f3398a2bbc0ae057270f87eafc9e9427d1746873a3c21889729")


def verify(record, reference, recovery):
    plan, doc = record["plan"], record["run"]
    require(plan == dict(source=COLLECTOR, helper=check.base.HELPER, driver=source(check.base),
                         core=check.CORE, suite=runner.rust.BASE, flags=check.FLAGS,
                         extension=source(check), extra_engine_case=check.GUARD,
                         checkout_bytes=745189827), "different candidate, collector or setup")
    require(recovery["core"] == check.base.CORE and recovery["previous"] == reference["core"]
            and set(recovery["differences"]) <= {row["id"] for row in reference["rows"]},
            "different previous observation")
    previous = dict(core=recovery["core"], pairs=reference["pairs"],
                    rows=[dict(row,cells=recovery["differences"].get(row["id"],row["cells"]))
                          for row in reference["rows"]])
    result = prior.evaluate(doc,previous,plan,INPUTS,FILE,check.validate)
    # Report the grouped Engine assertions separately from the App socket roles.
    rows = existing.td_matrix(doc)
    breakdown = []
    for i, name in enumerate(("Engine", *existing.PAIRS)):
        active = [row["cells"][i][0] for row in rows if row["group"] != "6LoWPAN"]
        statuses = {key:active.count(key) for key in ("PASS","FAIL","NOT TESTED","NOT APPLICABLE","PARTIAL")}
        require(sum(statuses.values()) == len(active) == 59, "role total")
        breakdown.append(dict(name=name, counts=statuses))
    return dict(result, breakdown=breakdown,
                limits=prior.LIMITS+" DTLS_03 uses the /secure stimulus over the inconsistent /test step. "
                       "DTLS_02 stays skipped.",
                guard="PASS" if check.GUARD in doc["jobs"]["engine"]["passed"] else "FAIL")


def load(root, reference, recovery):
    raw = (root/FILE).read_bytes().replace(b"\r\n", b"\n")
    require(0 < len(raw) <= 128*1024 and sha256(raw).hexdigest() == SHA, "wrong Q-Block Plugtest receipt")
    return verify(json.loads(raw),reference,recovery)


def markdown(group):
    lines = prior.markdown(group,"CoAP#4 after the Q-Block storage change")
    lines += [f"Outgoing transfer guard **{group['guard']}**. This is one Engine regression. "
              "It contributes no extra Plugtest scenario. The table covers 59 scenarios per role, excluding 6LoWPAN.", "",
              "| Role | PASS | FAIL | NOT TESTED | NOT APPLICABLE | PARTIAL |", "|---|---:|---:|---:|---:|---:|"]
    for role in group["breakdown"]:
        lines.append("| "+role["name"]+" | "+" | ".join(map(str,role["counts"].values()))+" |")
    return lines+[""]
