"""Bind the one reviewed Location roster to its raw records and exact builds."""
from collections import Counter
from hashlib import sha256
from html import escape
import json

import fresh_campaign as common
import fresh_sources as src
import location_replay as replay
from replay import require

LABEL = "Location responses"
BUILD = "59d78476b0d817d52692dc86beb11577c8a27d0f7e8a9f4f37bea13dc36d1737"
RECEIPT = "16c90ea1cc5b50718f33eea1ba93ee5fdfd16a3892ad30aed96e0f5d89ccf15f"
OBSERVER = "8ece03a720623be3f87583876b82d9d47b393b5a"
SUITE = "ee63004caabf54f63f205488422edb034d00f186"
CASES = {"EID 4949": "P-LOCATION-RESERVED", "accept": "P-LOCATION-ACCEPT", "critical": "P-OPTION-CRITICAL"}
EXPECT = {"accept": "Empty ACK and exact Created payload delivered.",
          "EID 4949": "Unsupported reserved option with Location. Empty Reset and no delivery.",
          "critical": "Unrecognized critical option. Empty Reset and no delivery."}
ACCEPT = ("Compare the Empty ACK with the separate response MID and the application receipt "
          "with the exact 16-byte challenge. Require a successful process with no diagnostics.")
SUMMARY = ("All 60 EID 4949 probes failed. Each client acknowledged and delivered all 12 responses "
           "it should have rejected. "
           "All 45 acceptance controls passed. In the separate option 65001 check, "
           "Coaptic and libcoap sent Reset with no delivery. The other three acknowledged and delivered.")
LIMITS = ("The configured clients have no private extension for options 128, 132, 136 or 140. "
          "The correction applies when one of those unsupported options accompanies Location-Path "
          "or Location-Query. This is one separate CON profile. No ACK-carried or NON response, "
          "server result, Plugtest grade, certification or cross-version conclusion. "
          "NO_RESULT establishes only that the adapter returned no challenge. "
          "The adapter may have timed out or received an error.")


def check(data):
    record, results = data["raw"], data["rows"]
    raw = (json.dumps(record, indent=2, sort_keys=True, allow_nan=False)+"\n").encode()
    require(sha256(raw).hexdigest() == RECEIPT, "different Location observation record")
    plan = record["plan"]
    require(plan["inputs"]["build"] == BUILD and plan["inputs"]["source"]["suite"] == SUITE and
            plan["inputs"]["source"]["core"] == src.CANDIDATE and plan["observer"] == OBSERVER
            and plan["schedule"] == replay.live.schedule() and plan["policy"] == replay.live.POLICY
            and results == replay.grades(record["rows"]), "changed Location results or policy")
    for actor in replay.live.ACTORS:
        trials = [r for r in results if r["actor"] == actor]
        counts = Counter((r["group"], r["status"], r["wire"], r["application"]) for r in trials)
        critical = ("PASS", "RST", "no result") if actor in ("coaptic", "libcoap") else ("FAIL", "ACK", "delivered")
        require(counts == {("accept", "PASS", "ACK", "delivered"): 9,
                           ("EID 4949", "FAIL", "ACK", "delivered"): 12,
                           ("critical", *critical): 1}, "reviewed Location summary drift")


def load(stage, folder):
    result = replay.review(stage, folder, BUILD, RECEIPT)
    data = dict(raw=src.read(folder/"trials/record.json"), rows=result["rows"])
    check(data)
    return data


def shape(row):
    location = {"none": "No Location", "both": "Path and query", "query": "Query", "path": "Path"}[row["location"]]
    return location+(" · option "+str(row["option"]) if row["option"] else " · baseline")


def identity(inputs, actor, observer=OBSERVER):
    values = [common.VERSIONS[actor], inputs["images"][actor]]
    if actor == "aiocoap":
        values.extend(["script above", "interpreter "+inputs["python"], "package "+inputs["aiocoap"]])
    if actor == "libcoap":
        values.append(inputs["source"]["libcoap"])
    return " · ".join([*values, "builder "+inputs["source"]["builder"], "observer "+observer])


def detail(data, row):
    raw = data["raw"]["rows"][row["slot"]]
    return (f'{shape(row)} · {row["wire"]} · {row["application"]}. {row["reason"]}\n'
            f'POST {raw["request"]}\nEmpty ACK {raw["empty"]}\nCreated {raw["response"]}\n'
            f'Client {", ".join(raw["rx"])}\nApplication {raw["stdout"]}')


def trials(data, entry):
    inputs = data["raw"]["plan"]["inputs"]
    policy = data["raw"]["plan"]["policy"]
    for r in data["rows"]:
        i, actor = r["slot"], r["actor"]
        group = r["group"]
        obligation = {"accept": "Valid response control", "critical": "Unrecognized critical option",
                      "EID 4949": "Verified EID 4949 · unsupported reserved option with Location"}[group]
        yield entry(LABEL, CASES[group], "client", actor, "", "Separate CON · "+shape(r),
                    r["status"], detail(data, r), f"#/location/rows/{i}", suite=SUITE, core=src.CANDIDATE,
                    refs=policy["references"], obligation=obligation+" · "+policy["seed"], expected=EXPECT[group],
                    oracle=ACCEPT if group == "accept" else policy["oracle"], limits=LIMITS, evidence=f"Location responses · #/location/raw/rows/{i}",
                    images={actor: identity(inputs, actor)})


def markdown(data):
    lines = ["", "## Separate Created responses", "", SUMMARY, "", LIMITS, "",
             "| Client | Acceptance controls | EID 4949 | Critical option 65001 |", "|---|---|---|---|"]
    for actor in replay.live.ACTORS:
        counts = []
        for group in ("accept", "EID 4949", "critical"):
            labels = Counter(r["status"] for r in data["rows"] if r["group"] == group and r["actor"] == actor)
            counts.append(" · ".join(f"{n} {k}" for k, n in sorted(labels.items())))
        lines.append("| "+" | ".join([actor, *counts])+" |")
    return lines+["", "See [the client matrix](index.html#location) for 110 exchanges and application receipts."]


def render(data, table, grade):
    inputs = data["raw"]["plan"]["inputs"]
    policy = data["raw"]["plan"]["policy"]
    grid = {}
    for r in data["rows"]:
        actor, group = r["actor"], r["group"]
        fields = [EXPECT[group], detail(data, r), ACCEPT if group == "accept" else policy["oracle"], policy["seed"],
                  identity(inputs, actor), "Suite "+SUITE]
        if actor == "coaptic":
            fields.append("Coaptic "+src.CANDIDATE)
        fields.append(f'#/location/raw/rows/{r["slot"]}')
        grid.setdefault((group, shape(r)), {})[actor] = grade(
            r["status"], "\n".join(fields), context=f'{actor} client · {group} · {shape(r)}')
    actors = replay.live.ACTORS
    return ('<section id="location"><h2>Location options · separate Created responses</h2>'
            '<p>'+SUMMARY+'</p><p>'+LIMITS+'</p>'
            '<p><a href="https://www.rfc-editor.org/rfc/inline-errata/rfc7252.html">RFC 7252 §5.10.7 and EID 4949</a>'
            ' · <a href="https://www.iana.org/assignments/core-parameters">IANA option registry</a>. '
            'Each cell expands to wire bytes and application output. Columns identify clients.</p>'+
            table(["Response shape", *[k+" "+common.VERSIONS[k] for k in actors]],
                  [[escape(label)+"<small>"+escape(group)+"</small>", *[values[k] for k in actors]]
                   for (group, label), values in grid.items()], "Location and independent option checks")+"</section>")
