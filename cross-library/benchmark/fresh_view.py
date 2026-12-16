"""Compare independent host runs only on identical directed obligations."""
from collections import Counter
from html import escape
from itertools import permutations

import fresh_campaign
import fresh_provenance as pins
from replay import require

LABEL = "Clean rebuild"
RESULTS = "e8aa9d86a2bb0a90a72770b44f25d56322a96463fa14f60d98d4c43a4c053834"
LIMITS = ("Windows IPv4 loopback. No timing, security exchange or device grade. "
          "Earlier images have separate provenance. The first clean campaign sealed the launcher, "
          "inputs, output images and build records. Its build driver was retained separately. "
          "The interpreter hash and installed aiocoap package hash identify different inputs.")


def by_obligation(trial):
    keyed = {(r["case"], r["role"], r["actor"], r["server"]): r for r in trial["rows"]}
    require(len(keyed) == len(trial["rows"]) == 370, "duplicated or incomplete comparison")
    return keyed


def compare(new, previous):
    left, right = by_obligation(new), by_obligation(previous)
    require(left.keys() == right.keys() and new["rules"] == previous["rules"], "different common obligations")
    changes = []
    for key, row in left.items():
        old = right[key]
        if (row["status"], row["loss"]) != (old["status"], old["loss"]):
            changes.append(dict(slot=list(key), before=[old["status"], old["loss"]],
                                after=[row["status"], row["loss"]]))
    return dict(matched=len(left), changed=changes)


def join(path, previous, core):
    data = fresh_campaign.verify(path, pins.RECEIPT)
    require(data["proof"]["core"] == core and data["end"]["results"] == RESULTS, "wrong clean run")
    result = data["result"]
    result.update(plan=data["proof"], receipt=data["receipt"], finish=data["end"],
                  launch=pins.LAUNCH, wheel=pins.WHEEL, limits=LIMITS, comparison=compare(result, previous))
    return result


def overview(trial):
    delta = trial["comparison"]
    return (f'Compared {delta["matched"]} cases by requirement, role and endpoints with the earlier '
            f'five-stack run. {len(delta["changed"])} changed verdict or loss status. '
            'Agreement includes failures and unresolved cases.')


def directions(trial, table, grade, basis=None):
    import source_view
    actors = list(trial["images"])
    pairs = {(a, b): [] for a, b in permutations(actors, 2)}
    rules = {k for k, rule in trial["rules"].items() if rule["role"] == "pair"}
    for row in trial["rows"]:
        if row["role"] == "pair":
            pairs[row["actor"], row["server"]].append(row)

    def cell(a, b):
        if a == b:
            return "—"
        direction = f"{a} client to {b} server"
        items = pairs[a, b]
        require(len(items) == len(rules) and {r["case"] for r in items} == rules,
                "missing or duplicate direction")
        counts = Counter(r["status"] for r in items)
        labels = " ".join(f'<strong data-grade="{escape(k)}">{n} {escape(k)}</strong>'
                          for k, n in sorted(counts.items()))
        detail = []
        for r in items:
            rule = trial["rules"][r["case"]]
            info = [r["case"], rule["level"], "Original · "+rule["rfc"],
                    *source_view.detail(basis, r["case"]), rule["expect"], r["reason"],
                    "Loss "+r["loss"] if r["loss"] else "", f'results.json#/results/{r["index"]}']
            if r["status"] == "FAIL":
                info.append("Invalid client request. Server ungraded.")
            verdict = grade(r["status"], "\n".join(filter(None, info)), context=direction+" · "+r["case"])
            detail.append("<li>"+escape(r["case"])+" "+verdict+"</li>")
        name = '<span class="sr">'+escape(direction)+' · </span>'
        return "<details><summary>"+name+labels+"</summary><ul>"+"".join(detail)+"</ul></details>"

    body = [[escape(a), *[cell(a, b) for b in actors]] for a in actors]
    return ('<h3>Clean rebuild · directed pairs</h3><p>'+escape(overview(trial))+'</p>'
            '<p>Read each row from the client to the server named above its column. '
            'Expand a count for individual cases and each verdict for its wire evidence. '
            'Self-pairs were unscheduled. A client error leaves the server ungraded.</p>'+
            table(["Client ↓ · server →", *actors], body, "Directed outcomes · pairs only")+
            '<details><summary>Build and replay identities</summary><p>'+escape(trial["limits"])+'</p>'+
            table(["Record", "SHA-256"], [[escape(k), escape(v)] for k, v in {
                **trial["plan"]["manifests"], "Python package": trial["plan"]["package"],
                "Python wheel": trial["wheel"], "Start": trial["finish"]["start"],
                "Results": trial["finish"]["results"], "End": trial["receipt"]}.items()], "Private build records")+
            '<p>Launch and build sources · '+escape(trial["launch"])+'</p></details>')
