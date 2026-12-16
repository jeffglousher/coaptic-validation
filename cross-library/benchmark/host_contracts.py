"""Join qualification declarations to Cargo list/run records without counting links as runs."""
from collections import Counter,defaultdict
from html import escape
import json
from pathlib import Path

from replay import require
import response_view
from response_view import ev

CATALOG = "8842c4aaccc5bb68136e9233d4d9dec53c95fecf0fa399c2b675b96e64b9b560"
COUNTS = {"core-all":288,"core-alloc,oscore":288,"core-oscore":262,"core-alloc":228,"core-minimal":208,"core-std":208}
PIN = "eec422e747a10981d469b6beecaa42d61d214ca265c79f399d7497cf8fee73d2"
LABEL = "Other contract host tests"
SCOPE = ("These are local test outcomes grouped by declarations in the suite. The RFC references are "
         "catalog claims. They do not award protocol or endpoint credit. Each test in a profile appears "
         "once in the trial index, even when two contracts name it. A missing listing is an open "
         "applicability question. No omission is an approved exclusion.")


def catalog():
    raw = (Path(__file__).resolve().parents[2]/"tools/qualification/contracts.json").read_bytes()
    doc = json.loads(raw)
    require(ev.digest(doc)==CATALOG,"different host requirement inventory")
    return doc["requirements"]


def names(requirements):
    mapped = defaultdict(list)
    for req in requirements:
        for name in req["tests"]:
            mapped[name].append(req)
    return dict(mapped)


def key(row):
    return row["owner"],row["name"],row["profile"]


def linked(methods,response):
    return {key(row):(row,f"#/{part}/local/{i}") for part,d in (("methods",methods),("response",response))
            for i,row in enumerate(d["local"])}


def collect(features,methods,response):
    requirements = catalog()
    mapped = names(requirements)
    rows = ev.local_tests(features,lambda owner,name:name in mapped,COUNTS,288)
    used = linked(methods,response)
    for r in rows:
        require(key(r) not in used or used[key(r)][0]==r,"conflicting host test ownership")
    return dict(requirements=requirements,catalog=CATALOG,local=[r for r in rows if key(r) not in used])


def lookup(data,methods,response):
    mapped = names(data["requirements"])
    seen = {}
    for record,pointer in list(linked(methods,response).values())+[
            (r,f"#/contracts/local/{i}") for i,r in enumerate(data["local"])]:
        n,p = record["name"],record["profile"]
        if n in mapped:
            require((n,p) not in seen,"ambiguous test identity")
            seen[n,p] = record,pointer
    return seen


def check(data,methods,response):
    require(data["requirements"]==catalog() and data["catalog"]==CATALOG and ev.digest(data)==PIN,
            "changed host contract evidence")
    observed = lookup(data,methods,response)
    require(Counter(p for _,p in observed)==COUNTS and
            {n for n,_ in observed}==set(names(data["requirements"])) and
            len({(r["name"],r["owner"]) for r,_ in observed.values()})==288,"missing test or ambiguous owner")


def trials(data,host,entry,others):
    refs = names(data["requirements"])
    # Enrich existing local observations in place. Never duplicate their verdicts.
    for r in others:
        if r["role"]=="local test" and r["case"] in refs:
            r["related_tests"] += " · "+reference(refs[r["case"]])
    for r in response_view.host_trials(data["local"],host,entry,LABEL,"contracts",[]):
        r["references"] = reference(refs[r["case"]])
        r["applicability"] = "Local assertion named in suite contract · no clause credit"
        yield r


def reference(items):
    return " · ".join(f'Catalog {c["id"]} · RFC {c["rfc"]} §{c["section"]}' for c in items)


def export(doc):
    data = doc["contracts"]
    observed = lookup(data,doc["methods"],doc["response"])
    for n,items in sorted(names(data["requirements"]).items()):
        owner = observed[n,"core-all"][0]["owner"]
        for p in COUNTS:
            record,pointer = observed.get((n,p),({},""))
            yield dict(test=n,owner=owner,profile=p,result=record.get("status","NOT LISTED"),
                       declared=reference(items),pointer=pointer,executed=bool(record),
                       listing=record.get("listing",""),run=record.get("run",""),
                       executable_label=record.get("executable_label",""),features=ev.FEATURES,
                       suite=doc["host"]["plan"]["suite"],core=doc["host"]["plan"]["core"],catalog=CATALOG)


def summary(doc):
    rows = list(export(doc))
    seen = [r for r in rows if r["executed"]]
    return (f'{len(doc["contracts"]["requirements"])} host contracts name 288 distinct tests through 289 links. '
            f'{len(seen):,} profile executions passed. {len(rows)-len(seen)} other combinations have no listing. '
            f'{sum(not r["pointer"].startswith("#/contracts/") for r in seen)} executions already appear '
            'under method, overload or No-Response tests.')


def render(doc,table):
    data = doc["contracts"]
    observed = lookup(data,doc["methods"],doc["response"])
    rows=[]
    for c in data["requirements"]:
        labels=[]
        for name in c["tests"]:
            profiles=[p for p in COUNTS if (name,p) in observed]
            labels.append('<li>'+escape(name)+f' · {len(profiles)}/6 listed</li>')
        rows.append([f'<details><summary>{escape(c["id"])}</summary><ul>'+"".join(labels)+'</ul></details>',
                     f'RFC {c["rfc"]} §{escape(c["section"])}',str(len(labels)),
                     *[str(sum((name,p) in observed for name in c["tests"])) for p in COUNTS]])
    return ('<section id="contracts"><h2>Host contracts and test listings</h2><p>'+summary(doc)+'</p><p>'+SCOPE+
            '</p><p><a href="contracts.csv">All names by feature profile</a> · Search a test name in '
            '<a href="#trials">Find a trial</a> for its log digests. The columns count listed tests per contract. '
            'One test belongs to two contracts, so row totals overlap.</p>'+
            table(["Contract and names","Catalog citation","Named",*COUNTS],rows,"Listed and passed by Coaptic feature profile")+
            '</section>')


def markdown(doc):
    return ["","## Host contracts","",summary(doc),"",SCOPE,"","[Names by profile](contracts.csv)",""]
