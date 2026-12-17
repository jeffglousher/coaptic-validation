"""Known-answer tests from separately pinned packages, without a transport grade."""
from hashlib import sha256
from html import escape
import json
from pathlib import Path

import provider_vectors as upstream
from replay import require

LABEL = "Independent package examples"
ROOT = Path(__file__).parent/"evidence/windows-20261211/extended"
PIN = "b79dc9d321718027aa77b0a344836314749d7cfd83d12d2da886a56466b2e25e"
SUITE = "a0b19a5efb641f3f7a10fb2ed6321879d953e903"
SCOPE = ("These are upstream package tests at v1.0.2. One named example counts once. "
         "The package and parent test outcomes are consistency checks. No result transfers to plgd, "
         "a stock endpoint, a UDP role or a protected exchange between different peers.")
ORACLE = ("Replay the uncached Go test events against the pinned command, names, parents and package exits. "
          "The upstream code owns the byte comparisons. The retained events carry outcomes, not computed keys.")
SCENARIOS = {
    "C.1":"Master salt",
    "C.2":"No master salt",
    "C.3":"ID Context",
    "C.4":"Protected request 1",
    "C.5":"Protected request 2",
    "C.6":"Protected request 3",
    "C.7":"Protected response without Partial IV",
    "C.8":"Protected response with Partial IV",
    "2":"Signatures · method 0 · suite 0 · X.509",
    "3":"Static DH · method 3 · suite 2 · CCS",
}


def read(name,pin):
    raw = (ROOT/name).read_bytes().replace(b"\r\n",b"\n")
    require(sha256(raw).hexdigest() == pin,"wrong vector evidence "+name)
    return json.loads(raw)


def scenario(key):
    if key.count(".") == 2:
        group,role = key.rsplit(".",1)
        return SCENARIOS[group]+(" · client derivation" if role == "1" else " · server derivation")
    return SCENARIOS[key]


def interpretation(key):
    if key.count(".") == 2:
        return ("Compare info, derived material, IV and nonces for the selected role.",
                "Test-side HKDF derives the compared keys. The event stream cannot verify production key clearing.")
    if key.startswith("C."):
        return ("Compare protected bytes and reverse processing with the published example.",
                "Both response cases set the private freshness flag. No liveness or persistent-state evidence."
                if key in ("C.7","C.8") else "The protected request is a package input. Network delivery is untested.")
    return ("Compare the upstream EDHOC trace assertions with the published example using fixed inputs.",
            "Ephemeral inputs are injected. "+("No runtime selection of credentials is demonstrated." if key == "2"
            else "The responder receives the published first proposal directly. The initiator's first attempt is unchecked."))


def collect(history_pin):
    acquisition = read("providers-1.json",PIN)
    history = read("progress.json",history_pin)
    cases = upstream.verify(acquisition,SUITE)
    require(len(cases) == len(history["providers"]) == 13 and
            history["provider_limits"] == acquisition["policy"]["limits"],"missing provider history")
    rows = []
    for i,(case,old) in enumerate(zip(cases,history["providers"],strict=True)):
        package,name = case["id"].split("/",1)
        provider = "aquilliam/"+package
        require(old == dict(case,provider=provider,version="v1.0.2",suite=SUITE,
                evidence=f"providers-1.json#/cases/{i}",events=f"providers-1.json#/jobs/{package}/events"),
                "different provider result")
        job = acquisition["jobs"][package]
        start,end = [j for j,e in enumerate(job["events"]) if e[1] == name]
        require(job["events"][start][0] == "run" and job["events"][end][0].upper() == case["status"],
                "misassigned case events")
        number,anchor = case["rfc"].split("#")
        key = anchor.split("-",1)[1]
        expected,limit = interpretation(key)
        rows.append(dict(index=i,provider=provider,revision=upstream.VERSIONS[package],version=old["version"],
                         test=name,requirement="RFC "+number+" "+key,profile=scenario(key),
                         url="https://www.rfc-editor.org/rfc/rfc"+number+".html#"+anchor,
                         expected=expected,limitation=limit,verdict=case["status"],
                         start_event=start,terminal_event=end,events_sha256=job["events_sha256"],
                         package_exit=job["exit"],event_pointer=f"#/providers/acquisition/jobs/{package}/events",
                         result_pointer=f"#/providers/acquisition/cases/{i}"))
    return dict(acquisition=acquisition,rows=rows,evidence_sha256=PIN)


def check(saved,history_pin):
    require(json.dumps(saved,sort_keys=True,allow_nan=False) ==
            json.dumps(collect(history_pin),sort_keys=True,allow_nan=False),"changed provider inputs or event links")


def trials(data,entry):
    for row in data["rows"]:
        package = row["provider"].split("/")[-1]
        i = row["index"]
        name = row["provider"]
        job = data["acquisition"]["jobs"][package]
        yield entry(LABEL,"OSCORE example" if package=="oscore" else "EDHOC trace","provider",name,"",
                    row["profile"],row["verdict"],row["test"]+" · "+row["verdict"]+
                    f' · package exit {row["package_exit"]}',f"#/providers/rows/{i}",sample=f"Case {i}",
                    suite=SUITE,collector=SUITE,refs=row["requirement"]+" · "+row["url"],obligation=SCOPE,
                    expected=row["expected"],oracle=ORACLE,limits=row["limitation"],
                    images={name:row["version"]+" · source "+row["revision"]+" · Go tool "+upstream.GO_SHA256},
                    evidence=f'providers-1.json#/cases/{i} · file {PIN} · '+row["event_pointer"]+f' · indices {row["start_event"]} and {row["terminal_event"]} · '+
                    row["events_sha256"]+" · go "+" ".join(job["args"]))


def export(data):
    for row in data["rows"]:
        yield dict(row,suite=SUITE,toolchain=upstream.POLICY["toolchain"],runner=data["acquisition"]["runner"],
                   origin_sha256=PIN,oracle=ORACLE,scope=SCOPE)


def render(data,table,verdict):
    body = []
    for row in data["rows"]:
        body.append([row["provider"],f'<a href="{escape(row["url"])}">{escape(row["requirement"])}</a>',
                     escape(row["profile"]),verdict(row["verdict"]),
                     f'<details><summary>{escape(row["test"])}</summary>{escape(row["expected"])} '
                     f'{escape(row["limitation"])}<p>{row["event_pointer"]} · {row["start_event"]} and '
                     f'{row["terminal_event"]}</p><p>Source {row["revision"]}</p></details>'])
    return ('<section id="providers"><h2>'+LABEL+'</h2><p>'+SCOPE+'</p><p>'+ORACLE+
            ' <a href="providers.csv">All case and event references</a></p>'+
            table(["Provider","Example","Inputs","Upstream result","Checks and limits"],body,
                  "Package-level known-answer tests · OSCORE and EDHOC")+'</section>')


def markdown(data):
    yield from ["","## "+LABEL,"",SCOPE,"",ORACLE,"","[Event index](providers.csv)","",
                "| Package | Example | Inputs | Upstream result | Limitation |","|---|---|---|---|---|"]
    for r in data["rows"]:
        yield f'| {r["provider"]} | [{r["requirement"]}]({r["url"]}) | {r["profile"]} | {r["verdict"]} | {r["limitation"]} |'
    yield ""
