"""Side-by-side Echo controls with application delivery separate from wire retry."""
from html import escape
import json

import echo_diagnosis as diag
import echo_stock_evidence as stock

import echo_campaign as live
import echo_reader as reader
import fresh_sources as src
from replay import require

LABEL = "Echo clients"
PROFILE = "UDP · CON POST · piggybacked ACK"
OBSERVER = "a8c78e2b986dc9a3753b7d61f08a46f93ef6b364"
PLAN = "f4f98381cfb1aa11b4455707031b63daa935aa8b65a268168a6e0daa73ce4a04"
RECORD = "d74832b0de62e723c0ab6cc214a083f8329f8d372b1b8600a4a59da375317ad9"
LINKS = {**diag.LINKS, **stock.LINKS, "Echo plan": PLAN, "Echo record": RECORD}
MARKERS = ["9175-"+n+"-1" for n in ("251","306","307","309","310","315","414","418")]
NAMES = {"created":"Bare 2.01", "unauthorized":"Bare 4.01", "success-echo":"2.01 with 8-byte Echo",
         "eight":"4.01 · 8 bytes", "twelve":"4.01 · 12 bytes", "thirteen":"4.01 · 13 bytes",
         "forty":"4.01 · 40 bytes", "twice":"4.01 · 8 then 40 bytes"}
CONTROL = (*live.CONTROLS,"success-echo")


def check(data):
    diag.check(data)
    stock.check(data)
    expected = reader.review(data["raw"],OBSERVER,RECORD,PLAN)
    require(reader.canonical(expected) == reader.canonical(data["rows"]), "inconsistent Echo projection")


def load(stage, folder):
    data = reader.load(stage,folder/"trials",OBSERVER,RECORD,PLAN)
    data["modes"] = diag.load(stage,folder,data["raw"])
    data["stock"] = stock.load(folder/"stock-1",data)
    return data


def target(row):
    name = row["case"]
    if name in CONTROL:
        return NAMES[name]+". One request and exact application receipt. No follow-up operation."
    return NAMES[name]+". One automatic retry per delivered challenge and exact final 2.01 receipt."


def counts(r):
    planned = () if r["case"] in CONTROL else live.CASES[r["case"]]
    issued = planned[:r["replies"]]
    repeats = sum(p["repeat"] is not None for p in r.get("packets",[]))
    return dict(request_datagrams=r["requests"],distinct_requests=r["requests"]-repeats,
                repeated_datagrams=repeats,planned_challenges=len(planned),issued_challenges=len(issued),
                issued_lengths_bytes=" then ".join(map(str,issued)))


def line(r):
    c = counts(r)
    if c["planned_challenges"]:
        sizes = c["issued_lengths_bytes"]
        stimulus = (f'{c["issued_challenges"]}/{c["planned_challenges"]} challenges issued'
                    +(" · "+sizes+" bytes" if sizes else ""))
    else:
        stimulus = NAMES[r["case"]] if r["replies"] else "No control response issued"
    def units(n,one,many):
        return str(n)+" "+(one if n == 1 else many)
    return " · ".join([stimulus, f'round {r["round"]}',
                       units(c["request_datagrams"],"request datagram","request datagrams"),
                       units(c["distinct_requests"],"distinct request","distinct requests"),
                       units(c["repeated_datagrams"],"repeat","repeats"),
                       units(r["retries"],"exact retry","exact retries"),
                       r["application"]+". "+r["reason"]+" "+r["wire"]])


def identity(data, actor):
    proof = data["raw"]["plan"]["inputs"]
    return live.location.identity(proof,actor,OBSERVER)+" · POST build "+proof["build"]


def detail(data, r):
    i = r["slot"]
    row = data["raw"]["rows"][i]
    tokens = ("reused" if r["reused_token"] else "changed") if r["retries"] else "no exact retry"
    lines = [line(r), "3 s client budget · 6 s guard · 80 ms post-exit drain · eight-datagram cap",
             "Token on exact retries answered by the reference · "+tokens,
             f'Slot {i} · loopback UDP port {row["server"]} · late datagrams {r["late"]}',
             f'Observed process exit at {row["ended_ns"]} ns · exit {row["exit"]} · guard {row["guard"]}']
    for e in row["events"]:
        lines.append(f'From {e["port"]} at {e["rx_ns"]} ns · {e["rx"]}')
        if "tx" in e:
            lines.append(f'To {e["port"]} at {e["tx_ns"]} ns · {e["tx"]}')
    lines.extend(["Output hex · "+row["stdout"],"Stderr SHA-256 · "+row["stderr"],
                  "Planned Echo values, including any unsent · "+(", ".join(row["values"]) or "none"),
                  "Drawn receipt strings · "+", ".join(row["receipts"])])
    return "\n".join(lines)


def evidence(data, r):
    i = r["slot"]
    raw = data["raw"]["rows"][i]
    return (f'#/echo/raw/rows/{i} · trials/{i:03}.json · SHA-256 {reader.digest(raw)} · '
            f'plan {PLAN} · record {RECORD}')


def refs(r):
    return [*live.POLICY["references"], *MARKERS] if r["case"] not in live.CONTROLS else live.POLICY["references"][-2:]


def common_trials(data, entry):
    p = live.POLICY
    for r in data["rows"]:
        a, i = r["actor"], r["slot"]
        yield entry(LABEL, "ECHO-"+r["case"].upper(), "client",a,"",PROFILE,r["status"],
                    detail(data,r),f"#/echo/rows/{i}", suite=live.location.SUITE, collector=OBSERVER,
                    core=src.CANDIDATE, refs=refs(r), obligation=p["topology"]+" "+p["eligibility"],
                    expected=target(r),oracle=p["oracle"]+" "+p["seed"],limits=p["limits"]+" "+p["adapter"],
                    evidence=evidence(data,r), images={a:identity(data,a)},sample=f'Round {r["round"]}')


def common_export(data):
    for r in data["rows"]:
        i = r["slot"]
        raw = data["raw"]["rows"][i]
        yield dict(**r, profile=PROFILE, expected=target(r), observation=detail(data,r),
                   identity=identity(data,r["actor"]), observer=OBSERVER, suite=live.location.SUITE,
                   core=src.CANDIDATE if r["actor"] == "coaptic" else "",
                   references=" · ".join(refs(r)), oracle=live.POLICY["oracle"],
                   limits=live.POLICY["limits"]+" "+live.POLICY["adapter"],
                   process_ns=raw["ended_ns"],drain_end_ns=raw["elapsed_ns"],
                   evidence=evidence(data,r),pointer=f"#/echo/rows/{i}")


def summary(data):
    rows = data["rows"]
    controls = [r for r in rows if r["case"] in CONTROL]
    challenged = [r for r in rows if r["case"] not in CONTROL]
    require(len(controls) == 30 and all(r["status"] == "PASS" and r["requests"] == 1 for r in controls)
            and len(challenged) == 50 and all(r["status"] == "PARTIAL" and r["retries"] == 0
            and r["requests"] == 1 and r["application"] == "4.01 receipt" for r in challenged),
            "changed reviewed Echo result")
    return ("In the original five-client cohort all 30 delivery controls passed. Each of the five clients delivered all ten 4.01 challenges "
            "to the application. None sent an automatic retry before exit or during the 80 ms drain. Each client had a 3 s budget with a 6 s process guard. "
            "All 50 challenge trials remain partial. The second challenge was reached in 0 of 10 "
            "scheduled sequences. No retry value or token behavior was exercised.")


def markdown(data):
    return ["", "## Echo on POST responses", "", summary(data), "",
            live.POLICY["limits"], "", live.POLICY["adapter"], "",
            FINDING, "", SCOPE, "", PILOT_NOTE, "", REPEAT, "",
            "[All 176 attempts](echo.csv) · [Client comparison](index.html#echo)", ""]


def render(data, table, verdict):
    p = live.POLICY
    def cell(r):
        actor = r["actor"]
        text = [target(r), detail(data,r), p["eligibility"], p["oracle"], p["limits"], p["adapter"],
                " · ".join(refs(r)), p["seed"], identity(data,actor), "Suite "+live.location.SUITE]
        if actor == "coaptic":
            text.append("Coaptic "+src.CANDIDATE)
        text.append(evidence(data,r))
        return verdict(r["status"],"\n".join(text),
                       context=f'{actor} · {NAMES[r["case"]]} · round {r["round"]}')
    groups = {(r["case"],r["round"],r["actor"]):r for r in data["rows"]}
    rows = [[escape(NAMES[name]),rnd,*[cell(groups[name,rnd,actor]) for actor in live.ACTORS]]
            for name in NAMES for rnd in (1,2)]
    return "".join(['<section id="echo"><h2>Echo on POST responses</h2><p>',escape(summary(data)),
                    '</p><p>',escape(p["topology"]),' <a href="echo.csv">176 client attempts</a></p>',
                    '<p>The first six rows check delivery only. The last case ',
                    'offers a fresh 40-byte challenge only after a correct eight-byte retry.</p>',
                    '<p>',escape(p["limits"]),' ',escape(p["adapter"]),'</p>',
                    table(["Response","Round",*live.ACTORS],rows,
                          "POST client delivery controls and automatic retry probes in two rotations"),
                    mode_table(data,table,verdict),'</section>'])


MODE = diag.CURRENT
PILOT = diag.PILOT
MODE_PROFILES = {"default":"libcoap · default context","managed":"libcoap · managed blocks"}
MODE_REFS = ["7252#section-5.4.5","7252-2145-1","7252-2150-1","9175#section-2.2.1"]
PILOT_NOTE = ("The first reference rejected a valid Request-Tag. It sent no response in 16 managed "
              "trials. Those trials are blocked by the fixture. Four apparent failures and 12 dependent "
              "blocks retain their original labels in the evidence. Both modes were rerun.")
FINDING = ("With the corrected reference both modes passed six delivery controls each. The default "
           "context returned all ten initial challenges to the application. Neither second challenge was issued in that arm. Managed mode completed all eight "
           "single challenges. In both two-challenge trials it sent the first value and the replacement "
           "as two Echo options on one request and repeated the same packet once. Echo is non-repeatable.")
SCOPE = ("Same libcoap 4.3.5 executable and archive in both modes. Managed mode enables "
         "COAP_BLOCK_USE_LIBCOAP. It also sends Request-Tag. This checks that configuration only. "
         "The fixture withheld the final response to a duplicate Echo. There is no separate timeout fault.")


REPEAT = ("A second build from clean suite and libcoap checkouts reproduced the same two failures "
          "in slots 14 and 31. All 32 outcomes matched the corrected comparison. The builds share "
          "client source, library revision and oracle. They provide repeat evidence for one defect. "
          "The tag pattern corroborates the stock mode labels only.")


def cohorts(data):
    d = data["modes"]
    previous = d["pilot"]["plan"]["build"]
    for i,r in enumerate(d["rows"]):
        first = i < 32
        name = "pilot" if first else "current"
        yield (PILOT if first else MODE, r, d[name], "mode-1/trials" if first else "mode-2",
               f"#/echo/modes/{name}", f"#/echo/modes/rows/{i}", diag.tagged.PRIOR,
               previous["exe"],previous["inputs"]["library"])
    fresh = data["stock"]["raw"]
    build = fresh["plan"]["build"]
    for i,r in enumerate(data["stock"]["rows"]):
        yield (stock.LABEL,r,fresh,"stock-1/new/trials","#/echo/stock/raw",f"#/echo/stock/rows/{i}",
               stock.SUITE,build["image"],build["library"])


def mode_events(data):
    for group,r,source,directory,root,pointer,suite,exe,archive in cohorts(data):
        first = group == PILOT
        j = r["slot"]
        original = source["rows"][j]
        arm = r["mode"]
        ctx = MODE_PROFILES[arm]
        policy = source["plan"]["policy"]
        where = f"{root}/rows/{j}"
        image = f"libcoap 4.3.5 · {src.LIBCOAP} · image {exe} · archive {archive} · MSVC 19.44.35228.0"
        raw = {"raw":source}
        actual = [detail(raw,r), "Original fixture verdict · "+r["original"]]
        for k,p in enumerate(r["packets"]):
            repeat = " · repeat of event "+str(p["repeat"]) if p["repeat"] is not None else ""
            actual.append(f'Event {k} · MID {p["mid"]} · token {p["token"]} · options {p["options"]} · '
                          f'Echo challenge indices {p["challenges"]} · Request-Tag {p["tags"]}'+repeat)
        yield dict(campaign=group, case="ECHO-"+r["case"].upper(),mode=arm,round=r["round"],
                   sample=f'Round {r["round"]} · {arm}',profile=ctx,verdict=r["status"],
                   expected=target(r),actual="\n".join(actual),references=" · ".join([*policy["references"],*MODE_REFS]),
                   applicability=policy["topology"]+" "+policy["parameter"]+" "+policy["eligibility"],
                   oracle=policy["oracle"]+" "+policy["seed"],
                   limits=policy["limits"]+" "+policy["adapter"]+" "+(PILOT_NOTE if first else SCOPE),
                   suite=suite,collector=source["plan"].get("observer",suite),identity=image,
                   evidence=(f'{where} · {directory}/{j:03}.json · SHA-256 {reader.digest(original)} · '
                             f'plan {LINKS[group+" plan"]} · record {LINKS[group+" record"]}'),
                   pointer=pointer)


def trials(data,entry):
    yield from common_trials(data,entry)
    for row in mode_events(data):
        yield entry(row["campaign"],row["case"],"client","libcoap","",row["profile"],row["verdict"],
                    row["actual"],row["pointer"],suite=row["suite"],collector=row["collector"],
                    base_suite="" if row["campaign"] == stock.LABEL else live.location.SUITE,refs=row["references"],obligation=row["applicability"],
                    expected=row["expected"],oracle=row["oracle"],limits=row["limits"],
                    evidence=row["evidence"],images={"libcoap":row["identity"]},sample=row["sample"])


def csv_rows(data):
    for row in common_export(data):
        yield dict(campaign=LABEL,mode="original",original=row["status"],tags="[]",**row)
    for item,(_,r,source,*_) in zip(mode_events(data),cohorts(data),strict=True):
        raw = source["rows"][r["slot"]]
        values = {k:v for k,v in r.items() if k not in ("packets","tags")}
        yield dict(campaign=item["campaign"],tags=json.dumps(r["tags"]),**values,
                   profile=item["profile"],expected=item["expected"],observation=item["actual"],
                   identity=item["identity"],observer=item["collector"],suite=item["suite"],core="",
                   references=item["references"],oracle=item["oracle"],limits=item["limits"],
                   process_ns=raw["ended_ns"],drain_end_ns=raw["elapsed_ns"],
                   evidence=item["evidence"],pointer=item["pointer"])


def export(data):
    rows = [*data["rows"],*data["modes"]["rows"],*data["stock"]["rows"]]
    for row,record in zip(rows,csv_rows(data),strict=True):
        del record["requests"]
        yield dict(**record,**counts(row))


def mode_table(data,table,verdict):
    def cell(item):
        context = " · ".join(item[k] for k in ("campaign","case","sample"))
        text = "\n".join(item[k] for k in ("expected","actual","references","applicability","oracle",
                                           "limits","identity","suite","collector","evidence","pointer"))
        return verdict(item["verdict"],text,context=context)
    by = {(r["campaign"],r["case"],r["round"],r["mode"]):r for r in mode_events(data)}
    rows = [[escape(NAMES[name]),n,*(cell(by[arm,"ECHO-"+name.upper(),n,mode])
             for arm in (MODE,stock.LABEL,PILOT) for mode in ("default","managed"))]
            for name in NAMES for n in (1,2)]
    return ("<h3>libcoap configuration check</h3>"
            "<p>Row labels describe planned responses. Open a verdict for the actual number sent. "
            "Packet indices start at zero and challenge numbers start at one. A repeat is an identical "
            "request datagram from the same socket.</p><p>"+escape(FINDING)+"</p><p>"+escape(SCOPE)
            +"</p><p>"+escape(PILOT_NOTE)+"</p>"+
            "<p>"+escape(REPEAT)+"</p>"+
            table(["Response","Round","Corrected default","Corrected managed",
                   "Rebuild default","Rebuild managed","Pilot default","Pilot managed"],rows,
                  "Corrected run, clean stock rebuild and original pilot"))
