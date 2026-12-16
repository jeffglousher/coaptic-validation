"""Show permission, observed delivery and application history separately."""
from collections import Counter,defaultdict
from html import escape
import json

import fresh_sources
import response_evidence as ev
from response_evidence import rules
from replay import require

HOST = "No-Response host tests"
OLD = "No-Response history"
MARKERS = ["7967-160-1","7967-300-1","7967-307-1","7967-405-1","7252-2039-1","7252-2124-1","7252-1249-2"]
SERVERS = rules.directory.SERVERS
SOURCES = {"libcoap":fresh_sources.LIBCOAP,"go-coap":"bbe2e6aa37a559784213f23fa212ef3ded17f7e5",
           "aiocoap":fresh_sources.AIOCOAP,"coaptic":fresh_sources.CANDIDATE,
           "coap-rs":"62a1cfa0a389055ce9440b2ab40c77463c22f49c4b5354f319aa36e9e4777e11"}
RULE = ("A masked class may still get a reply. PASS records the delivery of the expected reply. "
        "It does not prove No-Response support. An Empty ACK acknowledges a CON. "
        "An Empty ACK alone or no observed packet leaves delivery PARTIAL. "
        "Neither outcome proves suppression. More replies do not mean better compliance.")
SETUP = ("Unprotected IPv4 UDP loopback. The same independent client exercises all five servers. "
         "There are two observations per cell, one per order on a fresh process. "
         "GET /test expects 2.05 with the 13 bytes of qualification. GET /missing expects 4.04. "
         "Mask 0 includes the option with an empty value. The two controls omit it. "
         "Each observation is a single send with a fresh socket, token and message ID.")
OPEN = ("The shared server fixtures lack a controlled 5.xx outcome. Native client waits, delayed matching, "
        "mask handling on state changes, proxy and cache behavior, multicast and protected exchanges "
        "need separate evidence. These GET trials give no credit for those requirements or for Plugtests.")
LIMIT = ("A host test checks an implementation's own assertions. Profiles overlap and do not establish "
         "independent endpoint behavior. The label digest identifies a Cargo log entry. No test binary digest was recorded here.")
ARCHIVE = ("The older process fixtures required silence for a masked class. The POST used a counter readback. "
           "The two error cases recorded unmasked codes separately. The captures retain summary evidence only. "
           "Their original pass decisions remain visible. The independent packet assessment stays partial.")


def pointer(row):
    return f'#/response/acquisition/rows/{row["run"]}'


def records(data):
    trial = data["acquisition"]
    for index,row in enumerate(trial["rows"]):
        for pos,r in enumerate(row["results"]):
            yield dict(r,actor=row["spec"]["actor"],turn=row["spec"]["turn"],pos=pos,run=index,
                       trace=row["trace"],event=row["events"][pos][0],drain=row["late"][pos],
                       checked=row["drains"][pos])


def test_name(r):
    return f'{r["kind"]} /{r["path"]} · '+(str(r["mask"]) if r["mask"] is not None else r["purpose"])


def expected(r):
    choice = "reply optional" if r["expected_class_masked"] else "reply requested"
    return f'{r["expected"]} · {choice}. '+("Exact qualification bytes. " if r["path"]=="test" else "")+RULE


def seen(r):
    actual = [f'{x["kind"]} {x["code"]} · class '+("masked" if x["class_masked"] else "unmasked")
              for x in r["actual"]]
    return f'{r["observed"]} · {r["reason"]}. '+" · ".join(actual)+f' Late packets {r["late"]}.'


def identity(r,proof):
    actor = r["actor"]
    desc = proof["versions"][actor]+" · image "+proof["images"][actor]
    desc += (" · crate SHA-256 " if actor=="coap-rs" else " · source ")+SOURCES[actor]
    if actor=="aiocoap":
        desc += " · package "+proof["package"]
    if actor=="go-coap":
        desc += " · h1:GczDqDxS2ZKBfaXD4LkCOuJ8WH+1HLJd3igqgtPNeQI="
    return desc


def details(r,plan):
    event = r["event"]
    lines = [f'Order {r["turn"]} · request {r["pos"]+1} · {test_name(r)}',expected(r),seen(r),
             f'TX {event["tx"]} · seed {plan["nonce"]}']
    for p in event["rx"]+r["drain"]:
        lines.append(f'RX +{p["at"]-event["sent"]} ns · {p["data"]}'+(" · ACK "+p["ack"] if p["ack"] else ""))
    lines.extend([f'Wait observed {event["end"]-event["sent"]} ns · drain +{r["checked"]-event["sent"]} ns',
                  "Control positions in order "+" and ".join(str(v+1) for v in r["controls"]),
                  f'{pointer(r)}/events/{r["pos"]}/0 · {pointer(r)}/results/{r["pos"]}',
                  "Server run trace SHA-256 "+r["trace"]])
    return "\n".join(lines)


def host_trials(records,host,entry,campaign,branch,related):
    for i,r in enumerate(records):
        yield entry(campaign,r["name"],"local test","coaptic","",r["profile"],"PASS",
              r["owner"]+" · "+r["status"],f"#/{branch}/local/{i}",suite=host["plan"]["suite"],
              core=host["plan"]["core"],expected="Named test executes and passes in its own executable.",
              oracle="current_features.verify · listed and executed by owner",
              evidence=f'Features {ev.FEATURES} · list {r["listing"]} · run {r["run"]} · label {r["executable_label"]}',
              limits=LIMIT,obligation="Local feature test only",related=related)


def trials(data,host,entry):
    plan = data["acquisition"]["plan"]
    proof = plan["servers"]
    for r in records(data):
        yield entry(ev.LABEL,test_name(r),"server",r["actor"],"","UDP loopback · No-Response",r["verdict"],
              seen(r),f'{pointer(r)}/results/{r["pos"]}',suite=proof["suite"],collector=ev.SUITE,
              core=proof["core"],refs=MARKERS+rules.POLICY["rfc"],obligation=rules.POLICY["scope"],
              expected=expected(r),oracle=rules.POLICY["oracle"],evidence=details(r,plan)+"\nRecord "+ev.RECORD,
              limits=rules.POLICY["observation"],images={r["actor"]:identity(r,proof)},
              sample=f'order {r["turn"]} · slot {r["pos"]+1}',related=[OLD,HOST])
    yield from host_trials(data["local"],host,entry,HOST,"response",[ev.LABEL])
    for i,r in enumerate(data["past"]):
        yield entry(OLD,r["case"],"server","coaptic","","Earlier process fixture","PARTIAL",
              "Original result "+r["status"]+" · "+json.dumps(r["check"],sort_keys=True),f"#/response/past/{i}",
              suite=r["suite"],core=r["core"],refs=["7967/1","7967/2.1"],expected="No reply to a masked NON.",
              oracle="tools/interop/run.py · archived process case",obligation="Historical application policy",
              evidence=f'Archive {ev.ARCHIVE} · {r["pointer"]} · capture {r["capture"]} · coverage index {r["coverage_index"]}',
              limits=ARCHIVE,images={"coaptic":r["image"]},sample=r["campaign"],related=[ev.LABEL])


def export(data):
    plan = data["acquisition"]["plan"]
    for r in records(data):
        yield dict(server=r["actor"],image=identity(r,plan["servers"]),server_suite=plan["servers"]["suite"],
                   collector=ev.SUITE,seed=plan["nonce"],order=r["turn"],position=r["pos"]+1,kind=r["kind"],
                   path=r["path"],purpose=r["purpose"],mask=r["mask"],expected=r["expected"],
                   expected_class_masked=r["expected_class_masked"],observed=r["observed"],
                   actual=json.dumps(r["actual"],sort_keys=True),empty_ack=r["empty"],late=r["late"],
                   delivery=r["verdict"],reason=r["reason"],wire=details(r,plan),record=ev.RECORD,
                   pointer=f'{pointer(r)}/results/{r["pos"]}')


def overview(data):
    rows = list(records(data))
    optional = [r for r in rows if r["expected_class_masked"]]
    counts = Counter(r["observed"] for r in optional)
    received = sum(r["verdict"]=="PASS" for r in rows if not r["expected_class_masked"])
    return (f'{received} of {len(rows)-len(optional)} requested replies arrived as expected, including '
            f'{sum(r["mask"] is None for r in rows)} controls. Of {len(optional)} optional replies, '
            f'{sum(r["matched"]==1 for r in optional)} arrived, {counts["Empty ACK"]} requests received only '
            f'an Empty ACK and {counts["Silence"]} had no observed packet.')


def overlap(data):
    return (f'{len(data["local"])} named executions cover {len({r["name"] for r in data["local"]})} '
            f'distinct test names across {len(ev.COUNTS)} feature profiles. {len(data["past"])} process '
            'observations cover three cases on two earlier revisions. These overlap existing suites.')


def matrices(data,cell):
    grid = defaultdict(list)
    for r in records(data):
        grid[r["path"],r["kind"],r["purpose"],r["mask"],r["actor"]].append(r)
    for path,wanted in rules.PATHS.items():
        for kind in rules.TYPES:
            rows = []
            for purpose,value in [("baseline",None),*(("probe",v) for v in rules.MASKS),("recovery",None)]:
                line = []
                for actor in SERVERS:
                    pair = grid[path,kind,purpose,value,actor]
                    require([r["turn"] for r in pair]==[1,2],"missing response repeat")
                    line.append(cell(pair))
                label = purpose.capitalize() if value is None else str(value)
                rows.append([label+" · "+("optional" if pair[0]["expected_class_masked"] else "requested"),*line])
            yield f'{kind} GET /{path} · {rules.code(wanted)} · orders 1 and 2',rows


def markdown(data):
    out = ["","## No-Response delivery","",overview(data),"",RULE,"",SETUP,"",
           "[All 400 exchanges](responses.csv) · [Detailed observations](index.html#response)",""]
    for label,rows in matrices(data,lambda pair:" / ".join(r["observed"] for r in pair)):
        out += [label,"","| Mask | "+" | ".join(SERVERS)+" |","|"+"---|"*(len(SERVERS)+1)]
        out += ["| "+" | ".join(row)+" |" for row in rows]
        out.append("")
    return out+[overlap(data),"",LIMIT,"",ARCHIVE,"",OPEN,""]


def render(data,table):
    plan = data["acquisition"]["plan"]
    out = ['<section id="response"><h2>No-Response delivery</h2><p>',overview(data),'</p><p>',RULE,
           '</p><p>',SETUP,'</p><p>',rules.POLICY["observation"],'</p><p><a href="responses.csv">All 400 exchanges</a> · '
           '<a href="#marker-7967-160-1">Suppression permission</a> · '
           '<a href="#marker-7967-300-1">Unmasked replies</a> · '
           '<a href="#marker-7967-307-1">Default suppression</a></p>',
           '<p>Open either order to inspect its receipt. Positions start at 1. JSON array indexes start at 0. '
           'The decision uses response_rules.grade. Traffic is unprotected. '
           'Clock offsets measure observation at the reference client.</p>']
    def one(r):
        context = f'{r["actor"]} · {test_name(r)} · order {r["turn"]}'
        body = "\n".join([details(r,plan),identity(r,plan["servers"]),"Server suite "+plan["servers"]["suite"],
                          "Collector "+ev.SUITE,"Receipt "+ev.RECORD," · ".join(MARKERS)])
        return (f'<details><summary><span class="sr">{escape(context)} · </span>'
                f'{r["turn"]} · {escape(r["observed"])}<small>Delivery {r["verdict"]}</small></summary>'
                +escape(body)+"</details>")
    for label,rows in matrices(data,lambda pair:"".join(one(r) for r in pair)):
        out.append(table(["Mask",*SERVERS],rows,label))
    out.extend(['<h3>Related tests</h3><p>',overlap(data),'</p><p>',LIMIT,'</p><p>',ARCHIVE,
                '</p><p>Filter the <a href="#trials">individual trials</a> by No-Response host tests or '
                'No-Response history to inspect original sources and outcomes.</p><p>',OPEN,'</p></section>'])
    return "".join(out)
