"""Surface earlier same-socket Observe selector lifecycles without reusing native client credit."""
from hashlib import sha256
from html import escape
from pathlib import Path
import json

import check_selected
from historical_methods import C_SOURCE,old
from replay import require

LABEL = "Observe selector history"
SYSTEM = "Unprotected IPv4 UDP loopback · fixed Python sender"
SCOPE = ("Four FETCH trials with Content-Format 42 and four GET query trials used one reference client. "
         "Each lifecycle registered two selections on one socket, changed the resource, cancelled one "
         "selection and checked the other. The final fresh registration read back the current state. "
         "The selection and notification checks apply to these server fixtures only.")
LIMIT = ("The changed Block2 request was a stress probe. It reused a live observation token with "
         "a different selection. RFC 7959 §3.4 calls for a different token on additional blocks. "
         "The invalid GET registration also changed Uri-Query on the same token. It does not meet "
         "the refresh rule in RFC 7641 §3.3.1. Neither response is a conformance grade. "
         "One trial per cell. The same libcoap executable served as a control in both runs. "
         "Receipt gaps are between notifications at the client. They do not measure a server timer. "
         "Pacing remains PARTIAL and no native client, throughput or comparative grade follows.")
C_FIXTURE = "a871a4fd927a44be0e6d6b596989a6997457da1e"


def collect():
    raw = (Path(__file__).parent/"evidence/windows-20261211/results.json").read_bytes()
    require(sha256(raw.replace(b"\r\n",b"\n")).hexdigest()==old.ARCHIVE,"changed selector archive")
    saved = json.loads(raw)
    sel = saved["selected_observe"]
    first = saved["process_campaign"]
    verified = check_selected.verify(sel,first)
    rows = []
    for phase,peer,mode,code,gap1,gap2 in verified:
        run = sel[phase]
        name = f"{peer}-{mode}"
        row = run["rows"][name]
        origin = row["trace"][0]["time_ns"]
        steps = [dict(ns=p["time_ns"]-origin,direction=p["direction"],hex=p["hex"]) for p in row["trace"]]
        rows.append(dict(peer=peer,mode=mode,phase=phase,runner=run["runner"],
                         suite=run["runner"] if peer=="coaptic" else first["build"]["c_fixture"],
                         core=run["prepared"]["core"]["commit"] if peer=="coaptic" else "",
                         stack=row["ready"]["stack"],image=run["binary_hashes"][peer],code=code,
                         change=row["changed_selection"]["behavior"],gaps_ns=[gap1,gap2],steps=steps,
                         trace=old.digest(row),pointer=f"#/selected_observe/{phase}/rows/{name}"))
    require(len(rows)==len({r["trace"] for r in rows})==8 and sel["pacing"]=="PARTIAL" and
            first["build"]["c_fixture"]==C_FIXTURE,"wrong selector records")
    return dict(rows=rows,seed=sel["seed"],expected=sel["expected"],procedure=sel["procedure"],
                sources=sel["base"]["sources"],limits=sel["limits"],pacing=sel["pacing"])


def mode_name(r):
    return "FETCH /obs-selected" if r["mode"]=="fetch" else "GET /obs-selected · pick=left, right or invalid"


def actual(r):
    change = "2.05 independent read" if r["code"]==69 else "4.00 refusal"
    return f'Changed Block2 selection · {change}. Three NON notifications. Two receipt gaps in ns · '+", ".join(
        str(x) for x in r["gaps_ns"])


def trials(data,entry):
    for i,r in enumerate(data["rows"]):
        peer = r["peer"]
        refs = ["RFC 7641 §§3–4","RFC 7959 §§2.4, 3.4","7641-597-1"]
        if r["mode"]=="fetch":
            refs += ["RFC 8132 §§2.3–2.5","8132-379-1"]
        desc = r["stack"]+" · image "+r["image"]
        if peer=="libcoap":
            desc += " · source "+C_SOURCE
        yield entry(LABEL,mode_name(r),"server",peer,"",SYSTEM,"PASS",actual(r),f"#/selectors/rows/{i}",
              suite=r["suite"],core=r["core"],collector=r["runner"],refs=refs,obligation=SCOPE,
              expected=data["procedure"]+" "+data["expected"],oracle="check_selected.lifecycle · 21 datagrams",
              evidence=f'Archive {old.ARCHIVE} · {r["pointer"]} · SHA-256 {r["trace"]} · '+data["seed"],
              limits=LIMIT+" "+data["limits"],sample=r["phase"],images={peer:desc})


def render(data,table):
    rows = []
    for i,r in enumerate(data["rows"]):
        desc = r["peer"]+" · "+r["phase"]+" · "+mode_name(r)
        rendered = "".join(f'<li>+{p["ns"]} ns · {p["direction"]} · <code>{p["hex"]}</code></li>' for p in r["steps"])
        rows.append([escape(desc),escape((r["core"] or r["image"])[:12]),escape(actual(r)),
            '<details><summary><span class="sr">'+escape(desc)+' · </span>21 datagrams</summary>'
            f'<p>Times relative to first send · #/selectors/rows/{i}</p><ol>'+rendered+'</ol></details>'])
    return ('<section id="selectors"><h2>Historical Observe selectors</h2><p>'+SCOPE+'</p><p>'+
            escape(data["procedure"])+'</p><p>All eight lifecycles passed the functional check. '+LIMIT+
            '</p>'+table(["Server · run · request","Coaptic source or libcoap image","Observed","Evidence"],
                         rows,"Single-socket selection and cancellation")+'</section>')


def markdown(data):
    return ["","## Historical Observe selectors","",SCOPE,"",data["procedure"],"",
            "All eight lifecycles passed the functional check. "+LIMIT,"","[Datagrams](index.html#selectors)",""]
