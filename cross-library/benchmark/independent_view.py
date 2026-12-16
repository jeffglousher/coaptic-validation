"""Keep every historical independent profile attempt, including the superseded failures."""
from collections import Counter
from html import escape

from replay import require
import profile_history as history

LABEL = "Independent fixture history"
LIMIT = ("These are original fixture outcomes. Failures include harness errors. Selecting a later passing "
         "receipt does not resolve the cause of an earlier failure. Selection followed execution. "
         "Do not estimate reliability from the selected set.")
OPTIONS = ("The option fixtures combine libedhoc cryptography and a custom aiocoap envelope. Initiator and "
           "responder refer to the handshake. These are fixture roles. No stock aiocoap endpoint grade follows.")
EXPECTED = {"selected-observe":"Three 96-byte selections in three blocks each, followed by a fresh request and separate control.",
            "confirmable-q-observe":"Three 704-byte representations in 22 blocks each, fresh request and separate control.",
            "protected-extended-token":"Verify the 32-byte operation, 64-byte capacity boundary, integrity control and recovery.",
            "bootstrap-options":"One handled PUT and an independently observed 2.04 after the option fixture."}


def collect():
    spec=history.read(history.ROOT/history.SPEC,history.PIN)
    docs={k:history.read(history.ROOT/r["path"],r["sha256"],k.startswith("windows-"))
          for k,r in spec["receipts"].items()}
    index=history.index(spec,docs)
    rows=[]
    for trial in index["rows"]:
        k=trial["receipt"]
        doc=docs[k]
        if k==history.OPTIONS:
            images={p:v["sha256"] for p,v in doc["fixtures"].items()}
            role=doc["cases"][trial["case_index"]]["coaptic_role"]
            require(role in ("initiator","responder"),"unknown option role")
        else:
            images={p:doc["executables"][p]["sha256"] for p in ("libcoap","coaptic")}
            role="pair"
        path=spec["receipts"][k]["path"]
        rows.append(dict(trial,images=images,role=role,evidence=f'{path}#/cases/{trial["case_index"]}'))
    return dict(rows=rows,inventory=history.SPEC,digest=history.PIN,cancelled=index["cancelled"],
                limits=index["limits"],selectors=index["selectors"])


def trials(data,entry):
    for i,r in enumerate(data["rows"]):
        option=r["group"]==history.OPTIONS
        client,server=("coaptic","libedhoc") if option else r["id"].partition(":")[2].split("->")
        selected="Selected after testing" if r["selected"] else "Earlier or diagnostic"
        if option:
            desc=f'Coaptic {r["role"]} · libedhoc {history.HOC} · custom envelope'
        else:
            desc=r["peer"]+" · upstream "+history.C
        yield entry(LABEL,r["id"],"fixture" if option else "pair",client,server,r["security"]+" · "+r["peer"],
             r["status"],r["actual"],f"#/profiles/rows/{i}",core=r["core"],suite=r["suite"],
             refs="Catalog RFC "+r["rfc"],expected=EXPECTED[r["group"]],oracle="profile_history.outcome",
             obligation=desc,evidence=f'{r["evidence"]} · {r["sha256"]} · catalog {data["digest"]}',
             images=r["images"],limits=LIMIT+" "+(OPTIONS if option else data["limits"]),
             sample=selected+" · "+r["receipt"])


def summary(data):
    outcomes=Counter((r["status"],r["selected"]) for r in data["rows"])
    require(outcomes=={("PASS",True):18,("FAIL",False):15} and data["selectors"]==18,
            "different historical profile counts")
    return ("The historical catalog selects 18 passes from 33 attempts in seven receipts. "
            "The 15 other attempts failed. One cancelled run is listed separately without a result.")


def render(data,table):
    rows=[]
    for r in data["rows"]:
        rows.append([escape(r["id"]),escape(r["receipt"]),r["status"],
                     "Selected" if r["selected"] else "Retained",escape(r["actual"])])
    return ('<section id="profiles"><h2>Earlier independent fixtures</h2><p>'+summary(data)+'</p><p>'+LIMIT+
            '</p><p>'+OPTIONS+' '+escape(data["limits"])+'</p><p>Cancelled run '+str(data["cancelled"])+
            '. Filter by Independent fixture history in <a href="#trials">Find a trial</a> for evidence and sources.</p>'+
            table(["Catalog ID","Receipt","Original","Disposition","Original observation"],rows,
                  "All attempts across seven receipts · no transfer to the current builds")+'</section>')


def markdown(data):
    return ["","## Earlier independent fixtures","",summary(data),"",LIMIT,"",data["limits"],"",
            "[Failures and later trials](index.html#profiles)",""]
