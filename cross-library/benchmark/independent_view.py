"""Keep every historical independent profile attempt, including the superseded failures."""
from collections import Counter
from hashlib import sha256
from html import escape
import json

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


def used_images(doc,row):
    fixture = doc["fixtures"]
    role = row["coaptic_role"]
    expect = "recovery" if row["group"]=="critical-initial" else "coaptic"
    require(role in ("initiator","responder") and len(row["processes"])==2 and
            len({v["path"] for v in fixture.values()})==len(fixture),"ambiguous option fixture")
    images={}
    for process in row["processes"]:
        party = process["implementation"]
        match = expect if party=="coaptic" else "libedhoc"
        other = "initiator" if role=="responder" else "responder"
        require(party in ("coaptic","libedhoc") and party not in images and
                process["role"]==(role if party=="coaptic" else other)
                and type(process["exit_code"]) is int and process["exit_code"]==0
                and process["command"][0]==fixture[match]["path"],"different option peer or executable")
        images[party]=fixture[match]["sha256"]
    return images,expect


def recorded_images(doc,row):
    # Some receipts only include the campaign binaries. Check every
    # invocation present and keep absence of command evidence visible.
    parties=("coaptic","libcoap")
    lookup={doc["executables"][p]["path"]:p for p in parties}
    require(len(lookup)==2,"aliased companion images")
    observed=[]
    def inspect(obj):
        if isinstance(obj,list):
            for item in obj:
                inspect(item)
        elif isinstance(obj,dict):
            if "argv" in obj:
                require(obj["argv"] and obj["argv"][0] in lookup,"unidentified process command")
                observed.append(lookup[obj["argv"][0]])
            for v in obj.values():
                inspect(v)
    inspect(row)
    return {p:doc["executables"][p]["sha256"] for p in parties},sorted(set(observed))


def collect():
    spec=history.read(history.ROOT/history.SPEC,history.PIN)
    docs={k:history.read(history.ROOT/r["path"],r["sha256"],k.startswith("windows-"))
          for k,r in spec["receipts"].items()}
    index=history.index(spec,docs)
    rows=[]
    for trial in index["rows"]:
        k=trial["receipt"]
        doc=docs[k]
        item=doc["cases"][trial["case_index"]]
        if k==history.OPTIONS:
            images,fixture=used_images(doc,item)
            recorded=["coaptic","libedhoc"]
            role=item["coaptic_role"]
            require(role in ("initiator","responder"),"unknown option role")
        else:
            images,recorded=recorded_images(doc,item)
            role,fixture="pair","native"
        build=trial["suite"]
        reuse=doc.get("build_record",{}).get("reused_build")
        if reuse:
            base=spec["receipts"]["windows-q-first"]
            # The reuse receipt hashes the Windows build record, not the enclosing result file.
            first=docs["windows-q-first"]["build_record"]
            raw=(json.dumps(first,indent=2)+"\n").replace("\n","\r\n").encode()
            require(reuse["core"]==trial["core"]==base["core"] and reuse["companion"]==base["companion"]
                    and reuse["receipt_sha256"]==sha256(raw).hexdigest()
                    and doc["build_record"]==dict(first,suite_source=trial["suite"],reused_build=reuse)
                    and images=={p:docs["windows-q-first"]["executables"][p]["sha256"] for p in images},
                    "unverified profile rebuild provenance")
            build=reuse["companion"]
        path=spec["receipts"][k]["path"]
        rows.append(dict(trial,build=build,images=images,role=role,fixture=fixture,recorded=recorded,evidence=f'{path}#/cases/{trial["case_index"]}'))
    return dict(rows=rows,inventory=history.SPEC,digest=history.PIN,cancelled=index["cancelled"],
                limits=index["limits"],selectors=index["selectors"])


def trials(data,entry):
    for i,r in enumerate(data["rows"]):
        option=r["group"]==history.OPTIONS
        client,server=("coaptic","libedhoc") if option else r["id"].partition(":")[2].split("->")
        selected="Selected after testing" if r["selected"] else "Earlier or diagnostic"
        if option:
            desc=f'Coaptic {r["role"]} · {r["fixture"]} fixture · libedhoc {history.HOC} · custom envelope'
        else:
            desc=r["peer"]+" · upstream "+history.C
        yield entry(LABEL,r["id"],"fixture" if option else "pair",client,server,r["security"]+" · "+r["peer"],
             r["status"],r["actual"],f"#/profiles/rows/{i}",core=r["core"],suite=r["build"],collector=r["suite"],
             refs="Catalog RFC "+r["rfc"],expected=EXPECTED[r["group"]],oracle="profile_history.outcome",
             obligation=desc,evidence=f'{r["evidence"]} · {r["sha256"]} · catalog {data["digest"]}',
             images={p:("matching recorded command · " if p in r["recorded"] else "campaign image only · ")+h
                     for p,h in r["images"].items()},limits=LIMIT+" "+(OPTIONS if option else data["limits"]),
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
