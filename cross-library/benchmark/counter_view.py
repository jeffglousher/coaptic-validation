"""Report server message identity separately from admission, service and slot reuse."""
from collections import Counter
from html import escape

import roles_observe_mid as mid
import roles_observe_capacity as capacity
import observe_evidence as watch
from roles_observe_server import BUILD,fingerprint,require
from roles_token_view import NAMES,STACKS

IDS="Observe message IDs"
SLOTS="Observe capacity"
LINKS={IDS:"ff12f93de84b1daf90215289759d6a10f42ac55f30edd0cf2190bc38181c5938",SLOTS:"4b60630208b1374e9cfb8a0b32e992e2bf38a32842902ca74c4c9c5ff1d5ca69"}
CLEAN="d2f86be689ea06586cceec3f56e78ce1cf9f0b765233314277e7f1e758457ffc"
FOLDERS={IDS:"mids-1",SLOTS:"capacity-1"}
MODULES={IDS:mid,SLOTS:capacity}
REVISIONS={IDS:"47a14fb28f6705b6336a472a8eedfaeb1b9bd6b0",SLOTS:"303323fc0ab1fba2134b8cf41e0a3fee6f45feb7"}
REFS={IDS:["7252-1302-1","7252-1305-1","7252-1324-1","7641-802-1"],
      SLOTS:["7641-743-1","7641-755-1","7641-757-1","7641-762-1","7641-764-1","7641-770-1","7641-795-1","7641-802-1","7252-1302-1"]}


def receipts(root):
    return {key:root/folder/"record.json" for key,folder in FOLDERS.items()}


def redact(group,doc):
    for r in doc["rows"]:
        del r["stream"]
        if group==IDS:
            watch.redact({group:{"rows":[r]}})
            continue
        aliases={name:i for i,name in enumerate(capacity.CHANNELS,1)}
        r["port"]=len(aliases)+1
        r["clients"]=aliases
        r["window"]["ports"]={k:[v,r["port"]] for k,v in aliases.items()}
        for s in r["steps"]:
            for e in s["events"]:
                e["origin"]=[mid.b.LOOPBACK,r["port"]]
                e["local"]=aliases[e["who"]]
    return doc


def assemble(stage,roles,folder):
    data={}
    for group,module in MODULES.items():
        plan=module.inputs(stage,roles,REVISIONS[group])[0]
        raw=module.verify(folder/FOLDERS[group],plan,LINKS[group])
        data[group]=redact(group,raw)
    return data


def check(data,previous):
    require(fingerprint(data)==CLEAN and data.keys()==MODULES.keys(),"changed Observe controls")
    seen={r["nonce"] for doc in previous.values() for r in doc["rows"]}
    previous_plan=previous[watch.SECOND]["plan"]
    for k,doc in data.items():
        plan=doc["plan"]
        require(plan["observer"]==REVISIONS[k] and all(plan["server_plan"][key]==previous_plan[key] for key in
                ("proof","hashes","builder","build","script")),"different Observe server images")
        MODULES[k].check(doc)
        for r in doc["rows"]:
            require(r["nonce"] not in seen,"repeated challenge")
            seen.add(r["nonce"])


def load(stage,roles,folder,previous):
    data=assemble(stage,roles,folder)
    check(data,previous)
    return data


def detail(group,r):
    v=r["result"]
    if group==IDS:
        path=", ".join(f'{m["value"]} via {m["kind"]} MID {m["mid"]}' for m in v["messages"])
        return (f'{v["reason"]}. Registration ACK · {v["ack"]}. {path or "No validated data"}. '
                f'Writer receipts · {v["writer_receipts"]}. GET of 2 verified · {v["readback"]}. '
                f'Late events · {v["late"]}. Size2 on observed values · {v["size2"]}. '
                f'Readback Size2 · {v["readback_size2"]}.')
    parts=[]
    for wave in v["waves"]:
        parts.append(f'Admitted {wave["admitted"]}, declined {wave["declined"]}, notified {wave["notified"]}, '
                     f'cancelled {wave["cancelled"]}, no-op {wave.get("no_op",[])}, late {wave["late"]}, '
                     f'quiet {wave.get("quiet_ns","unknown")} ns, GET {wave.get("readback","missing")}.')
    return (f'Declared slots · {v["declared"] or "unknown"}. Minimum notified across waves · {v["demonstrated"]}. '
            f'Capacity verdict · {v["capacity_status"]}. Missing ACK MIDs · {v["missing_ack_mids"]}. Other errors · {v["errors"]}. '+" ".join(parts)+
            f' Size2 without Block2 at step and event · {v["size2_without_block2"]}.')


def records(data):
    for group,module in MODULES.items():
        doc=data[group]
        plan=doc["plan"]
        base=plan["server_plan"]
        proof=base["proof"]
        policy=plan["policy"]
        for i,r in enumerate(doc["rows"]):
            actor=r["actor"]
            config=policy["procedure"]+" Trial nonce "+r["nonce"]
            source=(f'Acquisition SHA-256 {LINKS[group]} · role build {BUILD} · builder {base["builder"]} · '
                    f'fixture source {proof["suite"]} · collector {plan["observer"]}')
            if actor=="coaptic":
                source+=" · core "+proof["core"]
            if actor=="aiocoap":
                source+=" · Python adapter "+base["script"]+" · package "+proof["package"]
            expected=policy["expected"]
            if group==IDS:
                label=f'Registration MID {r["mid"]}'
                config+=f' · order {r["rotation"]}'
                oracle="roles_observe_mid.replay, per-sender message IDs and writer GET"
                refs=policy["rfc"]
            else:
                expected+=" Each CON registration requires a matching ACK within two seconds, even with a separate response."
                label="Two waves of three observers"
                oracle=policy["oracle"]
                refs=policy["original"]["rfc"]
            value=r["result"]
            observed=detail(group,r)+f' Closing datagrams · {len(r["window"]["extra"])}.'
            if r["diagnostics"]!=watch.io.EMPTY:
                observed+=" Server diagnostics present."
            item=dict(group=group,case=policy["case"],role="server",actor=actor,other="",profile=label,
                      grade=value["status"],sample=f'{i:02}',actual=observed,pointer=f"#/counter/{group}/rows/{i}",
                      images={actor:proof["versions"][actor]+" · "+r["image"]},suite=proof["suite"],
                      collector=plan["observer"],core=proof["core"],refs=refs+REFS[group],oracle=oracle,
                      expected=expected,obligation="Native /counter application. Separate scenario.",
                      evidence=source+" · "+config,limits=policy["topology"]+" "+policy["limits"],
                      related=["P-OBSERVE","I-OBSERVE","OBS_01","OBS_02"])
            yield item,r


def trials(data,entry):
    for a,_ in records(data):
        yield entry(**a)


def export(data):
    for a,r in records(data):
        v=r["result"]
        yield dict(campaign=a["group"],slot=a["sample"],server=a["actor"],profile=a["profile"],
                   status=a["grade"],rotation=r.get("rotation",""),registration_mid=r.get("mid",""),
                   registration_ack=v.get("ack",""),messages=v.get("messages",""),reused=v.get("repeats",""),
                   writer_receipts=v.get("writer_receipts",""),readback=v.get("readback",""),
                   declared=v.get("declared",""),minimum_notified=v.get("demonstrated",""),
                   capacity_status=v.get("capacity_status",""),waves=v.get("waves",""),
                   missing_ack_mids=v.get("missing_ack_mids",""),closing=v["closing"],
                   diagnostic=r["diagnostics"]!=watch.io.EMPTY,actual=a["actual"],expected=a["expected"],
                   references=" · ".join(a["refs"]),oracle=a["oracle"],evidence=a["evidence"],
                   server_image=r["image"],limits=a["limits"],pointer=a["pointer"])


def findings(data):
    rows=data[IDS]["rows"]
    repeated=[r for r in rows if r["result"]["repeats"]]
    missing=[r for r in rows if r["result"]["ack"]=="missing"]
    others=Counter(r["result"]["status"] for r in rows if r["actor"]!="coap-rs")
    require(len(repeated)==4 and len(missing)==6 and all(r in missing for r in repeated) and
            all(r["actor"]=="coap-rs" for r in missing) and others=={"PASS":24} and
            all(r["result"]["readback"] for r in rows),"unreviewed message ID finding")
    ceilings={r["actor"]:(r["result"]["status"],r["result"]["declared"],r["result"]["demonstrated"],
                          len(r["result"]["missing_ack_mids"])) for r in data[SLOTS]["rows"]}
    require(ceilings=={"coaptic":("PASS",2,2,0),"go-coap":("PASS",2,2,0),"coap-rs":("FAIL",None,3,6),
                       "libcoap":("PARTIAL",None,3,0),"aiocoap":("PARTIAL",None,3,0)},"unreviewed capacity result")
    return ["All 30 final GETs returned 2. In both orders coap-rs sent a separate NON with the registration "
            "ID and no observed Empty ACK. The next two CON updates used IDs 1 and 2. With registration ID 1, "
            "the first update repeated an ID. With 2, the second did. With 64, only the ACK check failed.",
            "The other four servers passed all six settings each. An ACK echoes the request ID. It does not "
            "consume a new ID in the server sender space. Compare distinct server CON and NON messages sent "
            "between the same UDP endpoints, assuming the RFC 7252 default exchange lifetime.",
            "The wire client acknowledged each CON even after detecting a repeated ID. This lets the remaining "
            "counter steps run. The test says nothing about another client's duplicate handling."]


def matrices(data,cell):
    index={(a["group"],r["actor"],r.get("rotation"),r.get("mid")):(a,r) for a,r in records(data)}
    require(len(index)==35,"aliased server controls")
    def entry(actor,rotation=None,n=None):
        group=IDS if rotation else SLOTS
        a,r=index[group,actor,rotation,n]
        v=r["result"]
        if group==IDS:
            note=("ACK missing" if v["ack"]=="missing" else "ACK received")
            note+=" · "+("MID repeated" if v["repeats"] else "No repeat")
        else:
            note="Notified per wave · "+" / ".join(str(len(w["notified"])) for w in v["waves"])
            note+=" · Declared limit "+str(v["declared"] or "unknown")
            if v["missing_ack_mids"]:
                note+=" · Missing ACKs "+str(len(v["missing_ack_mids"]))
        return cell(a,note)
    messages=[[f'{label} · {n}',*[entry(a,i,n) for a in STACKS]]
              for i,label in [(1,"Forward"),(2,"Reverse")] for n in mid.MIDS]
    slots=[["Two waves",*[entry(a) for a in STACKS]]]
    return messages,slots


def render(data,table,verdict):
    def cell(a,note):
        who=a["actor"]
        context=f'{NAMES[who]} server · {a["group"]} · {a["profile"]} · slot {a["sample"]}'
        info="\n".join([a["actual"],"Expected · "+a["expected"],a["limits"],a["oracle"],
                        "References · "+" · ".join(a["refs"]),a["evidence"],a["images"][who],a["pointer"]])
        return verdict(a["grade"],info,context=context)+"<small>"+escape(note)+"</small>"
    messages,slots=matrices(data,cell)
    names=[NAMES[k] for k in STACKS]
    return ('<section id="counter"><h2>Observe server diagnostics</h2>'
            '<p><a href="counter.csv">All 35 server trials</a> · '
            '<a href="#observe">Earlier native directions</a></p>'
            '<h3>Message IDs on one observation</h3><p>Each cell is one fresh server process. '
            'The second order reverses the first 15 trials. Expand a verdict for the server message sequence.</p>'+
            table(["Order · registration ID",*names],messages,"Registration and two counter changes")+
            "".join("<p>"+escape(s)+"</p>" for s in findings(data))+
            '<h3>Admission, cancellation and reuse</h3><p>'+escape(SCOPE)+'</p>'+
            table(["Clients",*names],slots,"Three new observer sockets per wave and a separate writer")+
            '<p>'+escape(CAPACITY_RESULT)+'</p></section>')


def markdown(data):
    rows,slots=matrices(data,lambda a,note:a["grade"]+" · "+note)
    header=["| Setting | "+" | ".join(NAMES[k] for k in STACKS)+" |","|---|"+"---|"*5]
    def grid(items):
        return ["",*header,*["| "+" | ".join(line)+" |" for line in items],""]
    return ["","## Observe server diagnostics","",*findings(data),*grid(rows),
            "### Admission, cancellation and reuse","",SCOPE,*grid(slots),CAPACITY_RESULT,"",
            "[Per-trial server data](counter.csv) · [Verdict details](index.html#counter)"]


SCOPE=("Two successive waves of three registrations. Each admitted client should receive one change. "
       "After explicit cancellation check another change for late delivery and read the resulting value. "
       "Coaptic has two configured slots. The Go application implements its own two-slot table. The other "
       "three servers have no declared ceiling here. Serving three cannot establish their maximum.")
CAPACITY_RESULT="Coaptic and the Go application both admitted two, declined a third and reused both slots. libcoap, aiocoap and coap-rs notified all three clients in each wave. Their maximum remains untested. The coap-rs service failed on six missing registration ACKs despite those deliveries."
