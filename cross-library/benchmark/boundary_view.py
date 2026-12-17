"""Show a captured error, a process result and an authenticated readback separately."""
from html import escape

import audit_release
import boundary_archive as ev
import roles_token_view as ext
from replay import require

GROUP="Earlier state and tokens"
ROOT="#/boundaries/rows/"
FILES=("boundary-trials.csv","boundary-steps.csv","boundary-packets.csv")
REQUEST=["8613-2251-1","8613-2252-1"]
RESPONSE=["8613-2277-1","8613-2361-1"]
LIMIT=("Historical fixture only. No current qualification, latency, persistence or restart claim. "
       "A readback cannot rule out a transient write. No randomized sampling or recorded seed.")
SCOPE=("Windows IPv4 UDP loopback. The ten state sequences include four earlier Python pairings and six "
       "directions already in the historical index. Eight unprotected GETs and ten protected counter "
       "positions each include a compact GET. Each direction uses one server for its counter sequence, "
       "so positions in that sequence are dependent.")
OVERLAP=("The index adds 22 records and links six existing trials. All 96 steps have relay traces. "
         "No complete ordered packet sequence repeats across these steps or the 30 captured steps of "
         "six earlier native state runs and four independent-profile token traces. The native controls lack "
         "relay evidence for the unprotected PUT. The independent profile lacks compact GET traces. "
         "Both changed-tag client receipts say the same thing. Their packet sequences and roles differ. "
         "A different trace alone cannot establish independent execution.")
REFUSAL=("On the ten wrong-key requests, the relay saw seven unprotected 4.00 replies and three with "
         "no reply. Three of the seven replies coincided with a client timeout. A server must stop "
         "processing on failed decryption. RFC 8613 §8.2 permits a 4.00 response. "
         "The separate unprotected PUT received 4.01 by fixture policy in every sequence. "
         "The grade covers the sequence and readbacks. Client handling of an unprotected error remains descriptive.")
PROBES=("The 64-byte probe received an authenticated 4.00 with its full token. No application POST followed. "
        "The outer OSCORE request code was POST. "
        "The capture does not establish a maximum token length or whether the limit was temporary. "
        "The two changed-tag trials both ended in a client timeout. Only the libcoap server sent an "
        "unprotected 4.00. The following compact GET returned the preceding counter in each direction.")
CONTEXT=("The OSCORE trials use public C.1 material and aiocoap for trace verification. The Python "
         "endpoint shares that implementation. Erratum 8229 limits liveness inference. Held report 8230 "
         "concerns context limits outside these captures. Token matching and authentication are separate. "
         "CORE_10, CORE_11 and CORE_12 provide related examples, without extended-token or OSCORE credit.")
TIME=("Record numbers group scenarios. They do not give global execution order. Protected response codes in "
      "the summary come from verified inner messages. The packet export gives outer codes, "
      "lengths, digests before and after forwarding and nanoseconds from the first relay event in each "
      "sequence. Each ordinary GET starts its own sequence. Counters keep one origin per direction. "
      "Empty ACKs carry no application result. File hashes normalize CRLF to LF. Row and section hashes "
      "use sorted compact JSON. See BOUNDARIES.md for the encoding.")


def markers(r):
    replies={p["message_type"] for step in r["steps"] for p in step["packets"]
             if p["direction"]=="response" and p["outer"]!="empty ACK"}
    require(bool(replies) and replies<={"ACK","CON"},"unclassified reply type")
    values=["7252-1901-1","7252-1951-1"]
    if "ACK" in replies:
        values.extend(["7252-1955-1","7252-1956-1"])
    if "CON" in replies:
        values.append("7252-1958-1")
    if r["kind"]!=ev.STATE:
        values.append("8974-204-1")
        if r["client"]=="libcoap":
            values.extend(ext.PROBE)
        if r["token"]==64:
            values.extend(ext.REFUSAL)
    if r["kind"]!=ev.ORDINARY:
        values.extend(RESPONSE)
        if r["kind"]==ev.STATE or r["steps"][0]["step"]=="Changed tag":
            values.extend(REQUEST)
    return values


def title(r):
    if r["kind"]==ev.STATE:
        return "State · "+("historical" if r["indexed"] else "earlier")
    step=r["steps"][0]["step"]
    name=f'{r["token"]} B {step}'
    return name+(" · position "+str(r["position"]) if r["position"] else "")


def identity(build,peer):
    if peer=="aiocoap":
        return ev.AIO+" · "+ev.AIO_LIMIT
    version=(build["core"]+" · build "+build["build"] if peer=="coaptic" else
             "4.3.5b · "+ev.C_SOURCE+" · C fixture "+ev.C_FIXTURE)
    return version+" · SHA-256 "+build["executables"][peer]


def summary(r):
    if r["kind"]==ev.STATE:
        s=r["steps"][2]
        return (f'Initial GET 2.05 and PUT 2.01. Wrong key · {s["wire"]} · client {s["client"]}. '
                'Unprotected PUT 4.01. Both protected readbacks returned alpha.')
    first,last=r["steps"]
    return f'{first["wire"]} · client {first["client"]}. Compact GET · {last["wire"]}.'


def revisions(event):
    if not (event["pointer"].startswith(ROOT) or "Same observation "+ROOT in event.get("evidence","")):
        return {}
    peers={"aiocoap":[ev.AIO],"libcoap":[ev.C_SOURCE,ev.C_FIXTURE],
           "coaptic":[event["coaptic_core"],event["base_suite"]]}
    return {role:peers[event[role]] for role in ("client","server")}


def expectation(r):
    if r["kind"]==ev.STATE:
        return "GET fixture, PUT alpha, retain alpha across both refused writes."
    return r["steps"][0]["expected"]+". Then verify the compact GET."


def trials(data,history,entry):
    known=[e for e in history if e["evidence"].startswith(ev.FILE+"#/rows/")]
    matches={e["evidence"]:e for e in known}
    require(len(matches)==len(known)==6,"wrong indexed state population")
    for i,r in enumerate(data["rows"]):
        src=data["inputs"][r["source"]]
        build=data["builds"][src["build"]]
        client,server=r["client"],r["server"]
        coap="coaptic" in (client,server)
        ptr=ROOT+str(i)
        if r["kind"]==ev.ORDINARY:
            refs=["7252/5.3.2","8974/2.1","8974/2.2.2"]
            scope="Conditional on extended tokens. UDP CON, unprotected GET and compact GET."
            limits="Exact token and payload check. No OSCORE grade."
        else:
            refs=["7252/5.3.2"]+src["refs"]+["RFC 8613 C.1","EID 8229","EID 8230"]
            scope=src["scope"]
            limits=src["limits"]+" Client handling of unprotected errors is descriptive."
        row=entry(GROUP,src["case"],"pair",client,server,r["kind"],"PASS",summary(r),ptr,
                  suite=src["runner"],base_suite=build["build"] if coap else "",core=build["core"],
                  refs=refs+markers(r),sample=f"Record {i} · "+title(r),obligation=scope,
                  oracle=src["oracle"],expected=expectation(r),
                  evidence=r["origin"]+" · canonical row SHA-256 "+r["receipt"],
                  images={peer:identity(build,peer) for peer in (client,server)},
                  limits=limits+" "+LIMIT)
        if r["indexed"]:
            original=matches.pop(r["origin"])
            require(all(original[k]==row[k] for k in
                        ("client","server","verdict","case","role","coaptic_core","suite")),
                    "misattributed established context")
            row.update({k:original[k] for k in ("campaign","profile","pointer")})
            row["evidence"]+=" · Same observation "+ptr
            original.update(row)
        else:
            yield row
    require(not matches,"unlinked established context")


def exports(data,csv_text,readings):
    records,steps,packets=[],[],[]
    for i,r in enumerate(data["rows"]):
        src=data["inputs"][r["source"]]
        b=data["builds"][src["build"]]
        ids=markers(r)
        require(set(ids)<=readings.keys(),"missing archival obligation")
        records.append(dict(record=i,pointer=ROOT+str(i),case=src["case"],client=r["client"],server=r["server"],
                            client_source=identity(b,r["client"]),server_source=identity(b,r["server"]),
                            runner=src["runner"],kind=r["kind"],token_bytes=r["token"],position=r["position"],
                            linked_history=r["indexed"],expected=expectation(r),observed=summary(r),
                            fixture_verdict="PASS",markers=" ".join(ids),oracle=src["oracle"],
                            source=r["origin"],canonical_row_sha256=r["receipt"],
                            canonical_section_sha256=src["source"],
                            lf_file_sha256=data["file_sha256"] if r["indexed"] else audit_release.ARCHIVE_SHA256))
        for j,step in enumerate(r["steps"]):
            steps.append(dict(record=i,operation=j,**{k:v for k,v in step.items() if k!="packets"}))
            packets.extend(dict(record=i,operation=j,packet=k,**p) for k,p in enumerate(step["packets"]))
    return {name:csv_text(rows) for name,rows in zip(FILES,(records,steps,packets),strict=True)}


def groups(data):
    for kind in (ev.STATE,ev.ORDINARY,ev.COUNTER):
        rows=[]
        for i,r in enumerate(data["rows"]):
            if r["kind"]==kind:
                src=data["inputs"][r["source"]]
                rows.append((f'{i} · {r["client"]} → {r["server"]}',title(r),src["runner"][:12],summary(r)))
        yield kind,rows


HEADERS=("Record · client → server","Scenario","Runner","Observed")


def render(data,table):
    out=['<section id="boundaries"><h2>State and extended tokens</h2>',
         f'<p>{escape(SCOPE)}</p><p>{escape(OVERLAP)}</p>',
         '<p>'+" · ".join(f'<a href="{f}">{f}</a>' for f in FILES)+'</p>']
    for (kind,rows),note in zip(groups(data),(REFUSAL,ext.SEPARATE,PROBES),strict=True):
        body=[]
        for label,scenario,runner,actual in rows:
            i=int(label.split(" ")[0])
            r=data["rows"][i]
            lines="".join(f'<li><strong>{escape(s["step"])}</strong> · {escape(s["wire"])} · '
                          f'client {escape(s["client"])} · packets {s["packet_count"]}</li>' for s in r["steps"])
            detail=(f'<details><summary>Steps for record {i}</summary><ol>{lines}</ol>'
                    f'<p>{escape(ROOT+str(i))} · {escape(r["origin"])}</p></details>')
            body.append([escape(label),escape(scenario),escape(runner),escape(actual)+detail])
        out.extend([f'<h3>{kind}</h3>',f'<p>{escape(note)}</p>',table(HEADERS,body,kind+" · verified fixture sequences")])
    return "".join(out)+f'<p>{escape(CONTEXT)}</p><p>{escape(TIME)}</p><p>{escape(LIMIT)}</p></section>'


def markdown(data):
    lines=["","## State and extended tokens","",SCOPE,"",OVERLAP,"",
           " · ".join(f"[{f}]({f})" for f in FILES),""]
    for (kind,rows),note in zip(groups(data),(REFUSAL,ext.SEPARATE,PROBES),strict=True):
        lines.extend(["### "+kind,"",note,"","| "+" | ".join(HEADERS)+" |","|---|---|---|---|"])
        lines.extend("| "+" | ".join(row)+" |" for row in rows)
        lines.append("")
    return lines+[CONTEXT,"",TIME,"",LIMIT,""]
