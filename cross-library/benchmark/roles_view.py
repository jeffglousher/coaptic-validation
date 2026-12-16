"""Exact-source Block1 and tag observations. Distinguish wire behavior, effects and callbacks."""
from collections import Counter
from hashlib import sha256
from html import escape
import json

import current_upload as earlier
from current_upload_view import effects, counters
from replay import require
import roles_campaign as live
from roles_campaign import u, clients, uploads

BUILD="c7ac3e8b7fc1c69f9eab523d4d4c608a6c79656949844af7a87095fd1c1c762d"
TERMINAL=live.SEALED
REVISION=live.ACQUIRED
SANITIZED="16c5fad6b158ab70c37c5d556cd80e9a0cd4686e5ee31e6cade21e753f597ea3"
BUILD_LABEL="Role build"
FIRST="Clean atomic"
SECOND="Terminal PUT"
TAGS="Overlapping clients"
LINKS={BUILD_LABEL:BUILD,FIRST:uploads.ORIGINAL,SECOND:TERMINAL}
LIMIT="No observation of silence after the transaction. Receipt order is unmeasured."
CONTROL="Actual loopback ports replaced by within-trial aliases. No network-wide or long-term silence claim."


def fingerprint(data):
    return sha256((json.dumps(data,indent=2,sort_keys=True,allow_nan=False)+"\n").encode()).hexdigest()


def sanitize(data):
    # Validation against actual addresses precedes redaction. Keep equality
    # and distinctness within a slot. Aliases never link two acquisitions.
    for _,row in live.names(data):
        ports=row["window"]["ports"]
        mapping={}
        for channel in sorted(ports):
            ports[channel]=[mapping.setdefault(k,len(mapping)+1) if k is not None else None for k in ports[channel]]
        if "trace" in row:
            for k in ("port","peer"):
                row[k]=mapping[row[k]]
            for event in row["trace"]:
                if "peer" in event:
                    event["peer"]=mapping[event["peer"]]
    return data


def load(stage,root,atomic):
    _,_,plan=live.inputs(stage,root,BUILD,REVISION)
    prior=uploads.verify(root/"upload-1",dict(plan["source"],observer=uploads.ACQUIRED),uploads.ORIGINAL)
    final=live.verify(root/"terminal-1",plan,TERMINAL,prior,atomic)
    return dict(clean=prior,terminal=sanitize(final))


def check(data,atomic):
    a,t=data["clean"],data["terminal"]
    require(fingerprint(a)==uploads.ORIGINAL and fingerprint(t)==SANITIZED,
            "changed clean role evidence")
    require(t["plan"]["source"]["observer"]==REVISION and a["plan"]["observer"]==uploads.ACQUIRED
            and a["plan"]["build"]==BUILD and t["plan"]["tag_versions"]==u.VERSIONS,
            "different role release")
    earlier.verify_wire(a)
    uploads.check_time(a)
    live.check(t,a,atomic)


def server_summary(result):
    counts=counters(bytes.fromhex(item) for item in result["counts_hex"])
    code=result["wrong_tag_response"]
    response="Empty ACK only within two seconds" if code is None else f"{code>>5}.{code&31:02}"
    if counts=="0,1,1,2":
        detail="Effect observed after B. A did not add an effect."
    elif code is None:
        detail="No final B response observed. The counts do not show a mixed operation."
    elif code==163:
        detail="Refusal leaves isolation unresolved."
    else:
        detail="No effect from B. A and C each applied once."
    return f"{detail} B reply · {response}. Counts · {counts}."


PAIR_RECEIPT="Client exit 0 and exact output RESULT 68 73746f726564 (hex for stored)."


def required_receipt(r):
    if r["client"]==u.ORIGIN:
        return ""
    if r["server"]!=u.ORIGIN:
        return PAIR_RECEIPT
    suffix=sha256(bytes.fromhex(r["blocks"][-1]["tx"])).hexdigest()[:16]
    return "Client exit 0 and exact output RESULT 68 "+suffix+" (first eight SHA-256 bytes of the final PUT)."


def put_summary(r):
    result=r["result"]
    reason=result["reason"]
    if reason=="client completion":
        reason="Client exited without the expected receipt after 2.04 and one verified effect. Cause unknown."
    elif result["invalid_continue"]:
        reason=f'{len(result["invalid_continue"])} intermediate replies cleared M during the selected atomic transfer.'
    return reason+" Effects · "+effects(r)+"."


def tag_profile(name):
    return {"coaptic":"Two Calls · extra refusal checks","default":"Default request limits",
            "pair":"Two parallel requests"}.get(name,"Overlapping PUTs")


def records(data):
    for key,label in (("clean",FIRST),("terminal",SECOND)):
        group=data[key]
        source=group["plan"] if key=="clean" else group["plan"]["source"]
        for name,r in (uploads.files_for(group) if key=="clean" else live.names(group)):
            rule=u.POLICY
            expected=rule["expected"]
            if "blocks" in r:
                i=int(name[-7:-5])
                path=f"uploads/{i}"
                role=u.role(r["client"],r["server"])
                actor=r["server"] if role=="server" else r["client"]
                target=r["server"] if role=="pair" else ""
                profile="Atomic PUT" if key=="clean" else "Atomic PUT · closing window"
                case="I-BLOCK1" if role=="pair" else "P-BLOCK1"
                actual=put_summary(r)
                related=["BLOCK_03","BLOCK_04"]
                refs=rule["rfc"]+["7959#section-2.2"]
                sample=f"Direction {i:02}"
                limits=rule["limits"]
                if role=="client":
                    expected="Send sixteen ordered 64-byte blocks. "+required_receipt(r)
                elif role=="server":
                    expected+=" Reference client. No native client receipt required."
                else:
                    expected+=" "+PAIR_RECEIPT
                oracle=rule["oracle"]
                if role=="pair":
                    oracle+=" · final body, effect and application receipt are independent gates"
                seed=rule["body_sha256"]
                result=r.get("verdict",r["result"])
                obligation=rule["obligation"]
                diagnostics=r.get("receipt",{})
                details=[f'{len(r["blocks"])} blocks · {r["result"]["checked_prefix"]} bytes checked',
                         "Client receipt · "+(json.dumps(diagnostics) if diagnostics else "reference sender")]
                if role!="server":
                    details.append("Required receipt · "+required_receipt(r))
                if r["result"]["reason"]=="client completion":
                    details.append("Final Block1 absent. This option is optional here.")
                if "output" in r:
                    details.append("Reader timeline in ns · "+json.dumps(r["output"]))
            elif "events" in r:
                actor,mode=name[:-5].rsplit("-",1)
                path=f"isolation/{actor}/{mode}"
                rule=uploads.existing.TAG
                expected=rule["expected"]
                role,case,target="server","P-REQUEST-TAG",""
                profile="Isolation · "+mode
                result=r["result"]
                sample="A prefix · B final · finish A · full C"
                actual=server_summary(result)
                details=["Atomic Continue mismatches in this control · "+str(len(result["atomic_signal_mismatches"])),
                         "Isolation issues · "+json.dumps(result["issues"])]
                limits=rule["limits"]+" Retention of A is a fixture choice. A server may evict earlier state."
                refs=rule["rfc"]+["RFC 9175 §3.3 lines 759–765 · distinct operation lists",
                                  "9175-834-1 · separate restriction on response options"]
                related=["BLOCK_03"]
                obligation,oracle=rule["obligation"],rule["oracle"]
                seed=u.POLICY["body_sha256"]
            else:
                trial=name[:-5]
                path="clients/"+trial
                actor,role,case,target=r["actor"],"client","P-REQUEST-TAG",""
                profile=tag_profile(trial)
                policy=clients.POLICY
                rule=policy["coaptic" if trial=="coaptic" else "clients"]
                result=r["verdict"]
                sample=trial+" · "+r["mode"]
                counts=r["result"]
                actual=result["reason"]+"."
                details=[f'{counts.get("requests",counts.get("puts"))} valid PUTs · '
                         f'{counts.get("completions",len(counts.get("receipts",[])))} digest callbacks']
                if trial=="coaptic":
                    details.append("Duplicate and capacity refusals · two each. Empty occupancy is client-reported.")
                elif trial=="pair" and result["status"]=="FAIL":
                    details.append("B completed. Tag A was intact. The response to separate CON Continue carried a new request.")
                elif trial=="default":
                    details.append("B was not observed. No separate CON was sent. Its ACK obligation was untested.")
                limits=rule["limits"]+" "+policy["distinction"]+" "+policy["observation"]
                refs=rule["rfc"]+["7252#section-5.2.2","9175-816-1","9175#section-1.1"]
                if trial!="default":
                    refs.append("7252-1862-1")
                refs=list(dict.fromkeys(refs))
                related=["BLOCK_03"]+([] if trial=="default" else ["CORE_09","CORE_11"])
                expected,obligation,oracle,seed=(rule[k] for k in ("expected","obligation","oracle","seed"))
            window=r.get("window")
            if window:
                actual+=f' {len(window["extra"])} extra datagrams over {window["ns"]/1e6:.4f} ms.'
                expected+=" "+live.w.POLICY["expected"]
                oracle+=" · roles_window.verify_window"
                limits+=" "+CONTROL
                if "output" in r:
                    limits+=" "+live.w.POLICY["output"]
                elif "trace" in r:
                    limits+=" Reader times are per line. Only observed callbacks are checked."
            else:
                limits+=" "+LIMIT
            tag="trace" in r
            hashes=group["plan"]["tag_images"] if tag else source["hashes"]
            script=group["plan"]["tag_script"] if tag else source["python_script"]
            images={k:v+" · "+hashes[k]+(" · script "+script+" · package "+source["package"] if k=="aiocoap" else "")
                    for k,v in source["versions"].items()}
            pointer=f"#/roles/{key}/{path}"
            yield dict(group=TAGS if tag else label,case=case,role=role,actor=actor,other=target,
                       profile=profile,grade=result["status"],pointer=pointer,sample=sample,
                       actual="\n".join([actual,*details]),expected=expected,obligation=obligation,
                       refs=refs,related=related,oracle=oracle+" · "+rule["procedure"],limits=limits,images=images,
                       suite=source["suite"],core=source["core"],collector=source["observer"],
                       evidence=label+" · "+name+" · "+group["captures"][name]+" · seed or body SHA-256 "+seed+
                       " · builder "+source["builder"]+" · build receipt "+BUILD)


def trials(data,entry):
    for record in records(data):
        yield entry(**record)


def events(data):
    for r in records(data):
        _,_,stage,group,*parts=r["pointer"].split("/")
        item=data[stage][group]
        for key in parts:
            item=item[int(key)] if isinstance(item,list) else item[key]
        yield r,item


def export(data):
    for r,item in events(data):
        result=item["result"]
        win=item.get("window",{})
        tx=item.get("trace",[])
        completed=[e["value"] for e in tx if e["action"]=="app" and e["value"].startswith("RESULT ")]
        output=item.get("output",{})
        receipt=item.get("receipt",{})
        yield dict(campaign=r["group"],case=r["case"],role=r["role"],actor=r["actor"],other=r["other"],
                   profile=r["profile"],sample=r["sample"],verdict=r["grade"],prefix=result["status"],
                   observations=r["actual"],put_blocks=len(item["blocks"]) if "blocks" in item else "",
                   valid_tagged_puts=result.get("puts",result.get("requests","")),
                   counter_reads=effects(item) if "blocks" in item else
                      counters(bytes.fromhex(i) for i in result["counts_hex"]) if "counts_hex" in result else "",
                   wrong_tag_response_code=result.get("wrong_tag_response",""),
                   continue_mismatches=len(result["invalid_continue"]) if "invalid_continue" in result else
                      len(result["atomic_signal_mismatches"]) if "atomic_signal_mismatches" in result else "",
                   client_exit=receipt.get("exit",""),client_stdout=receipt.get("stdout",""),
                   final_reply_write_start_ns=output.get("reply_ns",""),first_output_seen_ns=output.get("first_ns",""),
                   trace_events=len(tx) if tx else "",digest_callbacks=len(completed) if tx else "",
                   required_receipt=required_receipt(item) if "blocks" in item else "",
                   observed_sockets=len(win["ports"]) if win else "",closing_ns=win.get("ns",""),
                   extra_datagrams=len(win["extra"]) if win else "",suite=r["suite"],collector=r["collector"],
                   core=r["core"] if "coaptic" in (r["actor"],r["other"]) else "",
                   pointer=r["pointer"],evidence=r["evidence"],limits=r["limits"])


def summary(data):
    groups={name:Counter() for name in (FIRST,SECOND,TAGS)}
    for record in records(data):
        groups[record["group"]][record["grade"]]+=1
    return [f"{name} · {c.total()} observed of {planned} scheduled · {c['PASS']} pass · "
            f"{c['FAIL']} fail · {c['PARTIAL']} partial."
            for (name,c),planned in zip(groups.items(),(40,30,6),strict=True)]


def comparison(data,atomic):
    a,t=data["clean"],data["terminal"]
    original={k:r["result"] for k,r in uploads.files_for(atomic)}
    matched=sum(r["result"]["status"]==original[name]["status"] for name,r in uploads.files_for(a))
    same=sum(r["verdict"]["status"]==old["result"]["status"]
             for r,old in zip(t["uploads"],a["uploads"],strict=True))
    windows=[row["window"] for _,row in live.names(t)]
    return (f"{matched} of 40 clean outcomes matched the earlier upload and isolation controls. "
            f"{same} of 30 PUT verdicts matched on the closing-window repeat. "
            f"Across {len(windows)} windows on {sum(len(w['ports']) for w in windows)} fixture socket observations, "
            f"{sum(len(w['extra']) for w in windows)} extra datagrams were observed. "
            "Earlier uploads ended at the transaction checks. Never add repeat counts as new capabilities.")


NOTES=[
    "The 20 pairs include 12 without Coaptic. All five uploads to coap-rs showed one effect but the "
    "intermediate Continue replies cleared M. The relay for coap-rs to libcoap saw 2.04 on the wire "
    "and one effect without an application success receipt. The final Block1 option was absent. Cause unknown.",
    "The coap-rs server counter advanced after B, before A completed. The libcoap counter stayed unchanged "
    "after B, but only an Empty ACK arrived within the selected deadline. Neither observation grades protected integrity.",
    "Go defaults did not demonstrate overlap within two seconds. Allowing two requests produced a PUT inside "
    "the ACK to a separate CON Continue. The tag was intact. Coaptic’s extra refusals are separate capacity controls.",
]


def markdown(data,atomic):
    return ["","## Clean PUT and Request-Tag checks","",
            "[Direction tables](index.html#roles) · [Trial measurements](roles.csv)","",
            *["- "+x for x in summary(data)],"",comparison(data,atomic),"",*["- "+x for x in NOTES],"",
            "Unprotected IPv4 loopback. One attempt per slot. No cross-profile ranking."]


def render(data,atomic,table,verdict):
    slots=list(records(data))

    def cell(campaign,actor,role,target="",sample=""):
        [r]=[r for r in slots if (r["group"],r["actor"],r["role"],r["other"])==(campaign,actor,role,target)
             and (not sample or sample in r["sample"] or sample in r["profile"])]
        context=" · ".join(x for x in (campaign,r["case"],actor,role,target,r["profile"],r["sample"]) if x)
        info=[r["actual"],"Expected · "+r["expected"],r["obligation"],r["oracle"],r["limits"],
              "References · "+", ".join(r["refs"]), "Related only · "+", ".join(r["related"]),
              "Suite · "+r["suite"],"Collector · "+r["collector"]]
        for who in (actor,target):
            if who:
                info.append(who+" · "+r["images"][who])
                if who=="coaptic":
                    info.append("Core · "+r["core"])
        info.extend([r["evidence"],r["pointer"]])
        return verdict(r["grade"],"\n".join(info),context=context)

    actors=u.STACKS
    rows=[[actor,cell(SECOND,actor,"client"),cell(SECOND,actor,"server"),
           cell(FIRST,actor,"server",sample="rotating"),cell(FIRST,actor,"server",sample="stable")]
          for actor in actors]
    directions=[[a,*["Not scheduled" if a==b else cell(SECOND,a,"pair",b) for b in actors]] for a in actors]
    tags=[]
    for name,actor in clients.TRIALS.items():
        r=data["terminal"]["clients"][name]["result"]
        tags.append([actor,tag_profile(name),cell(TAGS,actor,"client",sample=name+" · "),
                     r.get("puts",r.get("requests")),r.get("completions",len(r.get("receipts",[]))),escape(r["reason"])])
    return "".join([
        '<section id="roles"><h2>Clean PUT and Request-Tag checks</h2>',
        '<p>Unprotected IPv4 loopback · 1,024 bytes · 64-byte blocks · one attempt per slot. '
        '<a href="roles.csv">Measurements for all 76 trials</a>. Open any verdict for its source, '
        'evidence and scope. To find the earlier 30 PUTs, choose Clean atomic in the <a href="#trials">trial index</a>.</p>',
        '<ul>',*['<li>'+s+'</li>' for s in summary(data)],'</ul><p>',comparison(data,atomic),'</p>',
        '<p>Each PUT repeat watches for extra datagrams for at least 120 ms after the final checks. '
        'The isolation controls use the original transaction boundary. The client and server controls '
        'use a wire fixture on the opposite side. Isolation counts should read 0, 0, 1, 2. '
        'See <a href="#rfc9175-759">the different-list rule in RFC 9175 §3.3</a>.</p>',
        table(["Library","PUT client","PUT server","Tag server · rotating token","Tag server · stable token"],rows,
              "Single endpoints · terminal PUT and clean tag isolation"),
        '<p>'+NOTES[1]+'</p><h3>Client to server</h3>',
        '<p>Every pair requires the wire exchange, one effect and an application receipt. '+PAIR_RECEIPT+'</p>',
        table(["Client ↓ / Server →",*actors],directions,"Terminal PUT · row client to column server"),
        '<p>'+NOTES[0]+'</p><h3>Overlapping tagged clients</h3>',
        '<p>A waits after an Empty ACK while B runs. A separate CON Continue resumes A. '
        'Two complete rounds require 64 valid PUTs and four digest callbacks. Counts stop at the first failure.</p>',
        table(["Client","Configuration","Verdict","Valid PUTs","Digest callbacks","Observed outcome"],tags,
              "One native client socket against a reference origin"),
        '<p>'+NOTES[2]+'</p><p>Open cases include repeated and empty tags, proxy forwarding, '
        'combined Block1 and Block2, protected integrity and matched capacity across clients.</p></section>'])
