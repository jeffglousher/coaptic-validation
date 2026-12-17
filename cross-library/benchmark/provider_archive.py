"""Recheck archived provider trials without crediting the host library for an adapter."""
from collections import Counter
from hashlib import sha256
from html import escape

import edhoc_archive
import provider_results as providers
import provider_vectors
import release_progress
import sequential_view as sequential
from replay import require


FILES = ("handshake-1", "provider-oscore-1", "cgo-stdio-1", "cgo-udp-1", "reverse-abort-1",
         "rs-edhoc-1", "ack-recheck-1", "py-agreement-1", "py-agreement-c-1")
LABEL = "Supplemental provider fixtures"
ACK = "ACK delivery controls"
AQ = "aquilliam/edhoc"
OS = "aquilliam/oscore"
PY = "aiocoap"
DRIVER = "aiocoap wire driver"
ACK_LIMIT = ("This checks the retransmission and lifecycle observations only. Matching the ACK gives "
             "no EDHOC mapping or authentication credit. Both builds share Lakers with the Python peer. "
             "The retained control sequence cannot isolate a source change as the cause.")
PARTIAL = ("For partial EDHOC observations only the acquisition checked the live exchange. The retained projection cannot "
           "independently authenticate the messages or recheck the exported material.")
WIRE = ("The original public-vector oracle rechecks the retained datagrams and application receipts. "
        "Credit applies to this adapter exercise only. One lifecycle per direction.")
SCOPE = ("Windows IPv4 loopback and local subprocess pipes. Aquilliam 1.0.2 supplies the Go security "
         "implementations. Only the established OSCORE adapter uses the plgd/go-coap 3.6.0 codec. "
         "No native plgd security, performance, persistence or combined EDHOC credit.")
ALIASES = ("48 source positions across nine archives. Two bare-message comparisons with shared Lakers "
           "already appear in Historical as PARTIAL. Their evidence is linked there once. The other 46 "
           "positions add 32 partial observations, eight scoped OSCORE fixture passes and six ACK "
           "delivery checks. No historical obligation changes grade.")
ACK_SCOPE = ("The earlier build retried once in each of two prompt trials. The later build showed no retry "
             "in either prompt trial. Both retried while the observer held the ACK. Each arm also has a "
             "separate clean Aquilliam setup check. Times below start at the observer’s first CON. "
             "ACK sent means the observer completed forwarding it. The observation window follows that send.")
ROOT = "evidence/windows-20261211/extended/"


def locate(docs, path):
    name, pointer = path.split(".json#/")
    value = docs[name]
    for part in pointer.split("/"):
        value = value[int(part)] if type(value) is list else value[part]
    return name, value


def participants(row):
    aliases = {"rs-edhoc":"coap-rs", "Coaptic":"coaptic", "aiocoap 0.4.16":PY,
               "aquilliam":AQ, "Aquilliam 1.0.2":AQ, "aq-oscore":OS, "Go server":OS, "Go client":OS}
    left, right = row["direction"].split(" to ")
    return [aliases.get(name,name) for name in (left,right)]


def identities(name, doc, source, row):
    left, right = participants(row)
    build = doc.get("build")
    if name=="provider-oscore-1":
        manifest=doc["manifest"]
        images={k:manifest["stacks"][k]+" image "+v for k,v in manifest["binaries"].items()}
        images[OS]=images.pop("aq-oscore")+" build "+manifest["go_log"]
        images["coaptic"]+=" build "+manifest["rust_build"]
        images["libcoap"]+=" protected reference "+manifest["reference"]
        images[PY]=images[DRIVER]=manifest["stacks"][PY]+" Python "+doc["python_sha256"]+" · package digest unavailable"
    elif name=="ack-recheck-1":
        image=doc["images"][source["arm"]]
        control=doc["control"]
        images={"coaptic":"image "+image["executable"]+" build "+image["build"],
                AQ:"image "+control["binary"]+" receipt "+control["receipt"],
                PY:"0.4.16 package "+doc["reference"]["source"]["fixture"][PY]}
    elif name=="rs-edhoc-1":
        images={("coap-rs" if k=="rs-edhoc" else k):"image "+v+" receipt "+doc["receipts"][k]
                for k,v in doc["images"].items()}
        images["libedhoc"]+=" revision "+build["libedhoc"]["revision"]+" · Python envelope"
    elif name.startswith("py-agreement"):
        native,python=doc["native"],doc["python_peer"]
        images={PY:"0.4.16 package "+python["package"]+" Lakers binding "+python["binding"]}
        if "core" in native:
            images["coaptic"]="image "+native["edhoc_peer"]+" build "+native["rust_build"]
        else:
            images["libedhoc"]="image "+native["binary"]+" revision "+native["revision"]
    elif name.startswith("cgo-"):
        images={AQ:"image "+build["go_binary"]+" receipt "+build["go_build"],
                "libedhoc":"image "+build["c_binary"]+" receipt "+build["c_manifest"]+" revision "+build["libedhoc"]}
        if "aiocoap" in doc:
            images["libedhoc"]+=" · aiocoap OSCORE "+doc["aiocoap"]
    else:
        executable="edhoc_udp_peer" if row["transport"]=="udp" else "edhoc_peer"
        images={"coaptic":"image "+build[executable]+" build "+build["rust_build"],
                AQ:"image "+build["aq_edhoc"]+" receipt "+build["go_build"]}
    for peer in {AQ,OS}.intersection((left,right)):
        images[peer]+=" · v1.0.2 "+provider_vectors.VERSIONS[peer.split("/")[1]]
    return {k:images[k] for k in (left,right)}


def revisions(event):
    names={event[k] for k in ("client","server","subject","fixture_peer")}
    ids={AQ:provider_vectors.VERSIONS["edhoc"], OS:provider_vectors.VERSIONS["oscore"],
         "libedhoc":sequential.first.run.NATIVE,"coap-rs":sequential.direct.rs.RECEIPTS[sequential.direct.R],
         PY:sequential.direct.d.mapping.observe_peer.PACKAGE_SHA256}
    return [rev for name,rev in ids.items() if name in names and rev in event["identities"]]


def ack_detail(raw):
    first, ack, *later=raw["packets"]
    anchor=first["at"]
    require(ack["exchange"]==first["exchange"] and ack["format"] is None and
            all(e["sender"]=="coaptic" and e["sha256"]==first["sha256"] for e in later),
            "unrelated ACK or retry")
    return dict(arm=raw["arm"],mode=raw["mode"],first_sha256=first["sha256"],ack_sha256=ack["sha256"],
                ack_seen_ns=ack["at"]-anchor,ack_sent_ns=raw["sent"]-anchor,
                retry_ns=later[0]["at"]-anchor if later else None,
                window_ns=raw["drained"]-raw["sent"],probes=len(raw["stats"]),
                deliveries=raw["applications"],exit=raw["exit"])


def packet_digest(value):
    return sha256(bytes.fromhex(value)).hexdigest()


def oscore_steps(raw):
    if "exchanges" in raw:
        names=["initial GET","PUT","wrong-key PUT","readback","unprotected PUT","final readback"]
        for name,e in zip(names,raw["exchanges"],strict=True):
            yield name,e["event"].get("code"),[packet_digest(t["hex"]) for t in e["trace"]]
    elif "events" in raw:
        for e,c in zip(raw["events"],raw["callbacks"],strict=True):
            yield c["outcome"],c["code"],[packet_digest(e[k]) for k in ("request","response")]
    else:
        yield "client control",raw["event"]["code"],[packet_digest(h) for h in
            (raw["request"],raw["flipped"]["packet"],raw["intact"]["packet"])]


def samples(name,raw):
    if name=="provider-oscore-1":
        return [dict(step=k,code=v,packets=packets) for k,v,packets in oscore_steps(raw)]
    if name=="ack-recheck-1" and raw["mode"]!="clean":
        return [ack_detail(raw)]
    events=raw.get("control",raw)["events"]
    return [{k:e[k] for k in ("number","message","sender","length","size","input_sha256",
                              "output_sha256","datagram_sha256","wire_sha256") if k in e} for e in events]


def reconcile(schedule,docs):
    providers.verify(docs,release_progress.PINS)
    summary=providers.summary(docs)
    sequential.direct.same(summary,schedule["security_peers"],"changed supplemental trial schedule")
    existing={}
    related=[]
    for i,cell in enumerate(schedule["rows"]):
        for j,t in enumerate(cell["trials"]):
            path=t["evidence"]
            ref=f"#/historical/rows/{i}/trials/{j}"
            if path=="mapping-1.json#/rows/coaptic->aiocoap":
                require(cell["case"]=="S-EDHOC-COAP" and t["status"]=="FAIL","wrong mapping baseline")
                related.append(ref)
            if path.split(".json#/")[0] in docs:
                require(path not in existing and path.startswith("py-agreement-1.json#/rows/")
                        and cell["case"]=="S-EDHOC" and t["status"]=="PARTIAL","unexpected provider overlap")
                existing[path]=(ref,cell,t)
    require(len(existing)==2 and len(related)==1,"missing historical links")
    rows=[]
    for i,r in enumerate(summary["rows"]):
        name,raw=locate(docs,r["evidence"])
        pin,suite=release_progress.PINS[name]
        require(r["suite"]==suite,"wrong provider collector")
        peers=participants(r)
        alias=""
        if r["evidence"] in existing:
            alias,cell,t=existing[r["evidence"]]
            require([cell["actor"],cell["server"]]==peers and t["coaptic_core"]==r["core"]
                    and t["suite"]==suite,"misattributed provider alias")
        delivery=name=="ack-recheck-1" and raw["mode"]!="clean"
        wire=name=="provider-oscore-1"
        verdict=r["status"] if delivery or wire or r["status"]!="PASS" else "PARTIAL"
        rows.append(dict(r,position=i,source=name,source_sha256=sequential.digest(raw),file_sha256=pin,
                         peers=peers,images=identities(name,docs[name],raw,r),samples=samples(name,raw),
                         alias=alias,delivery=delivery,related=related if delivery else [],
                         verdict=verdict,scope=ACK_LIMIT if delivery else WIRE if wire else PARTIAL))
    require(len(rows)==48 and all(len({r[k] for r in rows})==48 for k in ("id","evidence","source_sha256")),
            "missing or repeated provider observation")
    require(Counter(r["verdict"] for r in rows if not r["alias"])=={"PARTIAL":32,"PASS":12,"FAIL":2},
            "wrong provider outcome roster")
    return rows


def collect(base,pin):
    schedule=edhoc_archive.sealed(base/"progress.json",pin)
    docs={k:edhoc_archive.sealed(base/(k+".json"),release_progress.PINS[k][0]) for k in FILES}
    return dict(rows=reconcile(schedule,docs),progress_sha256=pin,limits=schedule["security_peers"]["limits"])


def check(data,base,pin,history):
    sequential.direct.same(data,collect(base,pin),"changed provider verdict or evidence")
    rows=edhoc_archive.sealed(base/"progress.json",pin)["rows"]
    sequential.direct.same(history["rows"],rows,"changed provider history")

def pointer(r):
    return f'#/peer_archive/rows/{r["position"]}'


def details(r):
    return (ROOT+r["evidence"]+" · file "+r["file_sha256"]+" · row "+r["source_sha256"]+
            f' · progress.json#/security_peers/rows/{r["position"]} · '+pointer(r)+"/samples")


def trials(data,history,entry):
    by_pointer={e["pointer"]:e for e in history}
    for r in data["rows"]:
        if r["alias"]:
            old=by_pointer[r["alias"]]
            require(old["evidence"]==r["evidence"] and old["verdict"]==r["verdict"]
                    and [old["client"],old["server"]]==r["peers"],"detached comparison alias")
            old.update(identities=" · ".join(k+" "+r["images"][k] for k in r["peers"]),
                       evidence=details(r),oracle=r["oracle"],sample=r["id"]+" · local pipes",
                       limits=old["limits"]+" "+r["scope"]+" "+r["limits"],
                       related_tests="Same observation "+pointer(r))
            continue
        delivery=r["delivery"]
        channel="Local pipes" if r["transport"]=="stdio" else "IPv4 UDP loopback"
        result=r["actual"].replace("1 retries","1 retry")
        limits=r["scope"]+" "+(r["limits"].split(" Both original retries")[0]
                              if r["source"]=="ack-recheck-1" else r["limits"])
        if delivery:
            result+=". Retry times measured from the first observed CON."
        elif r["source"]=="ack-recheck-1":
            limits=r["scope"]+" Clean Aquilliam setup control only. No missing-format trial in this row."
        yield entry(ACK if delivery else LABEL,r["case"],"pair" if delivery else "fixture",*r["peers"],
                    channel+" · "+r["profile"],r["verdict"],result,pointer(r),
                    sample=r["id"]+" · original "+r["status"],core=r["core"],suite=r["suite"],
                    collector=r["suite"],refs=r["rfc"],obligation=ACK_LIMIT if delivery else SCOPE,
                    expected=r["procedure"],oracle=r["oracle"] if r["source"]!="ack-recheck-1" or delivery
                    else "ack_recheck.verify · intact Aquilliam exchange and application check",
                    limits=limits,evidence=details(r),images=r["images"],related=r["related"])


def exports(data):
    for r in data["rows"]:
        yield dict(index=r["position"],case=r["case"],trial=r["id"],initiator=r["peers"][0],
                   responder=r["peers"][1],transport=r["transport"],profile=r["profile"],
                   procedure=r["procedure"],observed=r["actual"],original=r["status"],
                   verdict=r["verdict"],scope=r["scope"],suite=r["suite"],coaptic=r["core"],
                   row_sha256=r["source_sha256"],file_sha256=r["file_sha256"],source=r["evidence"],
                   historical_alias=r["alias"],trial_pointer=r["alias"] or pointer(r),
                   archive_pointer=pointer(r))


def sample_rows(data):
    for r in data["rows"]:
        for j,sample in enumerate(r["samples"]):
            yield dict(index=r["position"],trial=r["id"],ordinal=j+1,
                       kind="ACK timing" if r["delivery"] else "operation" if "packets" in sample else "message",
                       sample_json=edhoc_archive.packed(sample),source=r["evidence"],
                       pointer=pointer(r)+"/samples/"+str(j))


def ack_table(data):
    for r in data["rows"]:
        if r["delivery"]:
            s=r["samples"][0]
            yield [r["core"][:12],s["mode"],f'{s["ack_sent_ns"]/1e6:.3f}',
                   "none" if s["retry_ns"] is None else f'{s["retry_ns"]/1e6:.3f}',
                   f'{s["window_ns"]/1e6:.3f}',r["verdict"],str(r["position"])]


def groups(data):
    for name in FILES:
        rows=[r for r in data["rows"] if r["source"]==name]
        counts=Counter(r["verdict"] for r in rows)
        yield [name+".json"," · ".join(dict.fromkeys(r["case"] for r in rows)),
               str(len(rows)),str(sum(bool(r["alias"]) for r in rows)),
               " · ".join(f"{v} {k}" for k,v in sorted(counts.items()))]


HEAD=["Archive","Case","Positions","Already indexed","Reviewed scope"]
AH=["Coaptic","ACK","ACK sent (ms)","Retry (ms)","Window (ms)","Delivery","Index"]
NOTE=("Indices start at zero in the provider table. Each sample is a message, an OSCORE operation or "
      "one ACK timing record. Durations use nanoseconds in the export. Missing codes indicate the "
      "absence of a numeric receipt. File hashes use LF and row hashes use compact sorted JSON with "
      "a final LF. Source paths start at "+ROOT+".")


def render(data,table):
    return ('<section id="provider-exchanges"><h2>Provider exchanges and ACK delivery</h2><p>'+
            ALIASES+'</p><p>'+SCOPE+'</p><p>'+PARTIAL+' '+WIRE+'</p>'+
            '<p><a href="provider-exchanges.csv">Provider positions</a> · '
            '<a href="provider-samples.csv">Sanitized samples</a></p>'+
            table(HEAD,list(groups(data)),"Provider archive, including the two historical aliases")+
            '<h3>'+ACK+'</h3><p>'+ACK_SCOPE+'</p><p>'+ACK_LIMIT+'</p>'+
            table(AH,list(ack_table(data)),"Missing Content-Format · six observations in capture order")+
            '<p>'+escape(NOTE)+'</p></section>')


def markdown(data):
    yield from ["","## Provider exchanges and ACK delivery","",ALIASES,"",SCOPE,"",PARTIAL,"",WIRE,"",
                "[Provider positions](provider-exchanges.csv) · [Sanitized samples](provider-samples.csv)",""]
    for header,items in [(HEAD,groups(data)),(AH,ack_table(data))]:
        if header==AH:
            yield from ["","### "+ACK,"",ACK_SCOPE,"",ACK_LIMIT,""]
        yield "| "+" | ".join(header)+" |"
        yield "|"+"---|"*len(header)
        for row in items:
            yield "| "+" | ".join(row)+" |"
    yield from ["",NOTE,""]
