"""Join the direct CoAP mapping and the independent first-PUT fixture without merging roles."""
from collections import Counter
from hashlib import sha256
from html import escape
import json
from statistics import median

import edhoc_archive
import first_put_view as first
import rs_direct_view as direct
from replay import require


PUT = "First protected PUT"
DIRECT = "Optional coap-rs EDHOC mapping"
LABELS = (PUT, DIRECT)
STAGES = ("setup", "put", "verified")
RELATED = edhoc_archive.positions("udp", {})
PROFILE = "Method 3 · suite 2 · message 4 · IPv4 loopback"
PUT_SETUP = ("Role is Coaptic’s. On IPv4 loopback the two native peers are Coaptic and libedhoc. "
             "Python supplies the libedhoc CoAP envelope and aiocoap 0.4.16 handles OSCORE on that side. "
             "The initiator sends one protected PUT after EDHOC message 4.")
PUT_LIMIT = ("The original PASS is an acquisition result. The projections preserve envelope metadata, "
             "hashes and check names. Rechecking inner bytes, format values and export freshness requires "
             "a live repeat. This fixture gives no native aiocoap EDHOC or combined-request credit.")
DIRECT_LIMIT = ("The explicit request 65 and response 64 format sequence is a selected profile. A missing option fails that "
                "profile even if accepted. No general protocol violation or failure of both peers follows. "
                "RFC 9668 §2 is informative. RFC 9528 Appendix F illustrates a different profile without that option for successful messages. "
                "EDHOC error responses still require format 64 under RFC 9528 Appendix A.2.3. "
                "These optional endpoints share Lakers ancestry. The base coap-rs executable is separate.")
DIRECT_SETUP = ("Public synthetic P-256 CCS by KID. Fresh native processes. Each aiocoap role uses a fresh context in a continuing Python "
                "process. Its client PUT only triggers setup. The relay forwards no application traffic. "
                "The profile requests ephemeral keys and compact IDs. No combined operation.")
OBSERVERS = ("The repeat changed observation rules. Both Rust directions waited up to one second "
             "for Coaptic completion before stop. The Python client repeat matched a unique, owned "
             "wildcard port to a loopback sender. Extra receipts or packets do not establish recovery.")
CLOCKS = ("First-PUT packet times start before child launch. Direct packet times start at relay readiness. "
          "Direct relay duration excludes setup, receipt waits and shutdown. The total spans setup through "
          "cleanup. A blank duration means the relay did not record its end.")
TIME = ("Observer spans in milliseconds. M1 to M4 omits initiator preparation and final processing. "
        "PUT to ACK can omit queued work. M1 to verification ends at the application check before process "
        "shutdown. Each attempt uses two fresh native children and a continuing Python driver. "
        "Observer work differs by role. Debug builds differ in source and code generation. "
        "Compare repeats within the same build and role only. No speed ranking, CPU or steady-state claim.")
ROSTER = ("Four rounds alternate the starting Coaptic role. Within each round and role the two builds "
          "run in opposite orders on the second pass. Both passes use new contexts. No failed or "
          "slow observations were excluded. Raw random inputs were not retained.")


def digest(value):
    return sha256(first.rs.encode(value)).hexdigest()


def packet_rows(name, pin, base):
    # Use the same LF normalization as the checked-in sanitized sources.
    raw=(base/name).read_bytes().replace(b"\r\n",b"\n")
    require(sha256(raw).hexdigest()==pin,"wrong capture for "+name)
    data=json.loads(raw)
    require(first.rs.encode(data)==raw,"noncanonical capture")
    return data


def paired(rows):
    pairs={}
    for i,row in enumerate(rows):
        key=row["round"],row["role"],row["core"]
        pair=pairs.setdefault(key,[])
        require(row["repeat"] is bool(pair) and len(pair)<2,"invalid first-PUT pairing")
        pair.append(i)
    require(len(pairs)==16 and all(len(p)==2 for p in pairs.values()),"missing first-PUT control")
    result=[]
    for (n,role,core),(a,b) in pairs.items():
        result.append(dict(round=n,role=role,core=core,original=a,repeat=b,
                           **{stage+"_delta_ns":rows[b][stage]-rows[a][stage] for stage in STAGES}))
    return result


def collect(base, progress_pin):
    schedule=edhoc_archive.sealed(base/"progress.json",progress_pin)
    put, mapping=first.load(base),direct.load(base)
    for key,actual in (("first_put",put),("direct",mapping)):
        direct.same(actual,schedule[key],"detached progress "+key)
    record=packet_rows(first.FILE,first.SHA,base)
    info=record["inputs"]
    put_rows=[]
    for index,(row,raw) in enumerate(zip(put["rows"],record["rows"],strict=True)):
        require(row["evidence"]==f"{first.FILE}#/rows/{index}","first PUT source index")
        put_rows.append(dict(row,slot=index%4+1,source_sha256=digest(raw),events=raw["events"],
                             owners=raw["owners"],checks=raw["checks"],stats=raw["stats"],stops=raw["stops"],
                             setup_to_put_ns=raw["events"][4]["at"]-raw["events"][3]["at"],
                             context_at_ns=raw["context_at"],verified_at_ns=raw["verified_at"],
                             elapsed_ns=raw["end"]-raw["start"],ready_ns=raw["ready"]-raw["start"]))
    require(len(put_rows)==32,"first PUT roster")
    directions={}
    for i,cell in enumerate(schedule["rows"]):
        if cell["case"] not in ("S-EDHOC","S-EDHOC-COAP"):
            continue
        direction=cell["actor"],cell["server"]
        if "coap-rs" in direction and set(direction)&{"coaptic","aiocoap"}:
            refs=directions.setdefault(direction,{})
            require(cell["case"] not in refs and cell["status"]=="NOT TESTED","changed historical role")
            refs[cell["case"]]=f"#/historical/rows/{i}"
    require(len(directions)==4 and all(len(v)==2 for v in directions.values()),"incomplete historical roles")
    attempts=[]
    runs={}
    for n,(suite,pin) in enumerate(direct.PINS,1):
        name=f"rs-direct-{n}.json"
        capture=packet_rows(name,pin,base)
        inputs=capture["inputs"]
        runs[name]=dict(sha256=pin,suite=suite,policy=inputs["policy"],
                        rust=digest(inputs["rust"]),coaptic=digest(inputs["coaptic"]),
                        sources=inputs["sources"],python=inputs["python"],versions=inputs["versions"],
                        aiocoap=inputs["aiocoap"],lakers=inputs["lakers"],
                        started=capture["started"],finished=capture["finished"])
        for index,raw in enumerate(capture["rows"]):
            row=mapping["rows"][len(attempts)]
            require(row["evidence"]==f"{name}#/rows/{index}" and row["suite"]==suite,
                    "direct mapping source index")
            attempts.append(dict(row,related=directions[tuple(row["release_pair"])],file=name,source_sha256=digest(raw),events=raw["packets"],
                                 owners=raw["owners"],completion=raw.get("completion_before_stop"),
                                 exits=raw["exits"],recorded_boundary=raw["boundary"],
                                 relay_elapsed_ns=raw.get("elapsed"),ready_ns=raw["ready"]-raw["start"],
                                 trial_elapsed_ns=raw["end"]-raw["start"],
                                 python_socket=raw["python_socket"]))
    require(len(attempts)==len(mapping["rows"])==7,"direct original and repeat roster")
    require({tuple(r["release_pair"]) for r in attempts}==directions.keys(),"missing direction")
    packet_ids=[e["sha256"] for r in put_rows+attempts for e in r["events"]]
    require(len(packet_ids)==len(set(packet_ids))==216,"missing or copied datagram")
    require(Counter(r["status"] for r in attempts)=={"PARTIAL":4,"FAIL":2,"BLOCKED":1},"mapping outcomes")
    return dict(first=put_rows,direct=attempts,controls=paired(put_rows),overview=put["overview"],
                inputs=info,policy=put["policy"],first_sha256=first.SHA,first_suite=put["suite"],
                started=record["started"],finished=record["finished"],runs=runs,progress_sha256=progress_pin)


def check(saved,base,pin,language):
    direct.same(saved,collect(base,pin),"changed sequential data")
    require(set(RELATED)<=language["readings"].keys() and any(
        p["section"]=="9528/A.2.1" and p["first"]==3682 for p in language["context"]),
        "missing forward EDHOC reference")


def identities(data,row):
    if "core" in row:
        src=data["inputs"]
        return {"coaptic":"image "+src["images"][row["core"]]+" build "+src["builds"][row["core"]],
                "libedhoc":src["native"]["libedhoc"]+" image "+src["images"]["libedhoc"]+
                " manifest "+src["builds"]["libedhoc"]+" · Python "+src["interpreter"]+
                " · aiocoap "+src["versions"]["aiocoap"]+" OSCORE module "+src["oscore"]}
    run=data["runs"][row["file"]]
    images={}
    for name in row["release_pair"]:
        if name=="aiocoap":
            images[name]=run["versions"][name]+" package "+run[name]+" · lakers-python "+run["versions"]["lakers-python"]+" "+run["lakers"]
        else:
            rust=name=="coap-rs"
            owner=row["owners"][direct.R if rust else direct.A]
            images[name]=("0.29.0 + edhoc " if rust else "")+"image "+owner["image"]+" build "+run["rust" if rust else "coaptic"]
    return images


def evidence(data,key,index,row):
    pin=data["first_sha256"] if key=="first" else data["runs"][row["file"]]["sha256"]
    name="first_put" if key=="first" else "direct"
    return (f'evidence/windows-20261211/extended/{row["evidence"]} · file {pin} · row {row["source_sha256"]}'
            f' · progress.json#/{name}/rows/{index} · {len(row["events"])} datagrams')


def refs(policy):
    return [*policy["rfc"],"Related positions in requirements.csv",*RELATED]


def observer(row):
    if row["completion"]:
        return "Wait added. Coaptic completion read before stop."
    if row["binding"]=="wildcard":
        return "Python wildcard port accepted on loopback."
    if row["status"]=="BLOCKED":
        return "Relay ValueError. The initial deadline label cannot establish a timeout or transmission."
    return "Original observer."


def trials(data,entry):
    policy=data["policy"]
    for i,row in enumerate(data["first"]):
        sample=(f'Round {row["round"]} · slot {row["slot"]} · Coaptic {row["role"]} · '+
                ("repeat" if row["repeat"] else "first"))
        actual=(f'Original {row["status"]} · six envelopes, seven validation checks and one authenticated count. '
                f'M1 to M4 {row["setup"]} ns · PUT to ACK {row["put"]} ns · M1 to verification {row["verified"]} ns.')
        yield entry(PUT,policy["case"],"fixture","coaptic","libedhoc",PROFILE,"PARTIAL",actual,
                    f"#/sequential/first/{i}",sample=sample,core=row["core"],suite=data["first_suite"],
                    collector=data["first_suite"],refs=refs(policy),obligation=policy["obligation"]+" Selected profile requires "+policy["profile"],
                    expected=policy["expected"],oracle=policy["oracle"],limits=PUT_LIMIT+" "+TIME,
                    evidence=evidence(data,"first",i,row),images=identities(data,row))
    for i,row in enumerate(data["direct"]):
        policy=data["runs"][row["file"]]["policy"]
        actual=row["reason"]+" "+observer(row)+" Formats in order "+(" / ".join(row["formats"]) or "unobserved")+"."
        yield entry(DIRECT,policy["case"],"pair",*row["release_pair"],PROFILE,row["status"],actual,
                    f"#/sequential/direct/{i}",sample=row["attempt"]+" · "+row["evidence"],
                    core=direct.d.build.CORE,suite=row["suite"],collector=row["suite"],refs=refs(policy),
                    obligation=policy["obligation"]+" "+DIRECT_SETUP,expected=policy["expected"],
                    oracle=policy["oracle"],limits=DIRECT_LIMIT+" "+OBSERVERS+" "+policy["limits"],
                    evidence=evidence(data,"direct",i,row),images=identities(data,row),
                    related=[k+" "+v+" NOT TESTED" for k,v in sorted(row["related"].items())])


def samples(data):
    for i,r in enumerate(data["first"]):
        control=next(c for c in data["controls"] if i in (c["original"],c["repeat"]))
        partner=control["original" if r["repeat"] else "repeat"]
        yield dict(index=i,round=r["round"],slot=r["slot"],coaptic_role=r["role"],core=r["core"],
                   repeat=r["repeat"],matched_index=partner,original=r["status"],verdict="PARTIAL",
                   **{stage+"_ns":r[stage] for stage in STAGES},setup_to_put_ns=r["setup_to_put_ns"],
                   context_at_ns=r["context_at_ns"],verified_at_ns=r["verified_at_ns"],
                   trial_elapsed_ns=r["elapsed_ns"],ready_ns=r["ready_ns"],
                   images=json.dumps(identities(data,r),sort_keys=True),source=r["evidence"],
                   source_sha256=r["source_sha256"],pointer=f"#/sequential/first/{i}")


def direct_rows(data):
    for i,row in enumerate(data["direct"]):
        yield dict(index=i,attempt=row["attempt"],initiator=row["pair"][0],responder=row["pair"][1],
                   verdict=row["status"],formats=" / ".join(row["formats"]),reason=row["reason"],
                   receipts=" · ".join(row["receipts"]),recorded_boundary=row["recorded_boundary"],
                   observer=observer(row),issue=row["issue"],completion_before_stop=row["completion"],
                   python_socket=row["python_socket"],binding=row["binding"],suite=row["suite"],
                   ready_ns=row["ready_ns"],relay_elapsed_ns=row["relay_elapsed_ns"],
                   trial_elapsed_ns=row["trial_elapsed_ns"],images=json.dumps(identities(data,row),sort_keys=True),
                   related_handshake=row["related"]["S-EDHOC"],related_application=row["related"]["S-EDHOC-COAP"],
                   evidence=row["evidence"],source_sha256=row["source_sha256"],pointer=f"#/sequential/direct/{i}")


def packets(data):
    for key in ("first","direct"):
        for i,row in enumerate(data[key]):
            for j,p in enumerate(row["events"]):
                yield dict(trial=f"#/sequential/{key}/{i}",ordinal=j+1,
                           observer_direction=p.get("direction"),sender=p.get("sender"),
                           origin="before child launch" if key=="first" else "relay ready",at_ns=p["at"],
                           size=p["size"],kind=p["kind"],code=p["code"],token_length=p["tkl"],
                           options=json.dumps(p.get("options",p.get("opts"))),
                           content_format=p.get("format"),mid_sha256=p.get("mid_sha256",p.get("mid")),
                           exchange_sha256=p["exchange"],packet_sha256=p["sha256"],
                           evidence=row["evidence"]+("/events/" if key=="first" else "/packets/")+str(j))


def time_cells(data):
    for summary in data["overview"]:
        controls=[c for c in data["controls"] if (c["role"],c["core"])==(summary["role"],summary["core"])]
        cells=[summary["core"][:12],summary["role"],str(summary["count"])]
        for stage in STAGES:
            middle,low,high,gap=summary[stage]
            diffs=[abs(c[stage+"_delta_ns"]) for c in controls]
            require(len(diffs)==4 and max(diffs)==gap,"wrong control pairing")
            cells.append(f"{middle/1e6:.3f} [{low/1e6:.3f}, {high/1e6:.3f}]")
            cells.append(f"{median(diffs)/1e6:.3f} / {gap/1e6:.3f}")
        yield cells


def direct_cells(data):
    for r in data["direct"]:
        yield [r["attempt"]," → ".join(r["pair"]),r["status"]," / ".join(r["formats"]) or "unobserved",
               r["reason"]+" "+observer(r),r["evidence"]]


HEADER=["Coaptic","Role","Trials","M1 to M4","Setup gap","PUT to ACK","PUT gap","M1 to verification","Verification gap"]
DH=["Attempt","Client → server","Verdict","Content-Format in order","Observed","Source within extended"]
CAPTION=("Each span shows median [minimum, maximum] in ms for eight trials. Adjacent gap columns show "
         "median / maximum absolute difference in ms across four same-build, same-role pairs, one per round.")
RESULT=("32 scheduled and observed fixture trials. All passed the original checks and remain PARTIAL here. "
        "The seven direct attempts include four original positions and three repeats. Six produced packets. "
        "One setup stopped before observing the Python client socket. The Python server failure was not repeated. Four base directions remain open for both independent handshake and protected application testing.")
PATHS=(CLOCKS+" Evidence paths are relative to cross-library/benchmark/evidence/windows-20261211/extended. "
       "First-PUT packet directions are from the Python observer. Format values were retained only in direct mapping captures. "
       "Row digests use sorted compact JSON with a final LF. Each direct trial and fixture sample is indexed in trials.csv.")


def render(data,table):
    return ('<section id="sequential"><h2>Sequential EDHOC and first PUT</h2><p>'+RESULT+'</p>'
            '<p>'+PUT_SETUP+'</p><p>'+PUT_LIMIT+' '+ROSTER+'</p><p>'+TIME+'</p>'
            '<p><a href="optional-mapping.csv">Direct attempts</a> · <a href="first-put.csv">Individual times</a> · <a href="first-put-controls.csv">Matched repeats</a> · '
            '<a href="sequential-packets.csv">Packet metadata</a> · '
            '<a href="#rfc9528-3682">Forward mapping</a> · <a href="#rfc9668-153">Overview</a> · '
            '<a href="#rfc9528-4325">Alternative format policy</a></p>'+
            table(HEADER,list(time_cells(data)),CAPTION)+'<h3>'+DIRECT+'</h3><p>'+DIRECT_LIMIT+' '+DIRECT_SETUP+'</p><p>'+OBSERVERS+'</p>'+
            table(DH,[[escape(c) for c in row] for row in direct_cells(data)],"Mapping, including setup failures")+
            '<p>'+PATHS+'</p></section>')


def markdown(data):
    yield from ["","## Sequential EDHOC and first PUT","",RESULT,"",PUT_SETUP,"",PUT_LIMIT,"",ROSTER,"",TIME,"",CAPTION,"",
                "[Direct attempts](optional-mapping.csv) · [Individual times](first-put.csv) · [Matched repeats](first-put-controls.csv) · "
                "[Packet metadata](sequential-packets.csv) · [Forward mapping](index.html#rfc9528-3682) · "
                "[Overview](index.html#rfc9668-153) · [Alternative format policy](index.html#rfc9528-4325)",""]
    for headers,rows in [(HEADER,time_cells(data)),(DH,direct_cells(data))]:
        if headers==DH:
            yield from ["","### "+DIRECT,"",DIRECT_LIMIT,"",DIRECT_SETUP,"",OBSERVERS,""]
        yield "| "+" | ".join(headers)+" |"
        yield "|"+"---|"*len(headers)
        for row in rows:
            yield "| "+" | ".join(row)+" |"
    yield from ["",PATHS,""]
